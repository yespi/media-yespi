"""Rankings de fotos (concurso y top 100) para media-portal.

Montado dentro de app.py. Público SIN login (solo lectura): /rankings, /api/rankings (índice y las listas conocidas),
/api/rankings/img con s=thumb|web y POST /api/rankings/vote.
Descarga del original (o la mejor copia si falta): GET /api/rankings/dl?k=<id> — solo admin, con
Content-Disposition attachment. Sin sesión: 302 al login (app.py). Visitante logueado: 403.
Nunca se sirve un fichero que no esté mapeado por id; no se exponen rutas del sistema.
Todo lo demás (img s=orig, ZIP, save) exige admin.

Datos en $MEDIA_ROOT/rankings/:
  lists/<id>.json   ranking de la IA (no se modifica desde la web)
  state/<id>.json   orden, línea de finalistas y títulos editados (lo que guarda la web)
  img/{thumb,web}/<key>.jpg
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import quote

ROOT = Path(os.environ.get("MEDIA_ROOT", "/mnt/new/gopro"))
RK = ROOT / "rankings"
LISTS = RK / "lists"
STATE = RK / "state"
IMG = RK / "img"
PHOTOS_BASE = ROOT / os.environ.get("PHOTOS_SUBDIR", "photos") / "Fotos Gustavo"
_LOCK = threading.Lock()
_KEY_RE = re.compile(r"^[0-9a-f]{16}$")
_LIST_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
LIST_ORDER = ["concurso", "top500"]
# --- Votos anónimos ---
VOTE_MODE = os.environ.get("RANKINGS_VOTE_MODE", "hearts").strip().lower()  # "hearts" (activo) | "stars" (1-5, preparado, desactivado)
if VOTE_MODE not in ("hearts", "stars"):
    VOTE_MODE = "hearts"
VOTE_PER_MIN = int(os.environ.get("RANKINGS_VOTES_PER_MIN", "30"))
VOTE_PER_DAY = int(os.environ.get("RANKINGS_VOTES_PER_DAY", "300"))
VOTE_GLOBAL_PER_MIN = int(os.environ.get("RANKINGS_VOTES_GLOBAL_PER_MIN", "300"))
VOTE_DB = STATE / "votes.sqlite3"
_SALT_FILE = STATE / "vote_salt"
_VLOCK = threading.Lock()
_PUBLIC_FIELDS_DROP = ("rel", "orig_q", "orig_rank")  # rutas internas y datos de trabajo: nunca salen


def _vdb() -> sqlite3.Connection:
    STATE.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(VOTE_DB), timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS votes(id INTEGER PRIMARY KEY AUTOINCREMENT, list TEXT NOT NULL, photo TEXT NOT NULL, ip_hash TEXT NOT NULL, ts INTEGER NOT NULL, stars INTEGER)")
    c.execute("CREATE INDEX IF NOT EXISTS v_ip ON votes(ip_hash, ts)")
    c.execute("CREATE INDEX IF NOT EXISTS v_photo ON votes(list, photo)")
    return c


def _salt() -> bytes:
    if not _SALT_FILE.is_file():
        STATE.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(_SALT_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    return _SALT_FILE.read_text().strip().encode()


_CF_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32")]


def _ip_or_none(v):
    try:
        return ipaddress.ip_address((v or "").strip())
    except ValueError:
        return None


def _client_ip(h) -> str:
    """IP del cliente sin confiar en cabeceras falsificables.
    NPM fija X-Real-IP=$remote_addr (no la controla el cliente). Solo si esa IP es de Cloudflare
    se acepta CF-Connecting-IP (que Cloudflare sobrescribe). X-Forwarded-For se ignora."""
    peer = _ip_or_none(h.headers.get("X-Real-IP")) or _ip_or_none(h.client_address[0])
    if peer is None:
        return "0.0.0.0"
    if any(peer in n for n in _CF_NETS):
        cf = _ip_or_none(h.headers.get("CF-Connecting-IP"))
        if cf is not None:
            return str(cf)
    return str(peer)


def _ip_hash(ip: str) -> str:
    return hashlib.sha256(_salt() + ip.encode()).hexdigest()[:32]


def _vote_counts(lid: str) -> dict:
    try:
        with _VLOCK:
            c = _vdb()
            try:
                if VOTE_MODE == "stars":
                    rows = c.execute("SELECT photo, COUNT(*), AVG(stars) FROM votes WHERE list=? AND stars IS NOT NULL GROUP BY photo", (lid,)).fetchall()
                    return {r[0]: [r[1], round(r[2], 2)] for r in rows}
                rows = c.execute("SELECT photo, COUNT(*) FROM votes WHERE list=? GROUP BY photo", (lid,)).fetchall()
                return {r[0]: r[1] for r in rows}
            finally:
                c.close()
    except Exception:
        return {}


def is_public_get(path: str, qs: dict) -> bool:
    """Rutas de lectura abiertas sin login (lista cerrada, sin comodines)."""
    if path in ("/rankings", "/rankings/"):
        return True
    if path == "/api/rankings":
        lid = (qs.get("list") or [""])[0]
        return (not lid) or lid in LIST_ORDER
    if path == "/api/rankings/img":
        k = (qs.get("k") or [""])[0]
        size = (qs.get("s") or ["thumb"])[0]
        return size in ("thumb", "web") and bool(_KEY_RE.match(k)) and k in _rel_index()
    return False


def handle_vote(h) -> None:
    """POST /api/rankings/vote  {list, id[, stars]} — sin login; límites por IP (hash) y globales."""
    try:
        n = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        n = 0
    if n <= 0 or n > 2048:
        h._json(400, {"ok": False, "error": "body"})
        return
    org = h.headers.get("Origin")
    if org:
        host = (h.headers.get("Host") or "").lower()
        if re.sub(r"^https?://", "", org.lower()).rstrip("/") != host:
            h._json(403, {"ok": False, "error": "origin"})
            return
    try:
        body = json.loads(h.rfile.read(n).decode("utf-8"))
    except Exception:
        h._json(400, {"ok": False, "error": "json"})
        return
    if not isinstance(body, dict):
        h._json(400, {"ok": False, "error": "json"})
        return
    lid, pid = body.get("list"), body.get("id")
    if not (isinstance(lid, str) and lid in LIST_ORDER and isinstance(pid, str) and _KEY_RE.match(pid)):
        h._json(400, {"ok": False, "error": "id"})
        return
    data = _load_list(lid)
    if not data or pid not in {it["id"] for it in data.get("items", [])}:
        h._json(404, {"ok": False, "error": "id"})
        return
    stars = None
    if VOTE_MODE == "stars":
        st = body.get("stars")
        if not (isinstance(st, int) and not isinstance(st, bool) and 1 <= st <= 5):
            h._json(400, {"ok": False, "error": "stars"})
            return
        stars = st
    iph = _ip_hash(_client_ip(h))
    now = int(time.time())
    with _VLOCK:
        c = _vdb()
        try:
            m = c.execute("SELECT COUNT(*), MIN(ts) FROM votes WHERE ip_hash=? AND ts>?", (iph, now - 60)).fetchone()
            d = c.execute("SELECT COUNT(*), MIN(ts) FROM votes WHERE ip_hash=? AND ts>?", (iph, now - 86400)).fetchone()
            g = c.execute("SELECT COUNT(*) FROM votes WHERE ts>?", (now - 60,)).fetchone()[0]
            if m[0] >= VOTE_PER_MIN:
                h._json(429, {"ok": False, "error": "rate", "scope": "minute", "retry": max(1, 60 - (now - m[1]))}, {"Retry-After": str(max(1, 60 - (now - m[1])))})
                return
            if d[0] >= VOTE_PER_DAY:
                h._json(429, {"ok": False, "error": "rate", "scope": "day", "retry": max(1, 86400 - (now - d[1]))}, {"Retry-After": str(max(1, 86400 - (now - d[1])))})
                return
            if g >= VOTE_GLOBAL_PER_MIN:
                h._json(429, {"ok": False, "error": "rate", "scope": "global", "retry": 30}, {"Retry-After": "30"})
                return
            c.execute("INSERT INTO votes(list, photo, ip_hash, ts, stars) VALUES(?,?,?,?,?)", (lid, pid, iph, now, stars))
            c.commit()
            if VOTE_MODE == "stars":
                r = c.execute("SELECT COUNT(*), AVG(stars) FROM votes WHERE list=? AND photo=? AND stars IS NOT NULL", (lid, pid)).fetchone()
                out = {"ok": True, "id": pid, "votes": [r[0], round(r[1], 2)]}
            else:
                out = {"ok": True, "id": pid, "votes": c.execute("SELECT COUNT(*) FROM votes WHERE list=? AND photo=?", (lid, pid)).fetchone()[0]}
        finally:
            c.close()
    h._json(200, out, {"Cache-Control": "no-store"})


def _load_list(lid: str) -> dict | None:
    if not _LIST_RE.match(lid or ""):
        return None
    p = LISTS / f"{lid}.json"
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _load_state(lid: str) -> dict:
    p = STATE / f"{lid}.json"
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def _merged(lid: str) -> dict | None:
    data = _load_list(lid)
    if not data:
        return None
    st = _load_state(lid)
    items = data.get("items", [])
    by_id = {it["id"]: it for it in items}
    order = [i for i in st.get("order", []) if i in by_id]
    order += [it["id"] for it in items if it["id"] not in set(order)]
    titles = st.get("titles", {})
    out = []
    for pos, i in enumerate(order, 1):
        it = dict(by_id[i])
        it["ai_title"] = it.get("title", "")
        if i in titles and titles[i].strip():
            it["title"] = titles[i]
        it["pos"] = pos
        out.append(it)
    cut = st.get("cut")
    if not isinstance(cut, int):
        cut = int(data.get("default_cut", 10))
    cut = max(0, min(cut, len(out)))
    return {
        "ok": True,
        "id": lid,
        "cats": data.get("cats") or [["q", "Calidad"], ["p", "Patrón"], ["o", "Originalidad"]],
        "total_max": data.get("total_max", 30),
        "name": data.get("name", lid),
        "subtitle": data.get("subtitle", ""),
        "method": data.get("method", ""),
        "items": out,
        "cut": cut,
        "saved_at": st.get("saved_at"),
        "saved_by": st.get("saved_by"),
    }


def _lists_index() -> list[dict]:
    out = []
    ids = [p.stem for p in sorted(LISTS.glob("*.json"))] if LISTS.is_dir() else []
    ids.sort(key=lambda x: (LIST_ORDER.index(x) if x in LIST_ORDER else 99, x))
    for lid in ids:
        d = _load_list(lid)
        if d:
            out.append({"id": lid, "name": d.get("name", lid), "n": len(d.get("items", []))})
    return out


_REL_CACHE: dict = {"sig": None, "map": {}}


def _rel_index() -> dict:
    """clave → ruta relativa, solo de fotos que están en alguna lista (sin rutas libres). Cacheado por mtime."""
    files = sorted(LISTS.glob("*.json")) if LISTS.is_dir() else []
    sig = tuple((f.name, f.stat().st_mtime_ns) for f in files)
    if _REL_CACHE["sig"] != sig:
        m = {}
        for f in files:
            try:
                for it in json.loads(f.read_text(encoding="utf-8")).get("items", []):
                    m[it["id"]] = it["rel"]
            except Exception:
                pass
        _REL_CACHE["sig"], _REL_CACHE["map"] = sig, m
    return _REL_CACHE["map"]



def _is_admin(h) -> bool:
    return bool((h._user() or {}).get("admin"))


def _safe_filename(name: str, fallback: str = "foto.jpg") -> str:
    name = Path(name or "").name
    if not name or name in (".", ".."):
        return fallback
    return name


def _orig_path(k: str):
    """Ruta del original solo si la clave está en una lista y el fichero cae bajo PHOTOS_BASE."""
    rel = _rel_index().get(k)
    if not rel or not isinstance(rel, str):
        return None
    rp = Path(rel)
    if rp.is_absolute() or ".." in rp.parts:
        return None
    try:
        base = PHOTOS_BASE.resolve()
        cand = (PHOTOS_BASE / rel).resolve()
    except (OSError, RuntimeError):
        return None
    if cand.is_file() and cand.is_relative_to(base):
        return cand
    return None


def _preview_path(k: str):
    """Mejor versión servida por el portal (web, si no thumb). Solo id hex."""
    if not _KEY_RE.match(k):
        return None
    for size in ("web", "thumb"):
        p = IMG / size / f"{k}.jpg"
        if p.is_file():
            return p
    return None


def _best_file(k: str):
    """(path, kind, download_name). kind: original | fallback."""
    it = _item_meta(k) or {}
    orig = _orig_path(k)
    if orig:
        return orig, "original", _safe_filename(it.get("file") or orig.name)
    prev = _preview_path(k)
    if prev:
        stem = Path(_safe_filename(it.get("file") or k, fallback=k)).stem
        return prev, "fallback", f"{stem}-no-original.jpg"
    return None, None, None


def _image_wh(path: Path):
    """Ancho y alto de JPEG/PNG sin dependencias. None si no se puede leer."""
    try:
        with path.open("rb") as f:
            sig = f.read(12)
            if sig.startswith(b"\xff\xd8"):
                f.seek(2)
                while True:
                    hdr = f.read(4)
                    if len(hdr) < 4 or hdr[0] != 0xFF:
                        return None
                    marker, ln = hdr[1], int.from_bytes(hdr[2:4], "big")
                    if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                        data = f.read(max(ln - 2, 0))
                        if len(data) >= 5:
                            return int.from_bytes(data[3:5], "big"), int.from_bytes(data[1:3], "big")
                        return None
                    if marker == 0xDA or ln < 2:
                        return None
                    f.seek(ln - 2, 1)
            if sig[:8] == b"\x89PNG\r\n\x1a\n":
                f.seek(16)
                wh = f.read(8)
                if len(wh) == 8:
                    return int.from_bytes(wh[:4], "big"), int.from_bytes(wh[4:], "big")
    except OSError:
        return None
    return None


def _fallback_info(k: str) -> dict | None:
    p = _preview_path(k)
    if not p:
        return None
    info = {"bytes": p.stat().st_size}
    wh = _image_wh(p)
    if wh:
        info["w"], info["h"] = wh
    return info


def _item_meta(k: str) -> dict | None:
    for lid in LIST_ORDER:
        d = _load_list(lid)
        if not d:
            continue
        for it in d.get("items", []):
            if it.get("id") == k:
                return it
    return None


def _disposition(name: str) -> str:
    name = _safe_filename(name)
    ascii_n = name.encode("ascii", "replace").decode("ascii").replace('"', "").replace("\\", "_")
    utf = quote(name, safe="")
    return f'attachment; filename="{ascii_n}"; filename*=UTF-8\'\'{utf}'


def _send_file(h, path: Path, content_type: str, extra: dict | None = None) -> None:
    n = path.stat().st_size
    h.send_response(200)
    h.send_header("Content-Type", content_type)
    h.send_header("Content-Length", str(n))
    if extra:
        for key, val in extra.items():
            h.send_header(key, val)
    h.end_headers()
    if getattr(h, "_head_only", False):
        return
    with path.open("rb") as f:
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            try:
                h.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                return


def _send_zip(h, pairs: list, zipname: str) -> None:
    """pairs: [(arcname, Path), ...] — ZIP store (fotos ya comprimidas). Disco temporal, no todo en RAM."""
    if not pairs:
        h._json(404, {"ok": False, "error": "empty"})
        return
    STATE.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(prefix="rkzip-", suffix=".zip", dir=str(STATE), delete=False)
    tmp_path = Path(tmp.name)
    tmp.close()
    try:
        used: set[str] = set()
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
            for arc, src in pairs:
                name = _safe_filename(arc)
                if name in used:
                    stem, ext = Path(name).stem, Path(name).suffix
                    i = 2
                    while f"{stem}-{i}{ext}" in used:
                        i += 1
                    name = f"{stem}-{i}{ext}"
                used.add(name)
                zf.write(src, arcname=name)
        extra = {"Content-Disposition": _disposition(zipname), "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
        _send_file(h, tmp_path, "application/zip", extra)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass


def _finalists(lid: str) -> list:
    d = _merged(lid)
    if not d:
        return []
    return d["items"][: int(d.get("cut") or 0)]


def handle_get(h, path: str, qs: dict) -> None:
    """h = Handler de app.py (ya autenticado)."""
    if path in ("/rankings", "/rankings/"):
        h._html(200, PAGE, {"Cache-Control": "no-store"})
        return
    if path == "/api/rankings":
        lid = (qs.get("list") or [""])[0]
        if not lid:
            u = h._user() or {}
            h._json(200, {"ok": True, "lists": _lists_index(), "admin": bool(u.get("admin"))}, {"Cache-Control": "no-store"})
            return
        d = _merged(lid)
        if not d:
            h._json(404, {"ok": False, "error": "list"})
            return
        u = h._user() or {}
        d["admin"] = bool(u.get("admin"))
        d.pop("saved_by", None)  # no se publica el correo de quien guardó
        vc = _vote_counts(lid)
        d["vote_mode"] = VOTE_MODE
        is_admin = bool(u.get("admin"))
        for it in d["items"]:
            for f in _PUBLIC_FIELDS_DROP:
                it.pop(f, None)
            it["votes"] = vc.get(it["id"], 0 if VOTE_MODE == "hearts" else [0, 0])
            if is_admin:
                has = bool(_orig_path(it["id"]))
                it["has_orig"] = has
                if not has:
                    fb = _fallback_info(it["id"])
                    if fb:
                        it["dl_fallback"] = fb
        h._json(200, d, {"Cache-Control": "no-store"})
        return
    if path == "/api/rankings/img":
        k = (qs.get("k") or [""])[0]
        size = (qs.get("s") or ["thumb"])[0]
        if not _KEY_RE.match(k):
            h.send_error(404)
            return
        if size in ("thumb", "web"):
            p = IMG / size / f"{k}.jpg"
        elif size == "orig":
            # Original solo admin (no visitantes ni anónimos) y clave de una lista conocida.
            if not _is_admin(h):
                h._json(401 if not (h._user() or {}) else 403, {"ok": False, "error": "auth"})
                return
            p = _orig_path(k)
            if not p:
                h.send_error(404)
                return
        else:
            h.send_error(404)
            return
        if not p.is_file():
            h.send_error(404)
            return
        h._send(200, p.read_bytes(), "image/jpeg", {"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff"})
        return

    if path == "/api/rankings/dl":
        if not _is_admin(h):
            h._json(401 if not (h._user() or {}) else 403, {"ok": False, "error": "auth"})
            return
        k = (qs.get("k") or [""])[0]
        if not _KEY_RE.match(k) or k not in _rel_index():
            h.send_error(404)
            return
        p, kind, name = _best_file(k)
        if not p:
            h.send_error(404)
            return
        extra = {
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Content-Disposition": _disposition(name),
            "X-Media-Quality": kind,
            "X-Media-Original": "1" if kind == "original" else "0",
        }
        if kind != "original":
            extra["X-Media-Bytes"] = str(p.stat().st_size)
            wh = _image_wh(p)
            if wh:
                extra["X-Media-Width"] = str(wh[0])
                extra["X-Media-Height"] = str(wh[1])
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        _send_file(h, p, ctype, extra)
        return
    if path == "/api/rankings/zip":
        if not _is_admin(h):
            h._json(401 if not (h._user() or {}) else 403, {"ok": False, "error": "auth"})
            return
        lid = (qs.get("list") or [""])[0]
        if lid not in LIST_ORDER:
            h._json(400, {"ok": False, "error": "list"})
            return
        what = (qs.get("what") or ["finalists"])[0]
        if what == "finalists":
            items = _finalists(lid)
            zname = f"finalistas-{lid}.zip"
        elif what == "selected":
            raw = (qs.get("ids") or [""])[0]
            want = [x for x in raw.split(",") if _KEY_RE.match(x)]
            if not want or len(want) > 200:
                h._json(400, {"ok": False, "error": "ids"})
                return
            by = {it["id"]: it for it in ((_merged(lid) or {}).get("items") or [])}
            items = [by[i] for i in want if i in by]
            zname = f"seleccionadas-{lid}.zip"
        else:
            h._json(400, {"ok": False, "error": "what"})
            return
        pairs = []
        for it in items:
            fp, kind, name = _best_file(it["id"])
            if fp:
                pairs.append((name, fp))
        _send_zip(h, pairs, zname)
        return
    h.send_error(404)


def handle_post(h, path: str, user: dict) -> None:
    if path != "/api/rankings/save":
        h._json(404, {"ok": False, "error": "not found"})
        return
    body = h._read_json()
    lid = str(body.get("list") or "")
    data = _load_list(lid)
    if not data:
        h._json(404, {"ok": False, "error": "list"})
        return
    ids = {it["id"] for it in data.get("items", [])}
    order = body.get("order")
    titles = body.get("titles")
    cut = body.get("cut")
    with _LOCK:
        st = _load_state(lid)
        if isinstance(order, list):
            clean = [str(i) for i in order if str(i) in ids]
            if len(set(clean)) != len(clean):
                h._json(400, {"ok": False, "error": "dup"})
                return
            st["order"] = clean
        if isinstance(titles, dict):
            cur = st.get("titles", {})
            for k, v in titles.items():
                if k in ids and isinstance(v, str):
                    v = v.strip()[:160]
                    if v:
                        cur[k] = v
                    else:
                        cur.pop(k, None)
            st["titles"] = cur
        if isinstance(cut, int) and 0 <= cut <= len(ids):
            st["cut"] = cut
        st["saved_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        st["saved_by"] = user.get("email") or user.get("username") or "?"
        STATE.mkdir(parents=True, exist_ok=True)
        p = STATE / f"{lid}.json"
        if p.is_file():
            (STATE / f"{lid}.prev.json").write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(p)
    h._json(200, {"ok": True, "saved_at": st["saved_at"]})


PAGE = r"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Rankings · media.yespi.es</title>
<style>
:root{--bg:#0f1115;--fg:#e8e6e1;--mut:#9aa0a6;--card:#1a1d23;--acc:#f2b84b;--ok:#5fd38d;--line:#e2574c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:12px 16px;border-bottom:1px solid #2a2e36;position:sticky;top:0;background:var(--bg);z-index:5}
header h1{font-size:18px;margin:0 8px 0 0}
a{color:var(--acc)}
.tabs,.views{display:flex;gap:6px}
.tabs button,.views button,.btn{background:var(--card);color:var(--fg);border:1px solid #333a44;border-radius:10px;padding:10px 14px;min-height:44px;font:inherit;cursor:pointer}
.tabs button.on,.views button.on{background:var(--acc);color:#111;border-color:var(--acc);font-weight:600}
#status{margin-left:auto;color:var(--mut);font-size:13px}
#status.ok{color:var(--ok)}
.sub{padding:8px 16px;color:var(--mut);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px;padding:10px 16px 40px}
.card{position:relative;background:var(--card);border-radius:12px;overflow:hidden;cursor:zoom-in;border:2px solid transparent}
.card.fin{border-color:var(--acc)}
.card img{width:100%;aspect-ratio:4/3;object-fit:cover;display:block;background:#222}
.card .cap{padding:6px 8px;font-size:13px}
.card .n{position:absolute;top:6px;left:6px;background:#000c;color:var(--acc);font-weight:700;border-radius:8px;padding:2px 8px}
.list{padding:6px 10px 60px;max-width:1200px}
.row{display:grid;grid-template-columns:44px 52px 120px 1fr;gap:10px;align-items:center;background:var(--card);border-radius:12px;padding:8px;margin:6px 0;border:2px solid transparent;touch-action:pan-y}
.row.fin{border-color:#f2b84b55}
.row.drag{opacity:.85;box-shadow:0 8px 30px #000a;z-index:10;position:relative;border-color:var(--acc)}
.handle{width:44px;height:44px;display:flex;align-items:center;justify-content:center;font-size:22px;color:var(--mut);cursor:grab;touch-action:none;user-select:none;border-radius:8px;background:#ffffff08}
.pos{font-size:22px;font-weight:700;color:var(--acc);text-align:center}
.row img{width:120px;height:90px;object-fit:cover;border-radius:8px;cursor:zoom-in;display:block}
.meta{min-width:0}
.title{font-weight:650;font-size:16px;border:1px solid transparent;border-radius:6px;padding:4px 6px;margin:-4px -6px;outline:none;display:block}
.title:hover{border-color:#444}.title:focus{border-color:var(--acc);background:#000}
.info{color:var(--mut);font-size:13px;margin-top:4px;display:flex;flex-wrap:wrap;gap:4px 14px}
.expl{font-size:13px;margin-top:4px;color:#cfcac0}
.sc{font-size:12px;color:var(--mut)}
.sc b{color:var(--fg)}
.mv{display:flex;gap:4px;margin-top:6px}
.mv button{min-height:36px;min-width:44px;background:#ffffff0d;color:var(--fg);border:1px solid #333a44;border-radius:8px;cursor:pointer}
.cutrow{display:flex;align-items:center;gap:10px;margin:10px 0;padding:6px 8px;border-radius:10px;background:#e2574c22;border:2px dashed var(--line);color:#ffb3ad;font-weight:600;touch-action:pan-y}
.cutrow.drag{box-shadow:0 8px 30px #000a;position:relative;z-index:10}
.ph{height:6px;margin:3px 0;border-radius:4px;background:var(--acc)}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:8px 16px;border-bottom:1px solid #20242b}
.toolbar select{background:var(--card);color:var(--fg);border:1px solid #333a44;border-radius:10px;padding:10px 12px;min-height:44px;font:inherit}
.toolbar .hint{color:var(--mut);font-size:13px}
.chips{display:flex;flex-wrap:wrap;gap:4px 6px;margin-top:6px}
.chip{display:inline-flex;gap:5px;align-items:baseline;background:#ffffff0d;border-radius:8px;padding:2px 8px;font-size:12px;color:var(--mut)}
.chip b{color:var(--fg);font-size:13px}
.chip.act{background:var(--acc);color:#222}.chip.act b{color:#111}
.chip.tot{background:#f2b84b22;color:var(--acc)}.chip.tot b{color:var(--acc)}
.chip.low b{color:#ff8a80}
.note{font-size:13px;margin-top:6px;color:#bfe3c8}
.mine{font-size:11px;color:var(--mut);display:block;text-align:center}
#help{position:fixed;inset:0;background:#000b;z-index:60;display:none;overflow:auto}
#help.on{display:block}
#help .box{max-width:760px;margin:30px auto;background:var(--card);border-radius:14px;padding:18px 22px;border:1px solid #333a44}
#help h2{margin:0 0 8px;font-size:18px}#help h3{margin:14px 0 2px;font-size:15px;color:var(--acc)}#help p{margin:2px 0;color:#d6d2c8;font-size:14px}
#help .x{float:right}
/* lightbox */
#lb{position:fixed;inset:0;background:#000;z-index:50;display:none;touch-action:none;user-select:none}
#lb.on{display:block}
#lbimg{position:absolute;left:50%;top:50%;max-width:100vw;max-height:100vh;transform-origin:center center;will-change:transform;cursor:grab}
#lbcap{position:absolute;left:0;right:0;bottom:0;padding:10px 70px;background:linear-gradient(transparent,#000d);font-size:15px;text-align:center;pointer-events:none}
#lbcap small{color:var(--mut);display:block}
.lbbtn{position:absolute;top:50%;transform:translateY(-50%);width:56px;height:80px;font-size:34px;background:#ffffff14;color:#fff;border:0;border-radius:12px;cursor:pointer}
#lbprev{left:8px}#lbnext{right:8px}
#lbclose{position:absolute;top:10px;right:10px;width:48px;height:48px;font-size:26px;background:#ffffff1f;color:#fff;border:0;border-radius:50%;cursor:pointer}
#lbzoom{position:absolute;top:14px;left:14px;color:var(--mut);font-size:13px}
@media (max-width:720px){
 .row{grid-template-columns:44px 36px 1fr;gap:6px 8px}
 .row img{width:100%;max-width:160px;height:90px}
 .row .meta{grid-column:1 / -1}
 .pos{font-size:17px}
 .grid{grid-template-columns:repeat(auto-fill,minmax(150px,1fr))}
 .lbbtn{display:none}
 #lbcap{padding:8px 12px}
}
.heart{background:#ffffff0d;border:1px solid #ffffff22;border-radius:999px;color:#fff;padding:6px 12px;font-size:15px;cursor:pointer;min-height:44px;display:inline-flex;gap:6px;align-items:center}
.heart:hover{background:#e2536a33}.heart.pop{animation:pop .25s}.heart b{font-variant-numeric:tabular-nums}
@keyframes pop{50%{transform:scale(1.25)}}
.stars button{background:none;border:0;color:#f5b942;font-size:22px;cursor:pointer;min-width:34px;min-height:44px}
.vrow{margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
#lbacts{position:absolute;right:14px;bottom:110px;z-index:3;background:#000a;display:flex;gap:8px;align-items:center;border-radius:12px;padding:4px}
.card .vc2{position:absolute;right:6px;top:6px;background:#000a;border-radius:10px;padding:1px 7px;font-size:12px}
.dl{background:#ffffff0d;border:1px solid #ffffff22;border-radius:10px;color:#fff;padding:8px 12px;font-size:14px;cursor:pointer;min-height:44px;min-width:44px;display:inline-flex;align-items:center;justify-content:center;text-decoration:none;text-align:center;line-height:1.2}
.dl:hover{background:#ffffff22}
.dl.noorig{border-color:var(--acc);color:var(--acc)}
.card .cap{display:flex;flex-direction:column;gap:6px}
.card .dl{align-self:stretch;font-size:13px;white-space:normal}
#lbacts{max-width:calc(100vw - 28px);flex-wrap:wrap}
.sel{width:22px;height:22px;accent-color:var(--acc);cursor:pointer}
#adminDl{display:none;gap:8px;flex-wrap:wrap;align-items:center}
#adminDl.on{display:flex}
</style></head><body>
<header>
 <h1>🏆 Rankings</h1>
 <nav class="tabs" id="tabs"></nav>
 <div class="views"><button id="vList" class="on">Lista</button><button id="vGrid">Galería</button></div>
 <a class="btn" href="/" style="text-decoration:none">← Portal</a>
 <a class="btn" id="loginRk" href="/auth/google/start" style="text-decoration:none;display:none">Entrar</a>
 <span id="status"></span>
</header>
<div class="toolbar" id="toolbar">
 <label>Ordenar por <select id="sortSel" aria-label="Ordenar por"></select></label>
 <button class="btn" id="helpBtn" type="button">❓ Criterios</button>
 <span id="adminDl">
  <button class="btn" id="dlFinal" type="button">⬇ Descargar finalistas (ZIP)</button>
  <button class="btn" id="dlSel" type="button">⬇ Descargar seleccionadas</button>
 </span>
 <span class="hint" id="sortHint"></span>
</div>
<div class="sub" id="sub"></div>
<div id="view"></div>
<div id="help" role="dialog" aria-modal="true"><div class="box"><button class="btn x" id="helpX" type="button">✕</button>
<h2>Cómo se puntúa cada foto</h2>
<p>Cada categoría va de 0 a 10. El <b>total</b> (sobre 30) suma Calidad + Patrón + Originalidad; Nitidez, Composición e Iluminación son subnotas que explican la Calidad (si la nitidez o el encuadre fallan, la Calidad baja). «Mi orden» es el que tú guardas arrastrando; ordenar por puntuación no lo cambia.</p>
<h3>Calidad</h3><p>Calidad técnica de conjunto: exposición, color, ruido y limpieza de la imagen. Se resta cuando la foto está borrosa.</p>
<h3>Patrón / Interés científico</h3><p>Pauta natural visible (espirales, Voronoi, fractales, simetrías, filotaxis…) o valor naturalista del sujeto: especie, comportamiento, detalle anatómico.</p>
<h3>Originalidad</h3><p>Lo poco visto: punto de vista, momento, sujeto raro o encuadre propio. Repetir la misma especie o toma baja la nota.</p>
<h3>Nitidez</h3><p>Enfoque del sujeto principal, medido en la zona de más detalle (no en toda la imagen), así el bokeh de una macro no se castiga. Revisado a ojo en los casos dudosos.</p>
<h3>Composición</h3><p>Regla de tercios y proporción áurea, espacio negativo, líneas guía, encuadre, fondo sencillo, punto de vista. Un sujeto descentrado a propósito suma; solo resta el descentrado sin intención, el sujeto cortado o el horizonte torcido.</p>
<h3>Iluminación</h3><p>Dirección y calidad de la luz (lateral, contraluz, suave o dura), exposición sin quemados ni sombras tapadas, rango de contraste y color (cielo y agua sin dominante).</p>
<h3>❤️ Votos</h3><p>Cualquiera puede dar corazones a las fotos que más le gusten (sin registrarse, con un límite por minuto y por día para evitar abusos). «Más votadas» ordena por número de corazones (de más a menos) y, en empate, por la puntuación total. El orden de Gustavo («Mi orden») no cambia con los votos.</p><h3>⬇ Descargas</h3><p>El botón «Descargar original» baja el fichero original a máxima calidad, con su EXIF y su nombre, sin recomprimir. Hace falta entrar como administrador. Si una foto no tiene el original en el archivo, se sirve la mejor versión disponible y se marca como «no original», con su resolución y su peso. El administrador también puede bajar un ZIP de finalistas o de las fotos seleccionadas.</p>
<h3>💡 Nota de aprendizaje</h3><p>Una o dos líneas por foto: qué funciona y qué mejorarías.</p>
</div></div>
<div id="lb" role="dialog" aria-modal="true">
 <img id="lbimg" alt="">
 <div id="lbzoom"></div>
 <button id="lbclose" aria-label="Cerrar (ESC)">✕</button>
 <button class="lbbtn" id="lbprev" aria-label="Anterior">‹</button>
 <button class="lbbtn" id="lbnext" aria-label="Siguiente">›</button>
 <div id="lbacts"><div id="lbheart"></div><a class="dl" id="lbdl" href="/auth/google/start" aria-label="Descargar original">Descargar original</a></div>
 <div id="lbcap"></div>
</div>
<script>
const $=id=>document.getElementById(id);
let LISTS=[],CUR=null,D=null,VIEW=localStorage.getItem('rk_view')||'list',ADMIN=false,saveT=null,pendingTitles={},SORT='mine',V=[];
const esc=s=>(s??'').toString().replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const img=(k,s)=>`/api/rankings/img?k=${k}&s=${s}`;
const dlUrl=it=>`/api/rankings/dl?k=${it.id}`;
function bytesTxt(n){if(n==null||n==='')return '';n=+n;if(!isFinite(n))return '';if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(n<10*1024?1:0).replace(/\.0$/,'')+' KB';return (n/1048576).toFixed(1).replace(/\.0$/,'')+' MB';}
function dlLabel(it){if(ADMIN&&it&&it.has_orig===false){const f=it.dl_fallback||{};const res=(f.w&&f.h)?(f.w+'\u00d7'+f.h):'';const sz=bytesTxt(f.bytes);const extra=[res,sz].filter(Boolean).join(' \u00b7 ');return 'Descargar (no original)'+(extra?' \u00b7 '+extra:'');}return 'Descargar original';}
function dlBtn(it){const lab=dlLabel(it);if(!ADMIN)return `<a class="dl" href="/auth/google/start" aria-label="Entrar para descargar el original">${lab}</a>`;return `<a class="dl${it.has_orig===false?' noorig':''}" href="${dlUrl(it)}" download aria-label="${esc(lab)}">${esc(lab)}</a>`;}
function bindDl(a,it){if(!a)return;const lab=dlLabel(it);a.textContent=lab;a.setAttribute('aria-label',ADMIN?lab:'Entrar para descargar el original');a.classList.toggle('noorig',!!(ADMIN&&it&&it.has_orig===false));if(ADMIN){a.href=dlUrl(it);a.setAttribute('download','');}else{a.href='/auth/google/start';a.removeAttribute('download');}}
function selectedIds(){return [...document.querySelectorAll('.sel:checked')].map(e=>e.dataset.id);}
$('dlFinal').onclick=()=>{if(!ADMIN)return;location.href=`/api/rankings/zip?list=${CUR}&what=finalists`;};
$('dlSel').onclick=()=>{if(!ADMIN)return;const ids=selectedIds();if(!ids.length){status('Selecciona al menos una foto');return;}location.href=`/api/rankings/zip?list=${CUR}&what=selected&ids=${ids.join(',')}`;};
function status(t,ok){const s=$('status');s.textContent=t;s.className=ok?'ok':'';}
async function init(){
 const r=await fetch('/api/rankings',{credentials:'same-origin'});const j=await r.json();
 LISTS=j.lists||[];ADMIN=!!j.admin;if($('loginRk'))$('loginRk').style.display=ADMIN?'none':'inline-flex';
 const want=new URLSearchParams(location.search).get('list')||localStorage.getItem('rk_list')||(LISTS[0]||{}).id;
 $('tabs').innerHTML=LISTS.map(l=>`<button data-l="${l.id}">${esc(l.name)} <small>(${l.n})</small></button>`).join('');
 $('tabs').querySelectorAll('button').forEach(b=>b.onclick=()=>load(b.dataset.l));
 setView(VIEW,false);
 await load(LISTS.some(l=>l.id===want)?want:(LISTS[0]||{}).id);
 if(ADMIN)$('adminDl').classList.add('on');
 if(!ADMIN)status('Vista pública: solo lectura · ❤️ para votar · entra para descargar el original');
}
async function load(id){
 if(!id)return;CUR=id;localStorage.setItem('rk_list',id);
 history.replaceState(null,'','?list='+id);
 $('tabs').querySelectorAll('button').forEach(b=>b.classList.toggle('on',b.dataset.l===id));
 const r=await fetch('/api/rankings?list='+id,{credentials:'same-origin',cache:'no-store'});D=await r.json();
 $('sub').innerHTML=`${esc(D.subtitle)} · ${esc(D.method)}`+(D.saved_at?` · guardado ${esc(D.saved_at)}`:'');
 SORT='mine';buildSort();render();
}
function buildSort(){const c=D.cats||[];const o=[['mine','Mi orden'],['total','Puntuación total'],['votes','Más votadas']].concat(c.map(x=>[x[0],x[1]]));
 $('sortSel').innerHTML=o.map(x=>`<option value="${x[0]}">${esc(x[1])}</option>`).join('');$('sortSel').value=SORT;updHint();}
function updHint(){$('sortHint').textContent=SORT==='mine'?(ADMIN?'Arrastra ⠿ para reordenar':''):SORT==='votes'?'Ordenado por corazones (empate: puntuación total). El orden de Gustavo no cambia.':'Vista ordenada por puntuación: tu orden manual está intacto. Vuelve a «Mi orden» para arrastrar.';}
function vnum(it){const v=it.votes;return Array.isArray(v)?(v[0]||0):(v||0);}
function sortKey(it){const s=it.scores||{};if(SORT==='votes')return vnum(it);return SORT==='total'?(s.total||0):(s[SORT]||0);}
function computeV(){V=D.items.slice();if(SORT!=='mine'){V.sort((a,b)=>{const dv=sortKey(b)-sortKey(a);if(dv)return dv;const dt=((b.scores||{}).total||0)-((a.scores||{}).total||0);if(dt)return dt;return (a.ai_rank||0)-(b.ai_rank||0);});}}
$('sortSel').onchange=e=>{SORT=e.target.value;updHint();render();};
$('helpBtn').onclick=()=>$('help').classList.add('on');$('helpX').onclick=()=>$('help').classList.remove('on');
$('help').addEventListener('click',e=>{if(e.target.id==='help')$('help').classList.remove('on');});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('help').classList.contains('on')){$('help').classList.remove('on');}});
function setView(v,re=true){VIEW=v;localStorage.setItem('rk_view',v);$('vList').classList.toggle('on',v==='list');$('vGrid').classList.toggle('on',v==='grid');if(re)render();}
$('vList').onclick=()=>setView('list');$('vGrid').onclick=()=>setView('grid');
function info(it){return `<span>📅 ${esc(it.date||'?')}</span><span>📍 ${esc(it.place||'?')}</span><span>🗂 ${esc(it.file)}</span>`+(it.species?`<span>🧬 <i>${esc(it.species)}</i></span>`:'');}
function voteHtml(it){
 if(D.vote_mode==='stars'){const v=Array.isArray(it.votes)?it.votes:[0,0];return `<span class="stars" data-id="${it.id}">${[1,2,3,4,5].map(n=>`<button type="button" data-s="${n}" aria-label="${n} estrellas">${v[1]>=n-0.25?'★':'☆'}</button>`).join('')}</span><small class="vc" data-id="${it.id}">${v[1]||'–'} (${v[0]})</small>`;}
 return `<button type="button" class="heart" data-id="${it.id}" aria-label="Me gusta"><span>❤️</span><b class="vc">${it.votes||0}</b></button>`;}
function updVote(id,v){const it=D.items.find(x=>x.id===id);if(it)it.votes=v;
 const txt=Array.isArray(v)?(v[0]||0):(v||0);
 document.querySelectorAll(`.heart[data-id="${id}"] .vc`).forEach(e=>{e.textContent=txt;});
 document.querySelectorAll(`.vc2[data-id="${id}"]`).forEach(e=>{e.textContent='❤️ '+ (Array.isArray(v)?(v[1]||0):txt);});
 document.querySelectorAll(`small.vc[data-id="${id}"]`).forEach(e=>{e.textContent=Array.isArray(v)?`${v[1]} (${v[0]})`:v;});
 document.querySelectorAll(`.stars[data-id="${id}"] button`).forEach(b=>{b.textContent=(Array.isArray(v)&&v[1]>=(+b.dataset.s)-0.25)?'★':'☆';});}
async function vote(id,stars,btn){
 try{const r=await fetch('/api/rankings/vote',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(stars?{list:CUR,id,stars}:{list:CUR,id})});
  const j=await r.json();
  if(j.ok){updVote(id,j.votes);if(btn){btn.classList.remove('pop');void btn.offsetWidth;btn.classList.add('pop');}
   if(SORT==='votes'){const open=$('lb').classList.contains('on')&&V[LI]?V[LI].id:null;const y=scrollY;render();
    if(open){const n=V.findIndex(x=>x.id===open);if(n>=0){LI=n;const it=V[LI];const b=$('lbcap').querySelector('b');if(b)b.textContent=(LI+1)+'. '+it.title;}}
    scrollTo(0,y);}}
  else if(r.status===429)status('Demasiados votos seguidos: espera '+(j.retry||'un poco')+' s',false);
  else status('No se pudo votar');}
 catch(e){status('Error de red al votar');}}
document.addEventListener('click',e=>{const b=e.target.closest('.heart,.stars button');if(!b)return;e.preventDefault();e.stopPropagation();
 if(b.classList.contains('heart'))vote(b.dataset.id,0,b);else vote(b.closest('.stars').dataset.id,+b.dataset.s,b);},true);
function scoreTxt(it){const s=it.scores||{};if(s.total==null)return '';const cs=(D.cats||[]).map(c=>{const v=s[c[0]];return `<span class="chip ${SORT===c[0]?'act':''} ${v!=null&&v<5?'low':''}" data-k="${c[0]}"><i>${esc(c[1])}</i><b>${v==null?'–':v}</b></span>`;}).join('');
 return `<div class="chips">${cs}<span class="chip tot ${SORT==='total'?'act':''}"><i>Total</i><b>${s.total}</b>/${D.total_max||30}</span><span class="chip"><i>IA</i><b>#${it.ai_rank}</b></span></div>`;}
function render(){
 const v=$('view');computeV();const MINE=SORT==='mine';const myPos=Object.fromEntries(D.items.map((x,i)=>[x.id,i+1]));
 if(VIEW==='grid'){
  v.innerHTML=`<div class="grid">${V.map((it,i)=>`<div class="card ${myPos[it.id]<=D.cut?'fin':''}" data-i="${i}"><span class="n">${i+1}</span><span class="vc2" data-id="${it.id}">❤️ ${Array.isArray(it.votes)?it.votes[1]:(it.votes||0)}</span><img loading="lazy" src="${img(it.id,'thumb')}" alt=""><div class="cap">${esc(it.title)}${dlBtn(it)}</div></div>`).join('')}</div>`;
  v.querySelectorAll('.card').forEach(c=>c.onclick=e=>{if(e.target.closest('a.dl'))return;openLB(+c.dataset.i);});
  return;
 }
 let h='<div class="list" id="list">';
 V.forEach((it,i)=>{
  if(MINE&&i===D.cut)h+=cutRow();
  h+=`<div class="row ${myPos[it.id]<=D.cut?'fin':''}" data-id="${it.id}">
   <div class="handle" title="Arrastra para reordenar" style="${MINE&&ADMIN?'':'visibility:hidden'}">⠿</div>
   <div class="pos">${i+1}${MINE?'':`<span class="mine">mi #${myPos[it.id]}</span>`}</div>
   <img loading="lazy" src="${img(it.id,'thumb')}" alt="" data-i="${i}">
   <div class="meta"><span class="title" ${ADMIN?'contenteditable="true"':''} spellcheck="false" data-id="${it.id}">${esc(it.title)}</span>
    <div class="info">${info(it)}</div>
    ${it.expl?`<div class="expl">${esc(it.expl)}</div>`:''}
    ${scoreTxt(it)}
    <div class="vrow">${ADMIN?`<label><input type="checkbox" class="sel" data-id="${it.id}" aria-label="Seleccionar"></label>`:''}${voteHtml(it)}${dlBtn(it)}</div>
    ${it.nota?`<div class="note">💡 ${esc(it.nota)}</div>`:''}
    ${ADMIN&&MINE?`<div class="mv"><button data-mv="-1" title="Subir">▲</button><button data-mv="1" title="Bajar">▼</button><button data-mv="top" title="Subir a finalistas">★</button></div>`:''}
   </div></div>`;
 });
 if(MINE&&D.cut>=D.items.length)h+=cutRow();
 h+='</div>';v.innerHTML=h;
 v.querySelectorAll('.row img').forEach(im=>im.onclick=()=>openLB(+im.dataset.i));
 v.querySelectorAll('.title[contenteditable]').forEach(t=>{
  t.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();t.blur();}if(e.key==='Escape'){t.textContent=D.items.find(x=>x.id===t.dataset.id).title;t.blur();}});
  t.addEventListener('blur',()=>{const it=D.items.find(x=>x.id===t.dataset.id);const nv=t.textContent.trim();if(nv&&nv!==it.title){it.title=nv;pendingTitles[it.id]=nv;queueSave();}else t.textContent=it.title;});
 });
 v.querySelectorAll('.mv button').forEach(b=>b.onclick=()=>{const id=b.closest('.row').dataset.id;const i=D.items.findIndex(x=>x.id===id);let j;
  if(b.dataset.mv==='top'){j=Math.max(0,Math.min(D.cut,D.items.length-1));if(i<D.cut)return; D.cut=Math.min(D.cut+1,D.items.length);}
  else j=i+(+b.dataset.mv);
  if(j<0||j>=D.items.length)return;const [x]=D.items.splice(i,1);D.items.splice(j,0,x);render();queueSave();});
 if(ADMIN&&MINE)enableDrag();
}
function cutRow(){return `<div class="cutrow" data-cut="1"><div class="handle" style="${ADMIN?'':'visibility:hidden'}">⠿</div><span>── Línea de finalistas: por encima, ${D.cut} finalista${D.cut===1?'':'s'} ──</span></div>`;}
// Arrastrar con ratón y dedo (pointer events, asa de 44 px)
function enableDrag(){
 const list=$('list');
 list.querySelectorAll('.handle').forEach(hd=>hd.addEventListener('pointerdown',e=>{
  e.preventDefault();const el=hd.closest('.row,.cutrow');try{hd.setPointerCapture(e.pointerId);}catch(_){}
  const startY=e.clientY;el.classList.add('drag');const ph=document.createElement('div');ph.className='ph';
  el.after(ph);let lastY=startY,scrollT=null;
  const move=ev=>{lastY=ev.clientY;el.style.transform=`translateY(${ev.clientY-startY}px)`;
   const sibs=[...list.children].filter(c=>c!==el&&c!==ph);
   let placed=false;for(const s of sibs){const r=s.getBoundingClientRect();if(ev.clientY<r.top+r.height/2){s.before(ph);placed=true;break;}}
   if(!placed)list.appendChild(ph);
   const m=60;if(ev.clientY<m)window.scrollBy(0,-12);else if(ev.clientY>innerHeight-m)window.scrollBy(0,12);};
  const up=()=>{hd.removeEventListener('pointermove',move);hd.removeEventListener('pointerup',up);hd.removeEventListener('pointercancel',up);
   el.classList.remove('drag');el.style.transform='';ph.replaceWith(el);
   const ids=[];let cut=0,seen=false;for(const c of list.children){if(c.dataset.cut){seen=true;cut=ids.length;}else if(c.dataset.id)ids.push(c.dataset.id);}
   if(!seen)cut=ids.length;
   const by=Object.fromEntries(D.items.map(x=>[x.id,x]));D.items=ids.map(i=>by[i]);D.cut=cut;render();queueSave();};
  hd.addEventListener('pointermove',move);hd.addEventListener('pointerup',up);hd.addEventListener('pointercancel',up);
 }));
}
function queueSave(){if(!ADMIN){status('Sin permiso para guardar');return;}status('Guardando…');clearTimeout(saveT);saveT=setTimeout(save,500);}
async function save(){
 const body={list:CUR,order:D.items.map(x=>x.id),cut:D.cut,titles:pendingTitles};
 try{const r=await fetch('/api/rankings/save',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();if(j.ok){pendingTitles={};status('Guardado ✓ '+new Date().toLocaleTimeString('es-ES'),true);}else status('Error al guardar: '+(j.error||r.status));}
 catch(e){status('Error de red al guardar');}
}
// Lightbox con zoom y desplazamiento
let LI=0,Z=1,TX=0,TY=0;const ptrs=new Map();let pinch0=null,pan0=null,swipe0=null;
function openLB(i){LI=i;$('lb').classList.add('on');document.body.style.overflow='hidden';show();}
function closeLB(){$('lb').classList.remove('on');document.body.style.overflow='';}
function show(){const it=V[LI];Z=1;TX=TY=0;const im=$('lbimg');im.src=img(it.id,'web');apply();
 $('lbcap').innerHTML=`<b>${LI+1}. ${esc(it.title)}</b><small>${esc(it.date||'')} · ${esc(it.place||'')} · ${esc(it.file)}${it.scores?` · total ${it.scores.total}/${D.total_max||30}`:''}</small>`;
 $('lbheart').innerHTML=voteHtml(it);bindDl($('lbdl'),it);
 [LI-1,LI+1].forEach(j=>{if(V[j]){const p=new Image();p.src=img(V[j].id,'web');}});}
function apply(){$('lbimg').style.transform=`translate(calc(-50% + ${TX}px),calc(-50% + ${TY}px)) scale(${Z})`;$('lbzoom').textContent=Z>1.01?`${Math.round(Z*100)} % · doble clic para volver`:'Rueda, pellizco o doble clic para zoom';
 if(Z>2.2&&ADMIN){const it=V[LI];const im=$('lbimg');if(!im.dataset.orig||im.dataset.orig!==it.id){im.dataset.orig=it.id;const o=new Image();o.onload=()=>{if(V[LI].id===it.id)im.src=o.src;};o.src=img(it.id,'orig');}}}
function go(d){const j=LI+d;if(j<0||j>=V.length)return;LI=j;$('lbimg').dataset.orig='';show();}
function zoomAt(nz,cx,cy){nz=Math.max(1,Math.min(8,nz));const k=nz/Z;TX=(TX-(cx-innerWidth/2))*k+(cx-innerWidth/2);TY=(TY-(cy-innerHeight/2))*k+(cy-innerHeight/2);Z=nz;if(Z===1){TX=TY=0;}apply();}
$('lbclose').onclick=closeLB;$('lbprev').onclick=()=>go(-1);$('lbnext').onclick=()=>go(1);
document.addEventListener('keydown',e=>{if(!$('lb').classList.contains('on'))return;
 if(e.key==='Escape'){e.preventDefault();closeLB();}else if(e.key==='ArrowRight'){e.preventDefault();go(1);}else if(e.key==='ArrowLeft'){e.preventDefault();go(-1);}
 else if(e.key==='+'||e.key==='='){zoomAt(Z*1.4,innerWidth/2,innerHeight/2);}else if(e.key==='-'){zoomAt(Z/1.4,innerWidth/2,innerHeight/2);}});
$('lb').addEventListener('wheel',e=>{e.preventDefault();zoomAt(Z*(e.deltaY<0?1.2:1/1.2),e.clientX,e.clientY);},{passive:false});
$('lbimg').addEventListener('dblclick',e=>{zoomAt(Z>1?1:2.5,e.clientX,e.clientY);});
const lb=$('lb');
lb.addEventListener('pointerdown',e=>{if(e.target.closest('button'))return;try{lb.setPointerCapture(e.pointerId);}catch(_){}ptrs.set(e.pointerId,{x:e.clientX,y:e.clientY});
 if(ptrs.size===2){const [a,b]=[...ptrs.values()];pinch0={d:Math.hypot(a.x-b.x,a.y-b.y),z:Z,cx:(a.x+b.x)/2,cy:(a.y+b.y)/2};pan0=null;swipe0=null;}
 else{pan0={x:e.clientX,y:e.clientY,tx:TX,ty:TY};swipe0={x:e.clientX,y:e.clientY,t:Date.now()};}});
lb.addEventListener('pointermove',e=>{if(!ptrs.has(e.pointerId))return;ptrs.set(e.pointerId,{x:e.clientX,y:e.clientY});
 if(ptrs.size===2&&pinch0){const [a,b]=[...ptrs.values()];const d=Math.hypot(a.x-b.x,a.y-b.y);zoomAt(pinch0.z*d/pinch0.d,pinch0.cx,pinch0.cy);}
 else if(pan0&&Z>1){TX=pan0.tx+(e.clientX-pan0.x);TY=pan0.ty+(e.clientY-pan0.y);apply();}});
let lastTap=0;
lb.addEventListener('pointerup',e=>{const s=swipe0;ptrs.delete(e.pointerId);if(ptrs.size<2)pinch0=null;
 if(s&&Z<=1.01&&ptrs.size===0){const dx=e.clientX-s.x,dy=e.clientY-s.y;if(Math.abs(dx)>50&&Math.abs(dx)>Math.abs(dy)*1.3&&Date.now()-s.t<800){go(dx<0?1:-1);}
  else if(e.pointerType==='touch'&&Math.abs(dx)<10&&Math.abs(dy)<10){const now=Date.now();if(now-lastTap<300)zoomAt(2.5,e.clientX,e.clientY);lastTap=now;}}
 else if(e.pointerType==='touch'&&s&&Math.abs(e.clientX-s.x)<10&&Math.abs(e.clientY-s.y)<10){const now=Date.now();if(now-lastTap<300)zoomAt(1,e.clientX,e.clientY);lastTap=now;}
 if(ptrs.size===0){pan0=null;swipe0=null;}});
lb.addEventListener('pointercancel',e=>{ptrs.delete(e.pointerId);pinch0=null;pan0=null;swipe0=null;});
init();
</script></body></html>"""
