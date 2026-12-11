"""Resolución del objetivo, limpieza determinista de comandos y embebido limpio de PoCs."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

# Solo scripts/código reales de PoC del agente. HTML, PHP, SQL, JS o configs volcadas del
# objetivo van siempre como Evidencia en extracto, nunca como «Código de la PoC».
_POC_LANG: dict[str, str] = {
    ".py": "python",
    ".sh": "bash",
    ".bash": "bash",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".rb": "ruby",
    ".go": "go",
    ".ps1": "powershell",
    ".pl": "perl",
    ".nse": "lua",
}

_BINARY_EXT = frozenset({
    ".so", ".o", ".a", ".elf", ".bin", ".exe", ".dll", ".png", ".jpg", ".jpeg",
    ".gif", ".webp", ".pdf", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz",
    ".7z", ".pcap", ".pcapng", ".db", ".sqlite", ".sqlite3", ".pyc", ".class", ".jar",
})

_VHOST_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+)\b", re.I)
_IGNORE_DOMAINS = frozenset({"localhost", "example.com", "schema.org", "w3.org"})
_SKIP_EV = re.compile(
    r"(?i)^(progress:\s|\[\*\] creating missing|\[\*\] initializing|"
    r"\[\*\] copying default|\[\*\] scanning |scanning (filelayer|layer_name))"
)
_HIT_EV = re.compile(
    r"(?i)(\[\+\]|pwn3d|nthash|uid=\d+|administrator\s+\d+|user\.txt|root\.txt|"
    r"FLAG\{|CTF\{|[0-9a-f]{32}\b|SECRET_SALT|DBPASS|OPENAI_API_KEY|is_superuser|BEGIN .*PRIVATE KEY)"
)


def bloque_cercado(texto: str, lang: str = "") -> str:
    largo = max((len(m) for m in re.findall(r"`+", texto or "")), default=0)
    valla = "`" * max(3, largo + 1)
    return f"{valla}{lang}\n{texto}\n{valla}"


def es_archivo_poc(rel: str) -> bool:
    return Path(rel).suffix.lower() in _POC_LANG


def resolver_titulo_objetivo(
    out_dir: Path, run_id: str, brief: dict, findings: list[dict]
) -> tuple[str, str]:
    """Devuelve (titulo_visible, ip_o_host_principal).
    Prioridad: meta.json[title] -> vhost en brief/findings -> IP del target -> run_id."""
    meta_title = ""
    mp = out_dir / "meta.json"
    if mp.is_file() and not mp.is_symlink():
        try:
            meta = json.loads(mp.read_text(encoding="utf-8", errors="replace"))
            if isinstance(meta, dict):
                meta_title = str(meta.get("title") or "").strip()
        except Exception:
            pass

    targets = brief.get("targets") or []
    primary_target = ""
    for t in targets:
        if isinstance(t, dict):
            raw = str(t.get("raw") or t.get("value") or "").strip()
            if raw:
                primary_target = raw
                break

    vhost = ""
    # Buscar vhost tipo maquina.htb / app.maquina.htb en findings
    for f in findings:
        for k in ("asset", "host", "title", "explain"):
            val = str(f.get(k) or "")
            for m in _VHOST_RE.finditer(val):
                dom = m.group(1).lower()
                if dom in _IGNORE_DOMAINS or re.fullmatch(r"\d+(?:\.\d+){3}", dom):
                    continue
                if dom.endswith((".txt", ".php", ".py", ".sh", ".json", ".log", ".pdf", ".so", ".c", ".html", ".conf", ".cfg")):
                    continue
                vhost = dom
                break
            if vhost:
                break
        if vhost:
            break

    if meta_title:
        if primary_target and primary_target not in meta_title:
            return f"{meta_title} ({primary_target})", primary_target
        return meta_title, primary_target or meta_title
    if vhost:
        if primary_target and primary_target != vhost:
            return f"{vhost} ({primary_target})", primary_target
        return vhost, vhost
    if primary_target:
        return primary_target, primary_target
    return run_id, run_id


def limpiar_comando_repro(argv: str, fid: str = "") -> str:
    """Limpia deterministamente un comando REAL ejecutado en el contenedor para que sea
    reproducible fuera (sin inventar comandos). Quita prefijos /run/aegis/out y normaliza
    rutas de ficheros temporales del contenedor."""
    s = (argv or "").strip()
    if not s:
        return ""
    # Quitar cd /run/aegis/out... && o ; al inicio
    s = re.sub(r"^cd\s+/run/aegis/out(?:/[^\s;&|]+)*\s*(?:&&|;)\s*", "", s)
    # Normalizar rutas absolutas del workspace de Aegis a relativas reproducibles
    if fid:
        s = s.replace(f"/run/aegis/out/findings/{fid}/", "./")
    s = s.replace("/run/aegis/out/findings/", "findings/")
    s = s.replace("/run/aegis/out/loot/", "loot/")
    s = s.replace("/run/aegis/out/", "./")
    # Sustituir ficheros efímeros típicos de sesión (/tmp/tok, /tmp/cookie*, /tmp/jar) por variable
    s = re.sub(r"(?<![\w/])/tmp/tok\b", "$TOKEN_FILE", s)
    s = re.sub(r"(?<![\w/])/tmp/(?:cookies?|cj|jar)(?:\.[a-z]+)?\b", "$COOKIE_JAR", s)
    return s.strip()


_TMP_REF_RE = re.compile(r"(?<![\w/])(/tmp/[A-Za-z0-9_.\-]+)")


def notas_reproducibilidad(cmds: list[str], out_dir: Path | None = None) -> list[str]:
    """Notas breves cuando un comando real usa variables de sesión ($TOKEN_FILE/$COOKIE_JAR)
    o depende de un fichero efímero en /tmp/ que ya no está en findings/."""
    joined = "\n".join(cmds or [])
    notas: list[str] = []
    if "$TOKEN_FILE" in joined:
        notas.append("`$TOKEN_FILE`: fichero temporal con el token de sesión obtenido en el paso previo.")
    if "$COOKIE_JAR" in joined:
        notas.append("`$COOKIE_JAR`: fichero de cookies de sesión (generado con `curl -c`).")
    saved_names: set[str] = set()
    if out_dir is not None:
        fdir = out_dir / "findings"
        if fdir.is_dir() and not fdir.is_symlink():
            try:
                for p in fdir.rglob("*"):
                    if p.is_file() and not p.is_symlink():
                        saved_names.add(p.name)
            except OSError:
                pass
    missing_tmp: list[str] = []
    for m in _TMP_REF_RE.finditer(joined):
        tmp_path = m.group(1)
        if Path(tmp_path).name in saved_names:
            continue
        if tmp_path not in missing_tmp:
            missing_tmp.append(tmp_path)
    if missing_tmp:
        refs = ", ".join(f"`{t}`" for t in missing_tmp[:4])
        notas.append(
            f"No reproducible tal cual de forma aislada: depende de fichero(s) efímero(s) de sesión ({refs}); "
            "revisar la PoC embebida o el paso previo."
        )
    return notas


def _safe_stat_and_bytes(out_dir: Path, rel: str, max_bytes: int) -> tuple[bytes | None, int, str]:
    """Lee bytes bajo out_dir sin seguir symlinks. Devuelve (bytes_o_None, size, sha256_12)."""
    p = out_dir / rel
    try:
        if p.is_symlink() or not p.is_file():
            return None, 0, ""
        base = out_dir.resolve()
        rp = p.resolve()
        if base not in rp.parents and rp != base:
            return None, 0, ""
        size = p.stat().st_size
        h = hashlib.sha256()
        head = bytearray()
        with p.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                if len(head) < max_bytes:
                    head.extend(chunk[: max_bytes - len(head)])
        return bytes(head), size, h.hexdigest()[:12]
    except OSError:
        return None, 0, ""


def _es_binario(rel: str, raw: bytes) -> bool:
    if Path(rel).suffix.lower() in _BINARY_EXT:
        return True
    return b"\x00" in raw[:4096]


_CONTAINER_OUT_RE = re.compile(r"^/?run/aegis/out/")
_EV_COMMENT_RE = re.compile(r"\s+(?:\([^)]*\)|[—–]\s+.*)$")


def normalizar_ruta_evidencia(rel: str, out_dir: Path | None = None, fid: str = "") -> str:
    """Normaliza rutas de evidencia quitando /run/aegis/out/ y comentarios finales '(nota)'.
    Si la ruta literal existe tal cual bajo out_dir, la respeta."""
    raw = str(rel or "").strip()
    if not raw:
        return ""
    if out_dir is not None:
        try:
            lit = out_dir / raw
            if not Path(raw).is_absolute() and not lit.is_symlink() and lit.is_file():
                base = out_dir.resolve()
                if base in lit.resolve().parents:
                    return raw
        except OSError:
            pass
    cleaned = _EV_COMMENT_RE.sub("", raw).strip().strip("`'\"")
    cleaned = _CONTAINER_OUT_RE.sub("", cleaned).lstrip("/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if out_dir is not None:
        from internal.telemetry import resolve_evidence_rel
        resolved = resolve_evidence_rel(out_dir, raw, fid)
        if resolved:
            return resolved
    return cleaned or raw


def _pick_pocs_y_evidencias(f: dict, out_dir: Path) -> tuple[list[str], list[str]]:
    """Separa scripts/PoCs de archivos de salida/evidencia sin descartar PoCs por límite de 2."""
    fid = str(f.get("id") or "").strip()
    rels: list[str] = []
    seen: set[str] = set()
    for x in (f.get("evidence") or []):
        if not isinstance(x, str) or not x.strip():
            continue
        norm = normalizar_ruta_evidencia(x, out_dir, fid)
        if norm and norm not in seen:
            rels.append(norm)
            seen.add(norm)
    # También detectar PoCs en findings/F-xxx/ aunque el agente no los listara en evidence
    if fid:
        fdir = out_dir / "findings" / fid
        if fdir.is_dir() and not fdir.is_symlink():
            for child in sorted(fdir.iterdir()):
                if child.is_file() and not child.is_symlink():
                    rel = f"findings/{fid}/{child.name}"
                    if rel not in seen and es_archivo_poc(rel):
                        rels.append(rel)
                        seen.add(rel)

    pocs = [r for r in rels if es_archivo_poc(r)]
    outs = [r for r in rels if not es_archivo_poc(r)]

    # Priorizar salidas más útiles (user.txt, root.txt, proof, whoami, config, status)
    prefer = ("user.txt", "root.txt", "proof", "rce", "whoami", "config", "status", "version", "suid")
    def _rank(rel: str) -> tuple[int, str]:
        name = Path(rel).name.lower()
        for i, key in enumerate(prefer):
            if key in name:
                return (i, rel)
        return (len(prefer) + 1, rel)

    outs.sort(key=_rank)
    return pocs[:3], outs[:3]


def _extracto_salida(text: str, limit: int = 24) -> str:
    """Extracto de archivo de salida/evidencia preservando contexto y SIN censurar secretos."""
    lines = [ln for ln in text.replace("\x00", "").splitlines() if ln.strip()]
    useful = [ln for ln in lines if not _SKIP_EV.search(ln)] or lines
    if not useful:
        return "(archivo vacío)"
    if len(useful) <= limit:
        return "\n".join(useful)[:5000]
    # Si hay líneas de señal (_HIT_EV), mantener ventana de contexto alrededor de los primeros hits
    hit_idx = [i for i, ln in enumerate(useful) if _HIT_EV.search(ln)]
    if hit_idx:
        chosen: list[int] = []
        chosen_set: set[int] = set()
        for idx in hit_idx:
            for j in range(max(0, idx - 2), min(len(useful), idx + 3)):
                if j not in chosen_set:
                    chosen.append(j)
                    chosen_set.add(j)
                if len(chosen) >= limit:
                    break
            if len(chosen) >= limit:
                break
        chosen.sort()
        out_lines = []
        prev = -1
        for j in chosen:
            if prev >= 0 and j > prev + 1:
                out_lines.append("…")
            out_lines.append(useful[j])
            prev = j
        if chosen[-1] < len(useful) - 1:
            out_lines.append("…")
        return "\n".join(out_lines)[:5000]
    return ("\n".join(useful[:limit]) + "\n…")[:5000]


def render_evidencia_hallazgo(
    out_dir: Path,
    f: dict,
    *,
    max_poc_lines: int = 200,
    max_poc_bytes: int = 12288,
) -> tuple[str, str]:
    """Devuelve (bloque_pocs_md, bloque_evidencias_md).
    Las PoCs se embeben completas hasta max_poc_lines (nunca truncadas a 1 línea por _HIT_EV)."""
    pocs, outs = _pick_pocs_y_evidencias(f, out_dir)
    poc_blocks: list[str] = []
    ev_blocks: list[str] = []

    for rel in pocs:
        raw, size, sha = _safe_stat_and_bytes(out_dir, rel, max_poc_bytes + 4096)
        if raw is None:
            continue
        if _es_binario(rel, raw):
            poc_blocks.append(f"**`{rel}`** — archivo binario ({size:,} B · SHA-256 prefijo `{sha}`, incluido en el paquete ZIP).")
            continue
        text = raw.decode("utf-8", errors="replace").rstrip("\n")
        lines = text.splitlines()
        truncated = len(lines) > max_poc_lines or size > max_poc_bytes
        if truncated:
            body = "\n".join(lines[:max_poc_lines])
            if len(body) > max_poc_bytes:
                body = body[:max_poc_bytes].rsplit("\n", 1)[0]
            note = f"\n# ... [truncado a {max_poc_lines} líneas ({size:,} B · SHA-256 prefijo {sha}); archivo completo en `{rel}` y en el paquete ZIP]"
            body = body + note
        else:
            body = text
        lang = _POC_LANG.get(Path(rel).suffix.lower(), "")
        poc_blocks.append(f"**`{rel}`** ({len(lines)} líneas)\n\n{bloque_cercado(body, lang)}")

    for rel in outs:
        raw, size, sha = _safe_stat_and_bytes(out_dir, rel, 65536)
        if raw is None:
            ev_blocks.append(f"**`{rel}`** — _(archivo no encontrado en disco)_")
            continue
        if _es_binario(rel, raw):
            ev_blocks.append(f"**`{rel}`** — archivo binario ({size:,} B · SHA-256 prefijo `{sha}`, incluido en el paquete ZIP).")
            continue
        text = raw.decode("utf-8", errors="replace")
        snippet = _extracto_salida(text, limit=24)
        ev_blocks.append(f"**`{rel}`**\n\n{bloque_cercado(snippet, '')}")

    return "\n\n".join(poc_blocks), "\n\n".join(ev_blocks)
