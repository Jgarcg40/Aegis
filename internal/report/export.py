"""Exportación del paquete reproducible (.zip): informe + findings/ sin logs ni symlinks."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from internal.report.pdf import report_print_html
from internal.report.secretos import censurar_claves_aegis, censurar_objeto_aegis, claves_propias_aegis

_FORBIDDEN_NAMES = frozenset({
    "console.log",
    "events.jsonl",
    ".serve",
    ".ssh-jump.json",
    ".cursor-cli-config.json",
    ".conscience-backend.json",
    "STEER.md",
    "STEER.last.md",
})


def _dentro_de(base: Path, path: Path) -> bool:
    try:
        rp = path.resolve()
        rb = base.resolve()
        return rb in rp.parents or rp == rb
    except OSError:
        return False


def construir_zip_informe(
    out_dir: Path,
    run_id: str,
    md: str,
    rep_json: dict | None = None,
    *,
    title: str = "",
    max_total_bytes: int = 50 * 1024 * 1024,
    max_file_bytes: int = 10 * 1024 * 1024,
) -> bytes:
    """Construye un ZIP reproducible en memoria con:
    - report.md, report.html (mismo conversor que PDF), report.json
    - accounts.json (si existe y no es symlink)
    - findings/** (recursivo, sin symlinks, sin SECRET_NAMES, con tope de tamaño)
    Nunca incluye console.log, events.jsonl ni .audit/."""
    propias = claves_propias_aegis(out_dir)

    def _scrub_bytes(raw: bytes) -> bytes:
        if not propias or not raw or b"\x00" in raw[:4096]:
            return raw
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw
        clean = censurar_claves_aegis(txt, propias)
        return clean.encode("utf-8") if clean != txt else raw

    buf = io.BytesIO()
    skipped: list[str] = []
    total_written = 0

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        clean_md = censurar_claves_aegis(md or "", propias)
        md_bytes = clean_md.encode("utf-8")
        zf.writestr("report.md", md_bytes)
        total_written += len(md_bytes)

        html_doc = report_print_html(run_id, clean_md, standalone=True, title=title)
        html_bytes = html_doc.encode("utf-8")
        zf.writestr("report.html", html_bytes)
        total_written += len(html_bytes)

        if isinstance(rep_json, dict) and rep_json:
            clean_js = censurar_objeto_aegis(rep_json, propias)
            js_bytes = (json.dumps(clean_js, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            zf.writestr("report.json", js_bytes)
            total_written += len(js_bytes)

        # accounts.json opcional si es fichero regular bajo out_dir
        acct = out_dir / "accounts.json"
        if acct.is_file() and not acct.is_symlink() and _dentro_de(out_dir, acct):
            try:
                sz = acct.stat().st_size
                if sz <= max_file_bytes and total_written + sz <= max_total_bytes:
                    raw = _scrub_bytes(acct.read_bytes())
                    zf.writestr("accounts.json", raw)
                    total_written += len(raw)
            except OSError:
                pass

        # findings/ recursivo, estricto anti-symlink y anti-traversal
        fdir = out_dir / "findings"
        if fdir.is_dir() and not fdir.is_symlink() and _dentro_de(out_dir, fdir):
            stack = [fdir]
            while stack:
                cur = stack.pop()
                try:
                    entries = sorted(cur.iterdir(), key=lambda x: x.name)
                except OSError:
                    continue
                for child in entries:
                    if child.is_symlink():
                        skipped.append(f"{child.relative_to(out_dir).as_posix()} (symlink omitido)")
                        continue
                    if child.name in _FORBIDDEN_NAMES or child.name.endswith(".serve"):
                        continue
                    if not _dentro_de(out_dir, child):
                        continue
                    if child.is_dir():
                        stack.append(child)
                        continue
                    if not child.is_file():
                        continue
                    rel = child.relative_to(out_dir).as_posix()
                    try:
                        sz = child.stat().st_size
                    except OSError:
                        continue
                    if sz > max_file_bytes:
                        skipped.append(f"{rel} ({sz:,} B > límite de archivo)")
                        continue
                    if total_written + sz > max_total_bytes:
                        skipped.append(f"{rel} ({sz:,} B > límite total del paquete)")
                        continue
                    try:
                        raw = _scrub_bytes(child.read_bytes())
                    except OSError:
                        continue
                    zf.writestr(rel, raw)
                    total_written += len(raw)

        if skipped:
            manifest = (
                "Algunos artefactos se omitieron por seguridad (symlinks) o límite de tamaño:\n\n"
                + "\n".join(f"- {s}" for s in skipped)
                + "\n"
            )
            zf.writestr("OMITIDOS.txt", manifest.encode("utf-8"))

    return buf.getvalue()
