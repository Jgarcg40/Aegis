"""Markdown → HTML / PDF con Chromium headless en un contenedor efímero del runner."""
from __future__ import annotations

import html
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

_FENCE_RE = re.compile(r"^(`{3,})(.*)$")
_SEV_CELL = frozenset({"critical", "high", "medium", "low", "info"})
_STATUS_CELL = frozenset({"proven", "refuted", "suspected"})


def _safe_url(u: str) -> str:
    t = (u or "").strip()
    if not (re.match(r"^(?:https?:|mailto:)", t, re.I) or t.startswith(("/", "#", "."))):
        return ""
    return re.sub(r'["\'\s]', "", t)


def _heading_id(text: str) -> str:
    m = re.search(r"\b(F-\d+)\b", text, re.I)
    if m:
        return m.group(1).lower()
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:64]


def _inline(s: str) -> str:
    s = html.escape(s, quote=False)
    # Proteger tramos entre backticks antes de procesar negrita/cursiva/enlaces.
    code_slots: list[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        code_slots.append(f"<code>{m.group(1)}</code>")
        return f"\x00CODE{len(code_slots) - 1}\x00"

    s = re.sub(r"`([^`]+)`", _stash_code, s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(^|[^*])\*([^*\n]+)\*", r"\1<em>\2</em>", s)

    def _link(m: re.Match[str]) -> str:
        label, url = m.group(1), m.group(2)
        href = _safe_url(url)
        if not href:
            return label
        if href.startswith("#"):
            return f'<a href="{href}">{label}</a>'
        return f'<a href="{href}" target="_blank" rel="noopener">{label}</a>'

    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _link, s)
    for idx, slot in enumerate(code_slots):
        s = s.replace(f"\x00CODE{idx}\x00", slot)
    return s


def _cells(s: str) -> list[str]:
    s = s.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _cell_html(c: str) -> str:
    low = c.strip().strip("`").lower()
    if low in _SEV_CELL:
        return f'<span class="badge sev-{low}">{html.escape(low)}</span>'
    if low in _STATUS_CELL:
        return f'<span class="badge st-{low}">{html.escape(low)}</span>'
    return _inline(c)


def _md_to_html(md: str) -> str:
    """Subconjunto de markdown que usan los informes de Aegis (vallas dinámicas >=3 backticks)."""
    lines = md.split("\n")
    out: list[str] = []
    valla = ""
    list_tag = ""

    def close_list() -> None:
        nonlocal list_tag
        if list_tag:
            out.append(f"</{list_tag}>")
            list_tag = ""

    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.lstrip()
        fm = _FENCE_RE.match(s)
        if fm:
            if not valla:
                close_list()
                valla = fm.group(1)
                rest = fm.group(2).strip().split()
                lang = re.sub(r"[^a-zA-Z0-9_+-]", "", rest[0]) if rest else ""
                cls = f' class="lang-{lang}"' if lang else ""
                out.append(f"<pre><code{cls}>")
                i += 1
                continue
            elif s.strip() == "`" * len(s.strip()) and len(s.strip()) >= len(valla):
                out.append("</code></pre>")
                valla = ""
                i += 1
                continue
        if valla:
            out.append(html.escape(raw) + "\n")
            i += 1
            continue
        if raw.strip() == "":
            i += 1
            continue
        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", raw):
            close_list()
            out.append("<hr>")
            i += 1
            continue
        if "|" in raw and i + 1 < len(lines) and "-" in lines[i + 1] and re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            close_list()
            head = _cells(raw)
            t = "<table><thead><tr>" + "".join(f"<th>{_inline(h)}</th>" for h in head) + "</tr></thead><tbody>"
            i += 2
            while i < len(lines) and "|" in lines[i] and lines[i].strip() != "":
                t += "<tr>" + "".join(f"<td>{_cell_html(c)}</td>" for c in _cells(lines[i])) + "</tr>"
                i += 1
            out.append(t + "</tbody></table>")
            continue
        h = re.match(r"^(#{1,6})\s+(.*)$", raw)
        if h:
            close_list()
            n = len(h.group(1))
            hid = _heading_id(h.group(2))
            id_attr = f' id="{hid}"' if hid else ""
            out.append(f"<h{n}{id_attr}>{_inline(h.group(2))}</h{n}>")
            i += 1
            continue
        bq = re.match(r"^\s*>\s?(.*)$", raw)
        if bq:
            close_list()
            out.append(f"<blockquote>{_inline(bq.group(1))}</blockquote>")
            i += 1
            continue
        ol = re.match(r"^\s*\d+[.)]\s+(.*)$", raw)
        if ol:
            if list_tag != "ol":
                close_list()
                out.append("<ol>")
                list_tag = "ol"
            out.append(f"<li>{_inline(ol.group(1))}</li>")
            i += 1
            continue
        ul = re.match(r"^\s*[-*]\s+(.*)$", raw)
        if ul:
            if list_tag != "ul":
                close_list()
                out.append("<ul>")
                list_tag = "ul"
            out.append(f"<li>{_inline(ul.group(1))}</li>")
            i += 1
            continue
        close_list()
        out.append(f"<p>{_inline(raw)}</p>")
        i += 1
    if valla:
        out.append("</code></pre>")
    close_list()
    return "".join(out)


_PDF_CSS = (
    "*{box-sizing:border-box}"
    "body{margin:0;background:#f7f5ef;color:#1e2228;font:14px/1.65 'Source Sans 3',system-ui,-apple-system,Segoe UI,Arial,sans-serif}"
    ".sheet{max-width:860px;margin:20px auto;padding:28px 34px 44px;background:#fff;border:1px solid #e2ddd0;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.04)}"
    ".bar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;padding-bottom:10px;border-bottom:2px solid #b8742e}"
    ".bar .who{font:700 18px/1.2 'Archivo Narrow','Arial Narrow',Arial,sans-serif;letter-spacing:.14em;text-transform:uppercase;color:#b8742e}"
    ".bar .rid{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:#6a6f77}"
    ".bar .print-btn{background:#b8742e;color:#fff;border:0;border-radius:5px;padding:6px 12px;font-size:12.5px;font-weight:600;cursor:pointer}"
    ".bar .print-btn:hover{background:#9a5f22}"
    "h1,h2,h3,h4{font-family:'Archivo Narrow','Arial Narrow',Arial,sans-serif;line-height:1.25;margin:22px 0 9px;break-after:avoid;page-break-after:avoid}"
    "h1{font-size:24px;color:#14171c}h2{font-size:18.5px;border-bottom:1px solid #d8d2c4;padding-bottom:5px;color:#1d2229}h3{font-size:15.5px;color:#262c34}"
    "h4{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#6a6f77}"
    "p{margin:9px 0}ul,ol{margin:9px 0;padding-left:22px}li{margin:4px 0}"
    "code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85em;background:#efeadd;color:#7a3d12;border:1px solid #ddd6c7;border-radius:4px;padding:1px 5px;overflow-wrap:anywhere;word-break:break-word}"
    "pre{background:#181b16;color:#ebe8de;border-radius:6px;padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;line-height:1.48;margin:10px 0}"
    "pre code{background:none;border:0;color:inherit;padding:0;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}"
    "table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px;table-layout:auto}"
    "tr,blockquote{break-inside:avoid;page-break-inside:avoid}"
    "th,td{border:1px solid #d8d2c4;padding:6px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere;word-break:break-word}"
    "th{background:#f1ede2;font-weight:600;color:#2c313a}"
    ".badge{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}"
    ".sev-critical{background:#fde8e8;color:#9b1c1c;border:1px solid #f8b4b4}"
    ".sev-high{background:#feecdc;color:#9a3412;border:1px solid #fdba8c}"
    ".sev-medium{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}"
    ".sev-low{background:#e1effe;color:#1e429f;border:1px solid #a4cafe}"
    ".sev-info{background:#eceae4;color:#4b5563;border:1px solid #d4cfc3}"
    ".st-proven{background:#def7ec;color:#03543f;border:1px solid #84e1bc}"
    ".st-refuted{background:#f3f4f6;color:#4b5563;border:1px solid #d1d5db}"
    ".st-suspected{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}"
    "a{color:#b8742e;text-decoration:none}a:hover{text-decoration:underline}"
    "blockquote{margin:10px 0;padding:8px 14px;border-left:3px solid #b8742e;background:#f5f1e6;color:#4a4f57}"
    "hr{border:0;border-top:1px solid #d8d2c4;margin:20px 0}"
    "@page{size:A4;margin:14mm 12mm}"
    "@media print{body{background:#fff}.sheet{max-width:none;margin:0;padding:0;border:0;box-shadow:none}.bar .print-btn{display:none}pre{border:1px solid #ccc;white-space:pre-wrap}}"
)


def report_print_html(run_id: str, md: str, *, standalone: bool = False, title: str = "") -> str:
    body = _md_to_html(md or "")
    doc_title = title.strip() or f"Aegis · Informe {run_id}"
    btn = '<button class="print-btn" onclick="window.print()">Imprimir / Guardar PDF</button>' if standalone else ""
    return (
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(doc_title)}</title><style>{_PDF_CSS}</style></head>"
        '<body><div class="sheet"><div class="bar">'
        f'<span class="who">Aegis</span><span class="rid">{html.escape(run_id)}</span>{btn}</div>'
        f"<main>{body}</main></div></body></html>"
    )


def render_report_pdf(run_id: str, md: str, image: str = "aegis-runner:latest") -> bytes:
    """Imprime el informe a PDF con el Chromium de la imagen del runner. Devuelve los bytes."""
    if not (md or "").strip():
        raise ValueError("informe vacío")
    tmp = Path(tempfile.mkdtemp(prefix="aegis-pdf-"))
    try:
        (tmp / "in.html").write_text(report_print_html(run_id, md), encoding="utf-8")
        cmd = [
            "docker", "run", "--rm", "--network", "none",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "HOME=/w", "-v", f"{tmp}:/w", "--entrypoint", "chromium", image,
            "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
            "--no-pdf-header-footer", "--virtual-time-budget=6000",
            "--run-all-compositor-stages-before-draw",
            "--print-to-pdf=/w/out.pdf", "/w/in.html",
        ]
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
        pdf = tmp / "out.pdf"
        if pdf.is_file() and pdf.stat().st_size > 0:
            return pdf.read_bytes()
        err = (proc.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(err[-400:] or "chromium no generó el PDF")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
