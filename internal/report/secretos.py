"""Extracción determinista y verificación contra disco de secretos y credenciales en claro.

Regla de oro: ningún secreto entra en el informe si no existe literalmente en disco
(identidades, loot, engagement.json o evidencia de findings/F-xxx/). El LLM puede señalar
candidatos, pero Aegis solo los acepta si cumplen longitud mínima (>=8) y nombre + valor
aparecen en la misma línea en disco. Las claves propias de Aegis se excluyen siempre.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{40,16000}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

# Pares clave=valor, define('CLAVE', 'VALOR') o $config['des_key'] = 'VALOR' en configs/env volcados.
_ENV_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API Key", re.compile(r"\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|LITELLM_MASTER_KEY|MASTER_KEY|API_KEY|STRIPE_SECRET_KEY)\s*[=:]\s*['\"]?([A-Za-z0-9_\-.:/+=]{12,180})['\"]?")),
    ("Salt / Clave criptográfica", re.compile(r"(?:define\(\s*['\"]|\$config\[\s*['\"]|\b)(SECRET_SALT|APP_KEY|JWT_SECRET|SECRET_KEY|ENCRYPTION_KEY|des_key)\s*['\"]?\]?\s*(?:,|=>|=|:)\s*['\"]?([A-Za-z0-9_\-.:/+=!$@#%^&*]{8,180})['\"]?", re.I)),
    ("Credencial de BD", re.compile(r"(?:define\(\s*['\"]|\$config\[\s*['\"]|\b)(DBPASS|DB_PASS|DB_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|DATABASE_PASSWORD)\s*['\"]?\]?\s*(?:,|=>|=|:)\s*['\"]?([^\s'\"\);,]{4,120})['\"]?", re.I)),
    # DSN solo si lleva credenciales explícitas user:pass@host (nunca mongodb://127.0.0.1 sin auth).
    ("DSN de BD", re.compile(r"\b((?:mysql|postgres|postgresql|mongodb|redis)://[^/\s:'\"@]{1,64}:[^/\s'\"@]{1,128}@[^\s'\"<>]{4,160})", re.I)),
    ("Token / API Key", re.compile(r"\b((?:sk-[A-Za-z0-9_\-]{20,160}|ghp_[A-Za-z0-9]{20,100}|gho_[A-Za-z0-9]{20,100}|AKIA[0-9A-Z]{16}))\b")),
]

_PLACEHOLDERS = frozenset({
    "changeme", "password", "your_api_key", "secret", "example", "placeholder",
    "xxxxxxxx", "redacted", "[redactado]", "null", "none", "true", "false",
    "localhost", "127.0.0.1", "change_me", "your-secret-key",
    # Hashes vacíos conocidos (LM vacío y NTLM vacío): nunca son flags ni secretos válidos
    "aad3b435b51404eeaad3b435b51404ee",
    "31d6cfe0d16ae931b73c59d7e0c089c0",
})

_FLAG_NAMES = frozenset({"user.txt", "root.txt", "flag.txt", "proof.txt", "local.txt"})
_FLAG_NAME_RE = re.compile(r"^(?:flag|user|root|proof|local)[-_a-z0-9]*\.txt$", re.I)
_FLAG_WRAPPED_RE = re.compile(r"^[A-Za-z0-9_-]{2,16}\{[^\s{}]{4,120}\}$")

_AEGIS_ENV_KEYS = (
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CURSOR_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY",
    "GROQ_API_KEY", "LITELLM_API_KEY", "AEGIS_TOKEN", "AEGIS_API_TOKEN",
)


_SECRET_LEAF_KEY = re.compile(
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"auth[_-]?token|session[_-]?token|bearer|jwt|token|secret|password|passwd|cookie|key)$",
    re.I,
)
_SKIP_BRANCH_KEYS = frozenset({"scopes", "permissions", "sandbox", "settings", "preferences", "models", "features"})


def _recoger_cadenas_json(obj: Any, out: set[str]) -> None:
    """Recoge únicamente valores hoja cuya clave directa sea un token/clave/secreto.
    Evita recoger ajustes benignos (p. ej. scopes de OAuth o sandbox.networkAccess)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k).strip()
            kl = ks.lower()
            if kl in _SKIP_BRANCH_KEYS:
                continue
            if isinstance(v, str):
                s = v.strip()
                if len(s) >= 16 and not s.startswith(("/", "http://", "https://")) and _SECRET_LEAF_KEY.search(ks):
                    out.add(s)
            elif isinstance(v, (dict, list)):
                _recoger_cadenas_json(v, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _recoger_cadenas_json(item, out)


def _rutas_credenciales_aegis(out_dir: Path | None = None) -> list[Path]:
    """Rutas reales donde Aegis y sus harnesses (Claude, Cursor, OpenCode, Codex) guardan credenciales."""
    home = Path.home()
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local" / "share"))
    rutas: list[Path] = [
        home / ".claude" / ".credentials.json",
        xdg_cfg / "cursor" / "auth.json",
        home / ".config" / "cursor" / "auth.json",
        home / ".cursor" / "cli-config.json",
        home / ".cache" / "aegis" / "cursor-home" / ".cursor" / "cli-config.json",
        xdg_data / "opencode" / "auth.json",
        home / ".local" / "share" / "opencode" / "auth.json",
        xdg_cfg / "opencode" / "auth.json",
        home / ".codex" / "auth.json",
    ]
    # Usar también los helpers propios de Aegis por si hay rutas personalizadas (CLAUDE_CONFIG_DIR, CODEX_HOME, etc.)
    try:
        from internal.claude import host_claude_home
        rutas.append(host_claude_home() / ".credentials.json")
    except Exception:
        pass
    try:
        from internal.cursorcli import auth_dir
        rutas.append(auth_dir() / "auth.json")
    except Exception:
        pass
    try:
        from internal.codex import host_codex_home
        rutas.append(host_codex_home() / "auth.json")
    except Exception:
        pass
    try:
        from internal.auth import auth_path
        rutas.append(auth_path())
    except Exception:
        pass
    cfg_dir = xdg_cfg / "aegis"
    if cfg_dir.is_dir():
        rutas.extend(sorted(cfg_dir.glob("*.json")))
    if out_dir is not None:
        for fname in (".cursor-cli-config.json", ".conscience-backend.json", ".ssh-jump.json"):
            rutas.append(out_dir / fname)
    # Deduplicar preservando orden
    seen: set[str] = set()
    uniq: list[Path] = []
    for p in rutas:
        k = str(p)
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


def claves_propias_aegis(
    out_dir: Path | None = None,
    *,
    extra_paths: list[Path] | None = None,
) -> set[str]:
    """Claves y tokens propios de Aegis y de los harnesses del host. Solo viven en memoria
    para comparación y censura; nunca se imprimen ni serializan."""
    propias: set[str] = set()
    for k, v in os.environ.items():
        val = (v or "").strip()
        if len(val) < 12:
            continue
        if k in _AEGIS_ENV_KEYS or k.endswith(("_API_KEY", "_SECRET_KEY", "_ACCESS_TOKEN")):
            propias.add(val)
    rutas = _rutas_credenciales_aegis(out_dir) + list(extra_paths or [])
    for p in rutas:
        if p.is_file() and not p.is_symlink():
            try:
                _recoger_cadenas_json(json.loads(p.read_text(encoding="utf-8", errors="replace")), propias)
            except Exception:
                pass
    return propias


# Alias interno compatible
_claves_propias_aegis = claves_propias_aegis


def censurar_claves_aegis(texto: str, propias: set[str]) -> str:
    """Reemplaza cualquier aparición literal de una credencial propia de Aegis/harness en texto
    (informe, extractos de evidencia, PoCs o ficheros de texto del ZIP). No toca secretos del objetivo."""
    if not texto or not propias:
        return texto
    out = texto
    for own in sorted(propias, key=len, reverse=True):
        if len(own) >= 12 and own in out:
            out = out.replace(own, "[credencial propia de Aegis omitida]")
    return out


def censurar_objeto_aegis(obj: Any, propias: set[str]) -> Any:
    """Censura recursivamente cadenas en estructuras JSON (report.json) contra claves propias de Aegis."""
    if not propias:
        return obj
    if isinstance(obj, str):
        return censurar_claves_aegis(obj, propias)
    if isinstance(obj, list):
        return [censurar_objeto_aegis(x, propias) for x in obj]
    if isinstance(obj, dict):
        return {k: censurar_objeto_aegis(v, propias) for k, v in obj.items()}
    return obj


def _es_clave_propia(val: str, propias: set[str]) -> bool:
    v = (val or "").strip()
    if not v or not propias:
        return False
    for own in propias:
        if v == own:
            return True
        if len(own) >= 16 and len(v) >= 16 and (v in own or own in v):
            return True
    return False


def _safe_read_text(base: Path, path: Path, max_bytes: int = 65_536) -> str:
    """Lee texto bajo base sin seguir symlinks ni salir del directorio del run."""
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        resolved_base = base.resolve()
        resolved = path.resolve()
        if resolved_base not in resolved.parents and resolved != resolved_base:
            return ""
        if path.stat().st_size > max_bytes:
            with path.open("rb") as fh:
                raw = fh.read(max_bytes)
            return raw.decode("utf-8", errors="replace")
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _valor_util(val: str) -> bool:
    v = (val or "").strip()
    if len(v) < 4 or len(v) > 16000:
        return False
    low = v.lower()
    if low in _PLACEHOLDERS or low.startswith(("http://", "https://", "/usr/", "/etc/", "/var/", "/home/")):
        return False
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", v) or v.startswith(("{{", "<%", "%s")):
        return False
    if v.endswith(("...", "…")) or "..." in v:
        return False
    if re.match(r"^(?:os\.getenv|os\.environ|process\.env|settings_service\.|self\.|config\.|ctx\.|req\.|env\.)", v):
        return False
    if re.search(r"^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*", v) and not v.startswith(("mysql://", "postgres://", "postgresql://", "mongodb://", "redis://")):
        return False
    return True


def _corpus_disco(out_dir: Path, findings: list[dict]) -> list[tuple[str, str]]:
    """Lista (origen, texto) de ficheros de findings/, loot/ y accounts/engagement."""
    out: list[tuple[str, str]] = []
    seen: set[Path] = set()

    def _add(rel: str, p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            return
        if rp in seen:
            return
        txt = _safe_read_text(out_dir, p)
        if txt:
            seen.add(rp)
            out.append((rel, txt))

    for f in findings:
        fid = str(f.get("id") or "")
        for ev in f.get("evidence") or []:
            if isinstance(ev, str) and ev.strip():
                _add(f"{fid}:{ev}", out_dir / ev)
        if fid:
            fdir = out_dir / "findings" / fid
            if fdir.is_dir() and not fdir.is_symlink():
                for child in sorted(fdir.iterdir()):
                    if child.is_file() and not child.is_symlink():
                        _add(f"{fid}:findings/{fid}/{child.name}", child)
            fjson = out_dir / "findings" / f"{fid}.json"
            if fjson.is_file():
                _add(f"{fid}:findings/{fid}.json", fjson)

    loot = out_dir / "loot"
    if loot.is_dir() and not loot.is_symlink():
        for child in sorted(loot.iterdir()):
            if child.is_file() and not child.is_symlink():
                _add(f"loot/{child.name}", child)

    for fname in ("accounts.json", "engagement.json"):
        p = out_dir / fname
        if p.is_file():
            _add(fname, p)

    return out


def _origin_fid(tag: str) -> str:
    m = re.match(r"^(F-\d+):", tag)
    return m.group(1) if m else ""


def _md_cell(s: str) -> str:
    return (s or "—").replace("|", "\\|").replace("\r", "").replace("\n", " ").strip() or "—"


def _ctf_slot_names(out_dir: Path) -> set[str]:
    names: set[str] = set()
    p = out_dir / "ctf.json"
    if p.is_file() and not p.is_symlink():
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            for s in (data.get("slots") or []) if isinstance(data, dict) else []:
                if isinstance(s, dict):
                    m = str(s.get("match") or "").strip()
                    if m:
                        names.add(Path(m).name.lower())
        except Exception:
            pass
    return names


def _es_fichero_flag_ctf(filename: str, content: str, slot_names: set[str]) -> bool:
    low = filename.lower()
    if low in slot_names or low in _FLAG_NAMES or _FLAG_NAME_RE.match(low):
        return True
    if _FLAG_WRAPPED_RE.match(content.strip()):
        return True
    return False


def _misma_linea_en_disco(name: str, val: str, corpus: list[tuple[str, str]]) -> str:
    """Verifica que val aparece literalmente en disco Y en la misma línea que name (o un token
    distintivo de name >=3 chars). Para PEM multilínea verifica el bloque completo."""
    if "BEGIN " in val and "PRIVATE KEY" in val:
        for tag, txt in corpus:
            if val in txt:
                return tag
        return ""
    tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_]{3,}", name or "") if t.lower() not in {"key", "val", "str", "txt", "the", "del", "con", "para"}]
    if not tokens and name and len(name.strip()) >= 3:
        tokens = [name.strip().lower()]
    if not tokens:
        return ""
    for tag, txt in corpus:
        if val not in txt:
            continue
        for line in txt.splitlines():
            if val in line:
                ll = line.lower()
                if any(tok in ll for tok in tokens):
                    return tag
    return ""


def extraer_secretos(
    out_dir: Path,
    findings: list[dict],
    identities: list[dict] | None = None,
    *,
    propuestos: list[dict] | None = None,
) -> list[dict[str, str]]:
    """Extrae secretos NO-login (API keys, salts, DBPASS, des_key, DSN con credenciales,
    PEM privadas en claro, tokens, flags CTF reales) verificados literalmente en disco."""
    ids = identities or []
    propias = _claves_propias_aegis(out_dir)
    account_secrets = {
        str(i.get("secret") or "").strip()
        for i in ids
        if isinstance(i, dict) and str(i.get("secret") or "").strip()
    }
    corpus = _corpus_disco(out_dir, findings)
    resultados: dict[str, dict[str, str]] = {}

    def _add_secret(stype: str, name: str, value: str, where: str, finding: str) -> None:
        v = (value or "").strip()
        if not _valor_util(v):
            return
        if _es_clave_propia(v, propias):
            return
        if v in account_secrets and stype not in {"Clave privada", "Flag CTF", "API Key"}:
            return
        key = v
        if key in resultados:
            cur = resultados[key]
            if finding and finding not in cur["finding"].split(", "):
                cur["finding"] = ", ".join(x for x in (cur["finding"], finding) if x and x != "—") or "—"
            if not cur["name"] or cur["name"] == "—":
                cur["name"] = name or "—"
            return
        resultados[key] = {
            "type": stype or "Secreto",
            "name": name or "—",
            "value": v,
            "where": where or "—",
            "finding": finding or "—",
        }

    # 1. Flags CTF reales en loot/ (solo slots de ctf.json, nombres de flag o formato FLAG{...})
    slot_names = _ctf_slot_names(out_dir)
    loot = out_dir / "loot"
    if loot.is_dir() and not loot.is_symlink():
        for child in sorted(loot.iterdir()):
            if child.is_file() and not child.is_symlink() and child.name.endswith(".txt"):
                txt = _safe_read_text(out_dir, child, max_bytes=4096).strip()
                if not txt or len(txt) > 160 or "\n" in txt:
                    continue
                if not _es_fichero_flag_ctf(child.name, txt, slot_names):
                    continue
                fid = ""
                for f in findings:
                    if txt in json.dumps(f, ensure_ascii=False):
                        fid = str(f.get("id") or "")
                        if str(f.get("kind") or "").lower() == "flag":
                            break
                _add_secret("Flag CTF", child.name, txt, f"loot/{child.name}", fid or "—")

    # 2. Claves privadas PEM (en claro) y secretos de configuración en evidencias de findings/
    for tag, txt in corpus:
        if tag in {"accounts.json", "engagement.json"} or tag.endswith(".json"):
            continue
        fid = _origin_fid(tag)
        rel = tag.split(":", 1)[1] if ":" in tag else tag
        for m in _PEM_RE.finditer(txt):
            pem = m.group(0).strip()
            _add_secret("Clave privada", Path(rel).name, pem, rel, fid or "—")
        # No aplicar _ENV_PATTERNS sobre código fuente PoC (.py/.js/.c/.go/.rb); sí sobre .php/.txt/.conf/.cfg/.env/.log
        if Path(rel).suffix.lower() in {".py", ".js", ".ts", ".c", ".h", ".cpp", ".go", ".rb"}:
            continue
        for stype, rx in _ENV_PATTERNS:
            for m in rx.finditer(txt):
                if m.lastindex and m.lastindex >= 2:
                    kname, kval = m.group(1).strip(), m.group(2).strip()
                else:
                    kname, kval = stype, m.group(1).strip()
                if len(kval) < 6:
                    continue
                _add_secret(stype, kname, kval, rel, fid or "—")

    # 3. Candidatos propuestos (por findings/*.json o por el redactor LLM):
    # Protecciones estrictas: len >= 8, no es clave propia de Aegis, y nombre + valor
    # deben aparecer literalmente en la MISMA LÍNEA en disco.
    cands: list[dict] = []
    for f in findings:
        raw_s = f.get("secrets")
        if isinstance(raw_s, list):
            for item in raw_s:
                if isinstance(item, dict):
                    cands.append({**item, "finding": item.get("finding") or f.get("id") or ""})
    if isinstance(propuestos, list):
        for item in propuestos:
            if isinstance(item, dict):
                cands.append(item)

    if cands:
        for c in cands:
            val = str(c.get("value") or "").strip()
            cname = str(c.get("name") or "").strip()
            if len(val) < 8 or not _valor_util(val) or _es_clave_propia(val, propias):
                continue
            matched_tag = _misma_linea_en_disco(cname, val, corpus)
            if not matched_tag:
                continue
            fid = str(c.get("finding") or _origin_fid(matched_tag) or "—").strip()
            rel = str(c.get("where") or (matched_tag.split(":", 1)[1] if ":" in matched_tag else matched_tag)).strip()
            _add_secret(
                str(c.get("type") or "Secreto").strip(),
                cname or "—",
                val,
                rel,
                fid,
            )

    order = {"Flag CTF": 0, "Clave privada": 1, "API Key": 2, "Credencial de BD": 3, "DSN de BD": 4, "Salt / Clave criptográfica": 5, "Token / API Key": 6}
    return sorted(resultados.values(), key=lambda r: (order.get(r["type"], 9), r["finding"], r["name"].lower()))


def tabla_cuentas_y_secretos_md(identities: list[dict], secretos: list[dict[str, str]]) -> str:
    """Tablas limpias y en claro de cuentas comprometidas, enumeradas y secretos extraídos."""
    got = [i for i in (identities or []) if isinstance(i, dict) and i.get("status") == "compromised"]
    enumed = [i for i in (identities or []) if isinstance(i, dict) and i.get("status") != "compromised"]
    parts: list[str] = []

    if got:
        parts.append("### 3.1 Cuentas comprometidas\n")
        rows = [
            "| Usuario | Host / Servicio | Vía | Privilegio | Secreto (en claro) | Hallazgo |",
            "|---------|-----------------|-----|------------|--------------------|----------|",
        ]
        for it in got:
            p = _md_cell(str(it.get("principal") or "—"))
            host = str(it.get("host") or "").strip()
            ip = str(it.get("ip") or "").strip()
            where = f"{host} ({ip})" if host and ip and host != ip else (host or ip or "—")
            via = _md_cell(str(it.get("via") or "—"))
            priv = _md_cell(str(it.get("priv") or "user"))
            fid = str(it.get("finding") or "").strip()
            fid_md = f"[`{fid}`](#{fid.lower()})" if re.fullmatch(r"F-\d+", fid) else _md_cell(fid or "—")
            secret = str(it.get("secret") or "").strip()
            if secret:
                sec_md = f"`{_md_cell(secret)}`"
            elif it.get("has_secret"):
                sec_md = "obtenida (ver evidencia)"
            else:
                sec_md = "— (acceso por sesión/RCE)"
            rows.append(f"| `{p}` | `{_md_cell(where)}` | {via} | {priv} | {sec_md} | {fid_md} |")
        parts.append("\n".join(rows))
    else:
        parts.append("_No se comprometieron cuentas de usuario en este engagement._")

    if enumed:
        names = []
        seen_e: set[str] = set()
        for it in enumed:
            u = str(it.get("principal") or "").strip()
            if u and u.lower() not in seen_e:
                seen_e.add(u.lower())
                names.append(f"`{u}`")
        if names:
            shown = ", ".join(names[:25])
            extra = f" (+{len(names) - 25} más)" if len(names) > 25 else ""
            parts.append(f"### 3.2 Cuentas enumeradas ({len(names)})\n\n{shown}{extra}")

    if secretos:
        inline_sec = [s for s in secretos if "\n" not in s["value"] and s["type"] != "Clave privada"]
        pem_sec = [s for s in secretos if "\n" in s["value"] or s["type"] == "Clave privada"]
        sec_blocks: list[str] = ["### 3.3 Secretos y material sensible extraído (en claro)\n"]
        if inline_sec:
            rows = [
                "| Tipo | Identificador | Valor (en claro) | Origen | Hallazgo |",
                "|------|---------------|------------------|--------|----------|",
            ]
            for s in inline_sec:
                fid = s.get("finding") or "—"
                fid_md = ", ".join(
                    f"[`{x}`](#{x.lower()})" if re.fullmatch(r"F-\d+", x) else _md_cell(x)
                    for x in [p.strip() for p in fid.split(",") if p.strip()]
                ) or "—"
                rows.append(
                    f"| {_md_cell(s['type'])} | `{_md_cell(s['name'])}` | `{_md_cell(s['value'])}` | `{_md_cell(s['where'])}` | {fid_md} |"
                )
            sec_blocks.append("\n".join(rows))
        for s in pem_sec:
            val = s["value"]
            valla = "`" * max(3, max((len(m) for m in re.findall(r"`+", val)), default=0) + 1)
            sec_blocks.append(
                f"**{s['type']} — `{s['name']}`** (origen `{s['where']}`, hallazgo `{s['finding']}`)\n\n"
                f"{valla}text\n{val}\n{valla}"
            )
        parts.append("\n\n".join(sec_blocks))

    return "\n\n".join(parts)
