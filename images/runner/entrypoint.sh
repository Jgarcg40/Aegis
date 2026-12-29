#!/bin/bash
set -euo pipefail

OUT=/run/aegis/out
BRIEF=/run/aegis/brief
WS=/workspace
PORT="${AEGIS_SERVE_PORT:-4096}"
MODEL="${AEGIS_MODEL:-}"
PROMPT="${AEGIS_PROMPT:-}"
HARNESS="${AEGIS_HARNESS:-opencode}"
PERSIST="${AEGIS_PERSIST:-0}"
CONT_PROMPT="${AEGIS_CONTINUE_PROMPT:-$PROMPT}"
BACKUP_MODEL="${AEGIS_BACKUP_MODEL:-}"
BACKUP_HARNESS="${AEGIS_BACKUP_HARNESS:-}"
PRIMARY_MODEL="${AEGIS_PRIMARY_MODEL:-$MODEL}"
PRIMARY_HARNESS="${AEGIS_PRIMARY_HARNESS:-$HARNESS}"
# Un solo cambio al respaldo por run (sin rebotes); el operador vuelve con Steer.
SWITCHED=0
SERVE_PID=""


if [[ -f "$OUT/.backup-used" ]]; then
  SWITCHED=1
  _bu_h=$(awk '{print $2}' "$OUT/.backup-used" 2>/dev/null || true)
  _bu_m=$(awk '{print $3}' "$OUT/.backup-used" 2>/dev/null || true)
  if [[ -n "$_bu_h" && -n "$_bu_m" ]]; then
    HARNESS="$_bu_h"
    MODEL="$_bu_m"
    export AEGIS_HARNESS="$HARNESS"
    export AEGIS_MODEL="$MODEL"
  fi
fi

start_ssh_jump() {
  local f="$OUT/.ssh-jump.json"
  [[ -f "$f" ]] || return 0
  python3 - "$f" "$OUT" <<'PY' || true
import json, os, subprocess, sys
from pathlib import Path
jump, out = Path(sys.argv[1]), Path(sys.argv[2])
try:
    data = json.loads(jump.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError):
    raise SystemExit(0)
host, user, password = data.get("host"), data.get("user"), data.get("password")
if not (host and user and password):
    raise SystemExit(0)
port = int(data.get("port") or 22)
socks = bool(data.get("socks"))
socks_port = int(data.get("socks_port") or 18080)
ask = Path("/tmp/aegis-ssh-ask")
ask.write_text('#!/bin/sh\nprintf \'%s\\n\' "$AEGIS_SSH_PASS"\n', encoding="utf-8")
ask.chmod(0o700)
env = os.environ.copy()
env["AEGIS_SSH_PASS"] = password
env["SSH_ASKPASS"] = str(ask)
env["SSH_ASKPASS_REQUIRE"] = "force"
env.setdefault("DISPLAY", ":0")
cmd = [
    "ssh", "-f", "-N",
    "-o", "BatchMode=no",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "PreferredAuthentications=password,keyboard-interactive",
    "-o", "PubkeyAuthentication=no",
    "-o", "ControlMaster=yes",
    "-o", "ControlPath=/tmp/aegis-cm-%r@%h:%p",
    "-o", "ControlPersist=4h",
    "-o", "ConnectTimeout=12",
    "-p", str(port),
    f"{user}@{host}",
]
if socks:
    cmd[2:2] = ["-D", f"127.0.0.1:{socks_port}"]
rc = subprocess.call(cmd, env=env)
if rc != 0:
    raise SystemExit(0)
if socks:
    # No ALL_PROXY: Claude/OpenCode no hablan socks5 (UnsupportedProxyProtocol).
    # wrap_main / proxychains y aegis-ssh usan el túnel.
    pc = Path("/etc/proxychains4.conf")
    try:
        pc.write_text(
            "strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 "
            f"{socks_port}\n",
            encoding="utf-8",
        )
    except OSError:
        pass
    (out / ".ssh-jump.socks").write_text(str(socks_port) + "\n", encoding="utf-8")
print("ssh-jump-ok", file=sys.stderr)
PY
  unset ALL_PROXY HTTP_PROXY HTTPS_PROXY all_proxy http_proxy https_proxy || true
  if [[ -f "$OUT/.ssh-jump.socks" ]]; then
    logc "[aegis] — salto SSH: SOCKS listo (herramientas, no el modelo) —"
  elif [[ -f "$f" ]]; then
    logc "[aegis] — salto SSH: ControlMaster —"
  fi
}

# Contadores del bucle de persistencia (globales; los usa should_continue).
ITER=0
FAST=0
DUR=0

logc() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$OUT/console.log"
}

start_ssh_jump

has_findings() {
  compgen -G "$OUT/findings"/F-*.json >/dev/null 2>&1
}

# Prórroga de cierre: flags CTF, timeout o primer cancelar. No cuenta en el KPI.
DOC_GRACE_S="${AEGIS_DOC_GRACE_S:-${AEGIS_CTF_DOC_GRACE_S:-480}}"
CTF_DOC_GRACE_S="$DOC_GRACE_S"
SETSID=()
command -v setsid >/dev/null 2>&1 && SETSID=(setsid)

ctf_complete() {
  [[ -f "$OUT/ctf.json" ]] || return 1
  if [[ -f "$WS/bin/aegis_engage.py" ]]; then
    AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" flags-done --out "$OUT" >/dev/null 2>&1
    return $?
  fi
  return 1
}

ctf_mark_complete() {
  if [[ ! -f "$OUT/.ctf-complete-at" ]]; then
    date +%s >"$OUT/.ctf-complete-at"
  fi
}

_doc_grace_stamp() {
  local t=""
  if [[ -f "$OUT/.doc-grace-at" ]]; then
    t=$(tr -d ' \n\r' <"$OUT/.doc-grace-at")
  elif [[ -f "$OUT/.ctf-complete-at" ]]; then
    t=$(tr -d ' \n\r' <"$OUT/.ctf-complete-at")
  fi
  t=${t%%.*}
  [[ "$t" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$t"
}

doc_grace_left() {
  [[ -f "$OUT/.doc-done" ]] && return 1
  local t now
  t=$(_doc_grace_stamp) || return 1
  now=$(date +%s)
  [[ "$now" =~ ^[0-9]+$ ]] || return 1
  [[ $((now - t)) -lt "$DOC_GRACE_S" ]]
}

ctf_grace_left() {
  doc_grace_left
}

write_close_doc_steer() {
  # continue_text mueve STEER.md; hay que reescribirlo en cada prórroga.
  # Mismo texto que CLOSE_DOC_STEER en internal/run (lo comprueba un test).
  cat >"$OUT/STEER.md" <<'EOF'
Comprobador de cierre. El ataque YA acabó. No abras otro vector ni toques el host: ni curl, ssh, nmap, redis-cli, PoC, login ni RCE. No re-demuestres nada.

Lee SOLO findings/, engagement.json y loot/. No leas console.log ni el código de Aegis (/workspace/bin, /opt/aegis, /usr/local/bin): el formato está aquí. No lances herramientas (searchsploit, hydra, crackeo o verificación de hashes) ni hagas copias (.doc-backup): corrige en su sitio.

En este orden, con prueba YA en disco:
1. Findings: reescribe las malas, crea las que falten, borra ruido. título, explain, proof. evidence = archivos reales en findings/F-xxx/. Sin archivo no es proven (suspected o bórrala). Una hipótesis descartada con prueba va con status=refuted.
2. accounts.json: lista JSON, un objeto por cuenta y host:
[{"principal": "alice", "host": "10.10.10.5", "via": "ssh", "priv": "user", "status": "compromised", "finding": "F-003", "secret": "Pass123!"},
 {"principal": "bob", "host": "10.10.10.5", "via": "enum", "priv": "user", "status": "enumerated", "finding": "F-001"}]
Comprometida = login/SSH/RCE/password de verdad. El censo (nxc --users, RID, /etc/passwd) va con status=enumerated y via=enum. secret solo si hay contraseña. Quita IPs, nombres o vías erróneos; si falta, añade. No edites engagement.json: Aegis lo alinea con accounts.json (pestaña Cuentas y §5).
3. report.agent.md en español:
## Ejecutivo
2–4 frases de lo demostrado.
## Narrativa
Cadena en orden, IDs F-xxx.
4. .doc-done (una línea: ok) y para.
EOF
  touch "$OUT/.doc-grace-steer" "$OUT/.ctf-doc-steer"
}

begin_doc_grace() {
  local why="${1:-timeout}"
  if [[ ! -f "$OUT/.doc-grace-at" ]]; then
    if [[ -f "$OUT/.ctf-complete-at" ]]; then
      tr -d ' \n' <"$OUT/.ctf-complete-at" >"$OUT/.doc-grace-at"
      echo >>"$OUT/.doc-grace-at"
    else
      date +%s >"$OUT/.doc-grace-at"
    fi
  fi
  if [[ ! -f "$OUT/.doc-grace-why" ]]; then
    printf '%s\n' "$why" >"$OUT/.doc-grace-why"
  fi
  write_close_doc_steer
  touch "$OUT/.pivot-new-session"
  if [[ ! -f "$OUT/.doc-grace-noted" ]]; then
    touch "$OUT/.doc-grace-noted"
    case "$why" in
      ctf)
        if [[ ! -f "$OUT/.ctf-doc-noted" ]]; then
          touch "$OUT/.ctf-doc-noted"
          logc "[aegis] — conciencia: Máquina terminada. Revisa, informa y cierra... —"
        fi
        ;;
      abort)
        logc "[aegis] — conciencia: Cierre pedido. Revisa, informa y cierra (tope ${DOC_GRACE_S}s). Cancelar otra vez corta ya. —"
        ;;
      *)
        logc "[aegis] — conciencia: Tiempo agotado. Revisa, informa y cierra (tope ${DOC_GRACE_S}s). —"
        ;;
    esac
  fi
}

write_ctf_doc_steer() {
  write_close_doc_steer
}

_sessioncap() {
  local cmd="$1"
  local py="$WS/bin/aegis_sessioncap.py"
  [[ -f "$py" ]] || return 1
  python3 "$py" "$cmd" "$OUT" >/dev/null 2>&1
}

looks_harness_broken() {
  _sessioncap harness
}

looks_auth_dead() {
  # OAuth Claude/Anthropic muerto. No login del target (sessioncap.py auth).
  _sessioncap auth
}

looks_quota() {
  # Saldo del proveedor. No billing/token-limit del target (sessioncap.py quota).
  _sessioncap quota
}

looks_usage_credits() {
  # Modelo que no entra en la suscripción («requires usage credits»).
  _sessioncap usage-credits
}

mark_quota_offset() {
  wc -c <"$OUT/console.log" 2>/dev/null | tr -d ' ' >"$OUT/.quota-off" || true
}

extend_timeout_by() {
  local add="${1:-0}"
  [[ "$add" =~ ^[0-9]+$ ]] || return 0
  [[ "$add" -gt 0 ]] || return 0
  if [[ -n "${AEGIS_TIMEOUT_EPOCH:-}" ]]; then
    AEGIS_TIMEOUT_EPOCH=$((AEGIS_TIMEOUT_EPOCH + add))
  fi
}

_own_out_flag() {
  local f
  for f in "$@"; do
    [[ -e "$f" ]] || continue
    if [[ -f "$OUT/console.log" ]]; then
      chown --reference="$OUT/console.log" "$f" 2>/dev/null || true
    fi
    chmod 664 "$f" 2>/dev/null || true
  done
}

_arm_limit_wait() {
  local until="$1" why="$2"
  local now wait
  now=$(date +%s)
  [[ "$until" =~ ^[0-9]+$ ]] || return 1
  wait=$((until - now))
  if [[ "$wait" -lt 5 ]]; then
    return 1
  fi
  mkdir -p "$OUT"
  echo session >"$OUT/.pause-reason"
  echo "$until" >"$OUT/.session-resume-at"
  _own_out_flag "$OUT/.pause-reason" "$OUT/.session-resume-at"
  if [[ -f "$WS/bin/aegis_sessioncap.py" ]]; then
    python3 "$WS/bin/aegis_sessioncap.py" mark-pause "$OUT" >/dev/null 2>&1 || true
  fi
  _own_out_flag "$OUT/meta.json"
  extend_timeout_by "$wait"
  logc "[aegis] — ${why}; espero ${wait}s (no relanzo). —"
  echo "[aegis] ${why}; pausa ${wait}s" >&2
  return 0
}

# Tope de sesión / rate-limit: espera al reset o backoff. No es saldo (looks_quota).
apply_session_cap() {
  local py="$WS/bin/aegis_sessioncap.py"
  [[ -f "$py" ]] || return 1
  local line kind resume now n add until
  line=$(python3 "$py" inspect "$OUT" 2>/dev/null || true)
  line=$(printf '%s' "$line" | tr -d '\r' | head -n 1)
  kind=${line%% *}
  resume=${line#* }
  resume=${resume%% *}
  if [[ "$kind" != "session" && "$kind" != "rate" ]]; then
    rm -f "$OUT/.session-backoff-n"
    return 1
  fi
  now=$(date +%s)
  if [[ "$resume" =~ ^[0-9]+$ ]] && [[ "$resume" -gt "$now" ]]; then
    if _arm_limit_wait "$resume" "límite de sesión / rate-limit"; then
      return 0
    fi
  fi
  if [[ "$kind" == "session" && "$resume" == "0" ]]; then
    mark_quota_offset
    logc "[aegis] — tope de sesión ya vencido; sigo. —"
    return 1
  fi
  mkdir -p "$OUT"
  n=$(tr -d '[:space:]' <"$OUT/.session-backoff-n" 2>/dev/null || echo 0)
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  n=$((n + 1))
  printf '%s\n' "$n" >"$OUT/.session-backoff-n"
  _own_out_flag "$OUT/.session-backoff-n"
  if [[ "$n" -le 3 ]]; then
    case "$n" in
      1) add=300 ;;
      2) add=900 ;;
      *) add=1800 ;;
    esac
    until=$((now + add))
    _arm_limit_wait "$until" "tope sin hora (${n}/3)" || true
    return 0
  fi
  echo session >"$OUT/.pause-reason"
  rm -f "$OUT/.session-resume-at"
  _own_out_flag "$OUT/.pause-reason"
  logc "[aegis] — tope sin hora tras 3 esperas; pausa hasta el operador. —"
  echo "[aegis] tope del proveedor sin reset: pausa (reanuda tú)" >&2
  return 0
}

# ACCESO/FOOTHOLD conseguido en el objetivo, detectado aunque no se haya escrito ficha.
# Barre el turno recién cerrado y el disco para que RESUME.md lleve el acceso a la
# sesión siguiente (sea cual sea el modelo). Es GENÉRICO por modo (CTF y auditoría) y
# por harness/modelo: se basa en señales de contenido/ficheros. Señales
# (todas con falso positivo casi nulo):
#   - shell / ejecución en el objetivo: uid=<n>(user), prompt user@host:…#/$, meterpreter.
#   - flag CTF capturada: FLAG{…}/CTF{…} en consola, o loot/{user,root,proof}.txt
#     (o findings/**/{user,root}.txt) con contenido real.
#   - ficha proven de acceso: kind shell|flag|rce|ssti*, o proven con uid= en proof.
# Marca persistente en .foothold.
_detect_inline_foothold() {
  if [[ -f "$OUT/.foothold" ]]; then
    if ! _cmd_hold_ready; then
      _capture_cmd_hold || true
    fi
    _sync_foothold_into_resume
    return 0
  fi
  python3 - "$OUT" <<'PY' || return 1
import json, re, sys
from pathlib import Path

out = Path(sys.argv[1])


def commit(val: str) -> None:
    (out / ".foothold").write_text(val + "\n", encoding="utf-8")
    raise SystemExit(0)


# Contrato de flags: los nombres/patrones se fijan en "Lanzar" y pueden NO ser
# user/root.txt (p. ej. banderita.txt, local.txt, FLAG{}). Se leen de meta.json para
# que la detección de flag capturada valga sea cual sea el contrato. Defaults incluidos.
flag_files = {"root.txt", "user.txt", "proof.txt", "local.txt"}
brace_prefixes = {"FLAG", "CTF", "HTB"}
try:
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8", errors="replace"))
    for f in (meta.get("ctf_flags") or []):
        s = str(f).strip()
        if not s:
            continue
        mb = re.match(r"([A-Za-z][A-Za-z0-9_]{1,15})\{", s)   # p. ej. FLAG{...}
        if mb:
            brace_prefixes.add(mb.group(1).upper())
        elif "{" not in s and "/" not in s and " " not in s:
            flag_files.add((s if "." in s else s + ".txt").lower())
except Exception:
    pass
brace_re = re.compile(
    r"\b(?:" + "|".join(re.escape(p) for p in brace_prefixes) + r")\{[^}\s]{3,}\}"
)


def linea_de(blob: str, pos: int) -> str:
    ini = blob.rfind("\n", 0, pos) + 1
    fin = blob.find("\n", pos)
    return blob[ini:fin if fin >= 0 else len(blob)]


def id_local(blob: str, pos: int) -> bool:
    """La orden de esa llamada lleva un `id` suelto: su uid=0(root) es el del runner."""
    linea = linea_de(blob, pos)
    m = re.search(r'"command"\s*:\s*"((?:[^"\\]|\\.)*)"', linea)
    if not m:
        return False
    cmd = m.group(1).replace("\\n", "\n").replace('\\"', '"')
    partes = re.split(r"\s*(?:&&|\|\||[;|\n])\s*", cmd)
    return any(re.fullmatch(r"(?:sudo\s+)?id(?:\s+-\w+)*", t.strip()) for t in partes)


# 1) Consola: shell / ejecución de código en el objetivo, o flag en formato {}.
try:
    text = (out / "console.log").read_text(encoding="utf-8", errors="replace")
except OSError:
    text = ""
if text:
    # Ventana = desde la última marca de turno "[aegis] T" (cubre el turno recién
    # cerrado entero); sin marca, últimos 200 KB.
    mark = text.rfind("[aegis] T")
    blob = text[mark:] if mark >= 0 else text[-200000:]
    for m in re.finditer(r"\buid=(\d+)\(([A-Za-z_][\w.$-]{0,31})\)", blob):
        uid, name = m.group(1), m.group(2).lower()
        # Lo que piensa o escribe el modelo no es salida del objetivo
        linea = linea_de(blob, m.start())
        if re.match(r'\{\s*"type"\s*:\s*"(?:thinking|assistant|user|system)"', linea):
            continue
        # Leer las herramientas de Aegis del runner (/workspace) no es tocar el objetivo
        if re.search(r'"(?:command|path|pattern)"\s*:\s*"(?:[^"\\]|\\.)*?/workspace', linea):
            continue
        win = blob[max(0, m.start() - 90): m.end() + 90]
        if "/workspace" in win or "/run/aegis" in win:   # el `id` del propio contenedor
            continue
        # uid=0(root) del runner: el `id` sale al inicio del fragmento.
        # RCE HTTP/SSTI: el uid va embebido (Hola uid=, HTML) o con contexto remoto.
        if uid == "0" and name == "root" and id_local(blob, m.start()):
            continue
        if uid == "0" and name == "root":
            left = blob[max(0, m.start() - 20): m.start()]
            embedded = bool(re.search(r"[A-Za-z0-9>\]\).,][ \t]*$", left))
            remote = bool(re.search(
                r"cmd output|command output|=== *cmd|via cdp|inspector|execsync|reverse shell|"
                r"\d{1,3}(?:\.\d{1,3}){3}|lab\.test|Linux \w|https?://|\bcurl\b|popen\(",
                win,
                re.I,
            ))
            if not embedded and not remote:
                continue
        commit(f"uid={m.group(1)}({m.group(2)})")
    m = re.search(r"(?:^|\s)([a-z_][\w.-]*)@([\w.-]+):[^\s]*[#$]\s", blob, re.M)
    if m and "workspace" not in m.group(0):
        commit(m.group(0).strip())
    if re.search(r"meterpreter session \d+ opened|got a shell|shell obtenida", blob, re.I):
        commit("shell")
    if brace_re.search(blob):
        commit("flag")

# 2) Flag CTF capturada en disco (contenido real, no el nombre ni un placeholder).
cands = [out / "loot" / n for n in flag_files]
fdir = out / "findings"
if fdir.is_dir():
    for n in flag_files:
        cands += list(fdir.rglob(n))
for p in cands:
    try:
        c = p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        continue
    if c and len(c) >= 8 and c.lower() not in flag_files and "\n" not in c[:64]:
        commit(f"flag:{p.name}")

# 3) Ficha proven de acceso en disco. kind=vuln + uid= en proof (SSTI/RCE
#    documentado) cuenta; creds/LFI sin uid= no.
ACCESS_KINDS = {
    "shell", "flag", "rce", "ssti", "ssti-rce", "command-injection",
}
if fdir.is_dir():
    for fp in fdir.rglob("F-*.json"):
        try:
            d = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        kind = str(d.get("kind") or "").lower()
        status = str(d.get("status") or "").lower()
        if status not in ("proven", "confirmed"):
            continue
        if kind in ACCESS_KINDS:
            commit(f"finding:{d.get('id') or fp.stem}")
        blob = " ".join(
            str(d.get(k) or "") for k in ("proof", "explain", "title", "reproduction")
        )
        if re.search(r"\buid=\d+\(", blob):
            commit(f"finding:{d.get('id') or fp.stem}")

raise SystemExit(1)
PY
  _capture_cmd_hold || true
  _sync_foothold_into_resume
  logc "[aegis] — acceso/foothold detectado ($(tr -d '\n' <"$OUT/.foothold" 2>/dev/null)); protejo el vector y paso a post-explotación. —"
  return 0
}

# Copia uid= de .foothold a engagement + RESUME (hold=) para que la sesión
# siguiente sepa que hay acceso y por dónde, en vez de un RESUME con last=web / sin hold.
_sync_foothold_into_resume() {
  python3 - "$OUT" <<'PY'
import json, re, sys
from pathlib import Path

out = Path(sys.argv[1])
users: list[str] = []
seen: set[str] = set()
stop = {"written", "output", "stdout", "stderr", "stdin", "file", "loot", "findings"}
uid_re = re.compile(r"^uid=\d+\(([^)]+)\)", re.I)
for name in (".foothold", ".foothold-seen"):
    p = out / name
    if not p.is_file():
        continue
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    for line in text.splitlines():
        m = uid_re.match(line.strip())
        if not m:
            continue
        user = m.group(1).strip()
        key = user.lower()
        if key in seen or key in stop or not re.match(r"^[A-Za-z][A-Za-z0-9._-]{0,32}$", user):
            continue
        seen.add(key)
        users.append(user)
if not users:
    raise SystemExit(0)

eng_p = out / "engagement.json"
try:
    eng = json.loads(eng_p.read_text(encoding="utf-8"))
except Exception:
    eng = {}
if not isinstance(eng, dict):
    eng = {}
host = ""
targets = eng.get("targets") or []
if targets:
    host = str(targets[0] or "").strip()
ul = [str(x) for x in (eng.get("users") or []) if str(x).strip()]
have_u = {x.lower() for x in ul}
for user in users:
    if user.lower() not in have_u:
        ul.append(user)
        have_u.add(user.lower())
eng["users"] = ul
acc = [a for a in (eng.get("access") or []) if isinstance(a, dict)]
have_a = {
    (str(a.get("user") or "").lower(), str(a.get("via") or "").lower())
    for a in acc
}
for user in users:
    key = (user.lower(), "web")
    if key in have_a:
        continue
    acc.append({
        "host": host,
        "user": user,
        "via": "web",
        "priv": "root" if user.lower() == "root" else "user",
    })
    have_a.add(key)
eng["access"] = acc
try:
    tmp = eng_p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(eng, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(eng_p)
except OSError:
    pass

holds = [f"{u} via web" for u in users]
has_cmd = (out / ".cmd-hold.json").is_file()
resume = out / "RESUME.md"
try:
    text = resume.read_text(encoding="utf-8") if resume.is_file() else ""
except OSError:
    text = ""
lines = [
    ln for ln in text.splitlines()
    if not ln.lower().startswith("hold=")
    and not ln.lower().startswith("next=")
    and not ln.lower().startswith("cmd=")
]
out_lines: list[str] = []
inserted = False
for ln in lines:
    out_lines.append(ln)
    low = ln.lower()
    if not inserted and (low.startswith("users=") or low.startswith("ports=")):
        # Preferir justo después de users=; si no hay users, tras ports=.
        if low.startswith("users=") or not any(x.lower().startswith("users=") for x in lines):
            out_lines.append("hold=" + "; ".join(holds))
            if has_cmd:
                out_lines.append("cmd=aegis-cmd")
            inserted = True
if not inserted:
    out_lines.append("hold=" + "; ".join(holds))
    if has_cmd:
        out_lines.append("cmd=aegis-cmd")
out_lines.append("next=use listed hold on listed host")
body = "\n".join(out_lines) + "\n"
try:
    resume.write_text(body, encoding="utf-8")
except OSError:
    pass
PY
}

# Fija el invocador local que ya imprimió uid= (script + hueco de comando).
# La sesión siguiente usa aegis-cmd; no vuelve a clonar el PoC.
_capture_cmd_hold() {
  local py
  for py in \
    "${AEGIS_CMDHOLD_PY:-}" \
    "${WS:-}/bin/aegis_cmdhold.py" \
    ; do
    [[ -n "${py:-}" && -f "$py" ]] || continue
    AEGIS_OUT="$OUT" python3 "$py" capture "$OUT" >/dev/null 2>&1 && return 0
  done
  return 1
}

_cmd_hold_ready() {
  local py
  for py in \
    "${AEGIS_CMDHOLD_PY:-}" \
    "${WS:-}/bin/aegis_cmdhold.py" \
    ; do
    [[ -n "${py:-}" && -f "$py" ]] || continue
    AEGIS_OUT="$OUT" python3 "$py" ready "$OUT" >/dev/null 2>&1 && return 0
  done
  return 1
}


# Steer del operador con modelo elegido (botón Steer de la web). .steer-model
# contiene "primary" o "backup": fuerza ese modelo desde el próximo turno.
apply_operator_steer_model() {
  [[ -f "$OUT/.steer-model" ]] || return 1
  local role
  role=$(tr -d '[:space:]' <"$OUT/.steer-model" 2>/dev/null || true)
  rm -f "$OUT/.steer-model"
  if [[ "$role" == "primary" ]]; then
    [[ -n "${PRIMARY_MODEL:-}" ]] || return 1
    MODEL="$PRIMARY_MODEL"
    HARNESS="${PRIMARY_HARNESS:-$HARNESS}"
    export AEGIS_MODEL="$MODEL"
    export AEGIS_HARNESS="$HARNESS"
    # Vuelta manual al principal: el respaldo vuelve a estar disponible.
    SWITCHED=0
    rm -f "$OUT/.backup-used"
  elif [[ "$role" == "backup" ]]; then
    switch_to_backup "steer del operador" || return 1
  else
    return 1
  fi
  printf '0\n' >"$OUT/.refuse-n"
  printf '0\n' >"$OUT/.empty-turn-n"
  touch "$OUT/.pivot-new-session"
  logc "[aegis] — steer del operador: sigo con ${HARNESS}/${MODEL}. —"
  echo "[aegis] steer operador → ${HARNESS}/${MODEL}" >&2
  return 0
}

# ¿Hay un vector web demostrado (proven/confirmed: SQLi, RCE, LFI, SSTI, upload,
# deserialización, un CVE o una vuln alta/crítica)? Entonces el corte de fuzz no
# aplica: el objetivo ya está identificado. Los bucles los siguen cortando
# pivot_stalled y la conciencia.
_has_proven_web_vector() {
  [[ -d "$OUT/findings" ]] || return 1
  python3 - "$OUT" <<'PY'
import json, re, sys
from pathlib import Path
out = Path(sys.argv[1])
VEC = re.compile(
    r"sql|rce|remote code|auth\w* bypass|\blfi\b|\brfi\b|\bssti\b|upload|deserial|"
    r"webshell|command inj|traversal|\bxxe\b|union select|insert into",
    re.I,
)
PW = ("proven", "confirmed", "obtained", "captured", "exploited", "pwned")
KINDS = {"cve", "sqli", "rce", "exploit"}
for p in (out / "findings").glob("F-*.json"):
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        continue
    if not isinstance(d, dict):
        continue
    st = str(d.get("status") or "").lower()
    if st not in {"proven", "confirmed"} and not any(w in st for w in PW):
        continue
    kind = str(d.get("kind") or "").lower()
    sev = str(d.get("severity") or "").lower()
    blob = " ".join(
        str(d.get(k) or "")
        for k in ("kind", "title", "explain", "summary", "impact", "asset", "proof", "vector")
    )
    if kind in KINDS or (kind == "vuln" and sev in {"high", "critical"}) or VEC.search(blob):
        raise SystemExit(0)
raise SystemExit(1)
PY
}

# --- Corte único de recon web (anti-cascadeo) -----------------------------
# Un solo corte por run (flag .web-recon-break-done), imposible de encadenar.
# Rompe el turno largo de fuzz para que el --continue reinyecte el NEXT con el
# empujón de recon externo. $1 = segundos vivos del turno actual.
web_recon_break_due() {
  local secs="${1:-0}" r="$OUT/RESUME.md" webn
  [[ -f "$OUT/.web-recon-break-done" ]] && return 1
  [[ "$secs" =~ ^[0-9]+$ ]] && [[ "$secs" -ge 480 ]] || return 1
  [[ -f "$r" ]] || return 1
  grep -qiE '^hold=' "$r" && return 1
  # Foothold real inhibe el corte; un finding de recon/info/vuln NO (seguimos sin
  # entrada). Genérico: solo shell/flag o user/root.txt cuentan como progreso.
  [[ -f "$OUT/.foothold" ]] && return 1
  [[ -f "$OUT/loot/user.txt" || -f "$OUT/loot/root.txt" ]] && return 1
  grep -rslE '"kind"[[:space:]]*:[[:space:]]*"(shell|flag)"' "$OUT/findings" >/dev/null 2>&1 && return 1
  # Vector web concreto ya demostrado → explotando, no fuzzeando: no cortar.
  _has_proven_web_vector && return 1
  webn=$(grep -oE 'web[x×][0-9]+' "$r" 2>/dev/null | grep -oE '[0-9]+' | head -1)
  [[ "$webn" =~ ^[0-9]+$ ]] || return 1
  [[ "$webn" -ge 20 ]] || return 1
  return 0
}

_web_recon_break_steer() {
  printf '%s\n' "PARA el fuzz de rutas: llevas demasiado tiempo sin foothold. ANTES DE NADA, una búsqueda web para IDENTIFICAR la caja y el CVE/vector previsto del producto y versión que ya conoces (busca el nombre del producto + versión + 'CTF'/'CVE'/'exploit'); trae el PoC. Solo si esa vía se agota vuelves a rutas. Narra en castellano. No reescribas RESUME.md." >"$OUT/STEER.md"
}

switch_to_backup() {
  local reason="$1"
  [[ -n "$BACKUP_MODEL" && "$SWITCHED" != "1" ]] || return 1
  SWITCHED=1
  FAST=0
  # ITER sigue contando: el primer turno del respaldo usa continue_text (STEER,
  # RESUME.md y aviso de sesión nueva), no el prompt inicial del run.
  HARNESS="${BACKUP_HARNESS:-$HARNESS}"
  MODEL="$BACKUP_MODEL"
  export AEGIS_HARNESS="$HARNESS"
  export AEGIS_MODEL="$MODEL"
  logc "[aegis] — ${reason}: paso al respaldo ${HARNESS}/${MODEL} con todo el estado; se queda el resto del run. —"
  echo "[aegis] BACKUP: $reason → harness=${HARNESS} model=${MODEL}" >&2
  printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$HARNESS" "$MODEL" >"$OUT/.backup-used"
  return 0
}


turn_ended_refused() {
  [[ -f "$WS/bin/aegis_engage.py" ]] || return 1
  AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" refuse-end --out "$OUT" >/dev/null 2>&1
}

# Turno OpenCode que volvió VACÍO (sin herramientas ni texto ni rechazo).
turn_was_empty() {
  [[ -f "$WS/bin/aegis_engage.py" ]] || return 1
  AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" turn-empty --out "$OUT" >/dev/null 2>&1
}

# Tope de turnos vacíos seguidos con el mismo modelo antes de pasar al respaldo (o pausar).
POC_EMPTY_TURN_CAP="${POC_EMPTY_TURN_CAP:-3}"

# Un turno vacío NO es salvaguarda: el modelo no produjo nada (ni herramientas ni
# texto).
#   n < CAP → sesión NUEVA con el mismo modelo (rompe una sesión atascada).
#   n = CAP → pasa al respaldo si lo hay y no se ha usado; si no, pausa con el
#             estado intacto (reanuda o Steer).
# Códigos: 0 = manejado (reanuda); 1 = no aplica (no era vacío); 2 = parar el bucle.
handle_empty_turn() {
  turn_was_empty || return 1
  local n
  n=$(tr -d '[:space:]' <"$OUT/.empty-turn-n" 2>/dev/null || echo 0)
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  n=$((n + 1))
  printf '%s\n' "$n" >"$OUT/.empty-turn-n"
  FAST=0
  if [[ "$n" -lt "$POC_EMPTY_TURN_CAP" ]]; then
    touch "$OUT/.pivot-new-session"   # sesión NUEVA: rompe una sesión atascada
    logc "[aegis] — turno vacío (sin herramientas ni texto), no es salvaguarda: sesión nueva con ${HARNESS}/${MODEL} (${n}/${POC_EMPTY_TURN_CAP}). —"
    echo "[aegis] turno vacío → sesión nueva mismo modelo (${n}/${POC_EMPTY_TURN_CAP})" >&2
    return 0
  fi
  printf '0\n' >"$OUT/.empty-turn-n"
  touch "$OUT/.pivot-new-session"
  if switch_to_backup "turnos vacíos"; then
    return 0
  fi
  # Sin respaldo (no hay o ya estamos en él): pausa, como cualquier otro fallo del respaldo.
  echo empty >"$OUT/.pause-reason"
  echo "[aegis] turno vacío ×${n} sin respaldo: pauso" >&2
  logc "[aegis] — ${HARNESS}/${MODEL} vuelve vacío ${n} veces seguidas. Dejo el run en pausa con el estado intacto; reanuda o usa Steer. —"
  if wait_if_paused; then
    apply_operator_steer_model || true
    return 0
  fi
  return 2
}

refuse_recover_n() {
  AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" refuse-recover --out "$OUT" 2>/dev/null | tr -d '[:space:]'
}


emit_conscience_console() {
  python3 - "$OUT" <<'PY' 2>/dev/null || true
import json, sys
from datetime import datetime, timezone
from pathlib import Path
out = Path(sys.argv[1])
md = out / "CONSCIENCE.md"
text = md.read_text(encoding="utf-8").strip() if md.is_file() else ""
if not text:
    raise SystemExit(0)
console = out / "console.log"
try:
    tail = console.read_text(encoding="utf-8", errors="replace")[-8000:] if console.is_file() else ""
except OSError:
    tail = ""
if "aegis_conscience" in tail:
    raise SystemExit(0)
ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
rec = {
    "type": "aegis_conscience",
    "action": "cut",
    "stuck": True,
    "kind": "",
    "text": text,
    "timestamp": ts,
}
try:
    with console.open("a", encoding="utf-8") as fh:
        fh.write(f"{ts} {json.dumps(rec, ensure_ascii=False)}\n")
except OSError:
    pass
PY
}

refresh_pivot() {
  local tick="${1:-}"
  [[ -f "$WS/bin/aegis_engage.py" ]] || return 0
  local args=(pivot --out "$OUT")
  if [[ "$tick" == "--tick" ]]; then
    args+=(--tick)
  fi
  AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" "${args[@]}" >"$OUT/.pivot-action.json" 2>/dev/null || true
}

apply_pivot_cut() {
  python3 - "$OUT/.pivot-action.json" "$OUT/.pivot-new-session" <<'PY' 2>/dev/null || true
import json, sys
from pathlib import Path
src, dest = Path(sys.argv[1]), Path(sys.argv[2])
if not src.is_file():
    raise SystemExit(0)
try:
    d = json.loads(src.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if d.get("cut_session"):
    dest.write_text("cut\n", encoding="utf-8")
PY
}

pivot_stalled() {
  python3 - "$OUT/.pivot-action.json" <<'PY' 2>/dev/null || return 1
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    raise SystemExit(1)
try:
    d = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if d.get("stall") else 1)
PY
}

end_reason() {
  printf '%s\n' "$1" >"$OUT/.end-reason"
}

kill_agent() {
  local pid="$1"
  [[ -n "$pid" ]] || return 0
  kill -INT "$pid" 2>/dev/null || true
  local i
  for i in 1 2 3 4 5; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 1
  done
  kill -TERM "$pid" 2>/dev/null || true
  sleep 1
  kill -KILL "$pid" 2>/dev/null || true
}

reap_scanners() {
  # Ferox/gobuster/ffuf/brute huérfanos. Tras cada turno: no se comen la RAM.
  # ncat/listeners no: un reverse shell puede conectar entre persist.
  pkill -f 'feroxbuster|gobuster|wfuzz|brutebg|ffuf' 2>/dev/null || true
}

reap_old_scanners() {
  # A mitad de turno: scanners >12 min (Claude puede estar 1h en el 1er print).
  local max="${AEGIS_SCANNER_MAX_S:-720}"
  local pid etimes
  for pid in $(pgrep -f 'feroxbuster|gobuster|wfuzz|brutebg|ffuf' 2>/dev/null || true); do
    etimes=$(ps -o etimes= -p "$pid" 2>/dev/null | tr -d ' ')
    if [[ -n "$etimes" && "$etimes" -gt "$max" ]]; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
}

reap_orphans() {
  # Cleanup / abort: también listeners. NO al fin de turno (un reverse
  # shell puede conectar entre persist).
  reap_scanners
  pkill -f 'listener[0-9]*\.py' 2>/dev/null || true
}

watch_agent() {
  local pid="$1"
  echo "$pid" >"$OUT/.agent-pid"
  local wstart; wstart=$(date +%s)
  while kill -0 "$pid" 2>/dev/null; do
    if web_recon_break_due "$(( $(date +%s) - wstart ))"; then
      touch "$OUT/.web-recon-break-done" "$OUT/.pivot-new-session"
      _web_recon_break_steer
      logc "[aegis] — mucho fuzz web sin foothold: corte único + STEER para forzar recon externo (identifica la caja, no más rutas a ciegas). —"
      echo "[aegis] web-recon break (one-shot)" >&2
      kill_agent "$pid"
      break
    fi
    if [[ -f "$OUT/ABORT" || -f "$OUT/.force-end" ]]; then
      kill_agent "$pid"
      break
    fi
    if [[ -f "$OUT/.conscience-pause" ]]; then
      rm -f "$OUT/.conscience-pause" "$OUT/.conscience-cut"
      echo conscience >"$OUT/.pause-reason"
      touch "$OUT/.pivot-new-session"
      touch "$OUT/.conscience-killed"
      logc "[aegis] — conciencia: 3er atasco. Pauso el run. Reanuda o cancela. —"
      kill_agent "$pid"
      break
    fi
    if [[ -f "$OUT/.conscience-cut" ]]; then
      cut_why=$(tr -d '\n' <"$OUT/.conscience-cut" 2>/dev/null || true)
      rm -f "$OUT/.conscience-cut"
      touch "$OUT/.pivot-new-session"
      touch "$OUT/.conscience-killed"
      if [[ -f "$OUT/.doc-grace-at" || -f "$OUT/.doc-grace-steer" ]]; then
        touch "$OUT/.doc-grace-cut"
      fi
      if [[ "$cut_why" == "steer" ]]; then
        logc "[aegis] — steer del operador: corto el turno e inyecto la orden. —"
      else
        logc "[aegis] — conciencia: corte de turno. Persist con RECAP.md, sin PIVOT/NEXT. —"
        emit_conscience_console
      fi
      kill_agent "$pid"
      break
    fi
    if [[ -n "${AEGIS_TIMEOUT_EPOCH:-}" ]] && [[ "$(date +%s)" -ge "$AEGIS_TIMEOUT_EPOCH" ]]; then
      begin_doc_grace timeout
      if [[ ! -f "$OUT/.doc-grace-cut" ]]; then
        touch "$OUT/.doc-grace-cut" "$OUT/.pivot-new-session"
        logc "[aegis] — timeout: corto el turno; documenta y escribe .doc-done (tope ${DOC_GRACE_S}s). —"
        kill_agent "$pid"
        break
      fi
    fi
    if { [[ -f "$OUT/.doc-grace-at" ]] || [[ -f "$OUT/.ctf-complete-at" ]]; } && ! doc_grace_left; then
      kill_agent "$pid"
      break
    fi
    if (( SECONDS % 30 == 0 )); then
      reap_old_scanners || true
    fi
    sleep 1
  done
  set +e
  wait "$pid" 2>/dev/null
  RC=$?
  set -e
  rm -f "$OUT/.agent-pid"
  reap_scanners
}

refresh_card() {
  # Quiet = menos prompt, no menos sidecar: ingest/jobs siempre.
  if [[ -x "$WS/bin/aegis-ingest" ]]; then
    AEGIS_OUT="$OUT" "$WS/bin/aegis-ingest" --out "$OUT" >/dev/null 2>&1 || true
  elif [[ -f "$WS/bin/aegis_engage.py" ]]; then
    AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" ingest --out "$OUT" >/dev/null 2>&1 || true
  fi
  if [[ -x "$WS/bin/aegis-jobs" ]]; then
    AEGIS_OUT="$OUT" "$WS/bin/aegis-jobs" >/dev/null 2>&1 || true
  elif [[ -f "$WS/bin/aegis_engage.py" ]]; then
    AEGIS_OUT="$OUT" python3 "$WS/bin/aegis_engage.py" jobs >/dev/null 2>&1 || true
  fi
  refresh_pivot
}

continue_text() {
  local same="${1:-0}"
  refresh_card
  local steer="" recap=""
  if [[ -f "$OUT/.doc-grace-at" || -f "$OUT/.doc-grace-steer" ]]; then
    write_close_doc_steer
  fi
  if [[ -f "$OUT/STEER.md" ]]; then
    steer=$(cat "$OUT/STEER.md")
    mv -f "$OUT/STEER.md" "$OUT/STEER.last.md" 2>/dev/null || true
  fi
  if [[ -f "$OUT/RECAP.md" ]]; then
    recap=$(head -c 2000 "$OUT/RECAP.md")
  fi
  # Persist seco: no pegar CARD/PIVOT/NEXT. Tras un corte, RESUME.md (hechos)
  # en vez de mandar a STATE.md — ese folio dispara cyber en Claude.
  # Comprobador: no reinyectar el prompt de ataque (vale para todos los harness).
  # --continue: el hilo ya tiene contexto. Reinyectar RESUME y el folio largo
  # (prosa al operador / no repitas el último tipo) cierra el turno cada 3 min.
  if [[ -f "$OUT/.doc-grace-at" || -f "$OUT/.doc-grace-steer" ]]; then
    {
      if [[ -n "$steer" ]]; then
        printf 'STEER (obligatorio):\n%s\n' "$steer"
      fi
      if [[ -f "$OUT/RESUME.md" ]]; then
        printf '\nRESUME:\n%s\n' "$(cat "$OUT/RESUME.md")"
      fi
    }
    return
  fi
  {
    if [[ -n "$steer" ]]; then
      printf 'STEER (obligatorio):\n%s\n\n' "$steer"
    fi
    if [[ "$same" == "1" ]]; then
      printf '%s\n' "Sigue. Narra en castellano. No pares a informar. Escribe findings/F-xxx.json al probar. No reescribas RESUME.md."
    else
      if [[ -f "$OUT/RESUME.md" ]]; then
        printf 'RESUME:\n%s\n\n' "$(cat "$OUT/RESUME.md")"
      elif [[ -n "$recap" ]]; then
        printf '%s\n\n' "$recap"
      fi
      printf '%s\n' "Sesión nueva; el estado está en RESUME.md y findings/. Si hay hold=, es usuario y vía (no contraseña): úsalo. Narra en castellano. Escribe findings/F-xxx.json al probar. No pares a informar. No reescribas RESUME.md."
    fi
  }
}

wait_if_paused() {
  [[ -f "$OUT/.pause-reason" ]] || return 1
  echo "[aegis] run en pausa ($(tr -d '\n' <"$OUT/.pause-reason")); espero reanudación" >&2
  while [[ -f "$OUT/.pause-reason" ]]; do
    if [[ -f "$OUT/ABORT" ]]; then
      end_reason abort
      return 1
    fi
    if [[ "$(tr -d '\n' <"$OUT/.pause-reason")" == "session" && -f "$OUT/.session-resume-at" ]]; then
      local now until
      now=$(date +%s)
      until=$(tr -d '[:space:]' <"$OUT/.session-resume-at" 2>/dev/null || echo 0)
      if [[ "$until" =~ ^[0-9]+$ ]] && [[ "$now" -ge "$until" ]]; then
        if [[ -f "$WS/bin/aegis_sessioncap.py" ]]; then
          python3 "$WS/bin/aegis_sessioncap.py" fold-pause "$OUT" >/dev/null 2>&1 || true
        fi
        _own_out_flag "$OUT/meta.json"
        rm -f "$OUT/.pause-reason" "$OUT/.session-resume-at"
        break
      fi
    fi
    sleep 2
  done
  rm -f "$OUT/.conscience-killed" "$OUT/.session-resume-at"
  mark_quota_offset
  return 0
}

# Decide si relanzar al agente cuando termina antes del timeout ("no rendirse").
# Devuelve 0 => reanudar; 1 => parar el bucle. El operador (abort/timeout) manda.
# En CTF, ambas flags cierran el run. En auditoría se sigue hasta timeout/stall.
should_continue() {
  [[ "$PERSIST" == "1" ]] || return 1
  # Cada iteración: detecta si YA hay foothold para que RESUME.md lo lleve.
  _detect_inline_foothold
  if [[ -f "$OUT/ABORT" || -f "$OUT/.force-end" ]]; then
    echo "[aegis] ABORT: fin del bucle de persistencia" >&2
    end_reason abort
    return 1
  fi
  if [[ -f "$OUT/.doc-grace-why" ]] && ! doc_grace_left; then
    why=$(tr -d '\n' <"$OUT/.doc-grace-why")
    [[ "$why" == "ctf" ]] && why=completed
    echo "[aegis] prórroga de cierre agotada (${why}); paro el bucle" >&2
    logc "[aegis] — prórroga de cierre agotada. No persisto más. —"
    end_reason "$why"
    return 1
  fi
  # Tope del proveedor ANTES de la prórroga: si no, el cierre relanza T+N
  # cada segundo contra session-limit (Silentium T49–T50).
  if looks_auth_dead; then
    if switch_to_backup "sin sesión / auth"; then
      printf '0\n' >"$OUT/.refuse-n"
      mark_quota_offset
      touch "$OUT/.pivot-new-session"
      FAST=0
      logc "[aegis] — sesión caducada en el principal. Sigo con el backup. —"
      echo "[aegis] auth → backup ${HARNESS}/${MODEL}" >&2
      sleep 2
      return 0
    fi
    echo auth >"$OUT/.pause-reason"
    echo "[aegis] sesión Claude/OAuth caducada: pauso. Relogin en el host; el sidecar reanuda este run." >&2
    logc "[aegis] — sesión Claude caducada. Relogin (claude auth login); este run espera y sigue. —"
  fi
  if apply_session_cap; then
    :
  elif looks_quota; then
    if looks_usage_credits; then
      logc "[aegis] — Este modelo no entra en la suscripción y Aegis no usa créditos de uso. Elige otro modelo y reanuda. —"
    fi
    if switch_to_backup "sin crédito/tokens"; then
      printf '0\n' >"$OUT/.refuse-n"
      mark_quota_offset
      touch "$OUT/.pivot-new-session"
      FAST=0
      logc "[aegis] — sin crédito/tokens en el principal. Sigo con el backup. —"
      echo "[aegis] quota → backup ${HARNESS}/${MODEL}" >&2
      sleep 2
      return 0
    fi
    echo quota >"$OUT/.pause-reason"
    echo "[aegis] sin crédito: pauso este mismo run (no lo cierro ni lanzo otro)" >&2
    logc "[aegis] — sin crédito / tokens (este modelo o ambos). Dejo este run en pausa. Reanuda el mismo cuando haya saldo. —"
  fi
  if wait_if_paused; then
    # Un Steer con modelo enviado durante la pausa manda ya en el primer turno.
    apply_operator_steer_model || true
    return 0
  fi
  if [[ -f "$OUT/.pause-reason" ]]; then
    return 1
  fi
  if doc_grace_left; then
    write_close_doc_steer
    if turn_ended_refused; then
      logc "[aegis] — cierre: el modelo cortó al leer pruebas; sigo con findings y cuentas. —"
    fi
    touch "$OUT/.pivot-new-session"
    echo "[aegis] prórroga de cierre; otro turno para documentar" >&2
    logc "[aegis] — prórroga de cierre; otro turno para documentar. —"
    return 0
  fi
  if [[ -n "${AEGIS_TIMEOUT_EPOCH:-}" ]] && [[ "$(date +%s)" -ge "$AEGIS_TIMEOUT_EPOCH" ]]; then
    begin_doc_grace timeout
    if doc_grace_left; then
      touch "$OUT/.pivot-new-session"
      echo "[aegis] timeout; ${DOC_GRACE_S}s de prórroga (no cuenta)" >&2
      logc "[aegis] — timeout: prórroga de cierre; un turno para documentar. —"
      return 0
    fi
    echo "[aegis] timeout del run; paro el bucle de persistencia" >&2
    logc "[aegis] — se agotó el timeout. No persisto más. —"
    end_reason timeout
    return 1
  fi
  # Ingest antes del contrato: el turno que acaba de escribir la ficha.
  refresh_card
  if ctf_complete; then
    ctf_mark_complete
    begin_doc_grace ctf
    if doc_grace_left; then
      touch "$OUT/.pivot-new-session"
      echo "[aegis] CTF completo; ${DOC_GRACE_S}s de prórroga (no cuenta)" >&2
      logc "[aegis] — CTF: prórroga de cierre; un turno para documentar. —"
      return 0
    fi
    echo "[aegis] contrato CTF completo; paro el bucle de persistencia" >&2
    logc "[aegis] — todas las flags del contrato CTF están en disco. No persisto más. —"
    end_reason completed
    return 1
  fi
  # Steer del operador con modelo elegido: manda desde el próximo turno.
  if apply_operator_steer_model; then
    rm -f "$OUT/.conscience-killed" "$OUT/.conscience-cut"
    FAST=0
    refresh_pivot
    apply_pivot_cut
    refresh_card
    sleep 1
    return 0
  fi
  if [[ "${DUR:-0}" -lt 5 ]]; then
    FAST=$((FAST + 1))
  else
    FAST=0
  fi
  # Steer / conciencia: el corte es nuestro. No es salvaguarda.
  if [[ -f "$OUT/.conscience-killed" ]]; then
    rm -f "$OUT/.conscience-killed"
    FAST=0
    [[ -f "$OUT/.refuse-n" ]] && printf '0\n' >"$OUT/.refuse-n"
    refresh_pivot
    apply_pivot_cut
    refresh_card
    logc "[aegis] — persist tras conciencia (RECAP.md, sin PIVOT/NEXT). —"
    echo "[aegis] persistencia: reanudo tras conciencia (iter=$((ITER + 1)))" >&2
    sleep 2
    return 0
  fi
  # Salvaguarda que corta el turno: pasa al respaldo con todo el estado si hay uno
  # sin usar; si no hay o ya estamos en él, pausa. Un aviso que no corta el turno
  # no cambia nada.
  if turn_ended_refused; then
    FAST=0
    if [[ -f "$OUT/.doc-grace-at" || -f "$OUT/.doc-grace-steer" ]]; then
      write_close_doc_steer
      logc "[aegis] — salvaguarda en cierre: sigo documentando. —"
      sleep 2
      return 0
    fi
    refuse_recover_n >/dev/null || true
    if switch_to_backup "salvaguarda"; then
      printf '0\n' >"$OUT/.refuse-n"
      printf '0\n' >"$OUT/.empty-turn-n"
      touch "$OUT/.pivot-new-session"
      sleep 2
      return 0
    fi
    local why="no hay modelo de respaldo"
    if [[ "$SWITCHED" == "1" ]]; then
      why="el respaldo también se cortó"
    fi
    echo refuse >"$OUT/.pause-reason"
    echo "[aegis] salvaguarda (${why}): pauso" >&2
    logc "[aegis] — salvaguarda: ${why}. Dejo el run en pausa con el estado intacto; reanuda o usa Steer. —"
    if wait_if_paused; then
      apply_operator_steer_model || true
      return 0
    fi
    return 1
  fi
  # Turno VACÍO (sin herramientas ni texto): no es salvaguarda. Reintenta el mismo
  # modelo (sesión nueva); si insiste, respaldo o pausa (handle_empty_turn).
  # Va DESPUÉS del refuse (un rechazo real trae texto/marcador y se captura arriba)
  # y ANTES de contar el turno como productivo.
  local he=0
  handle_empty_turn || he=$?
  if [[ "$he" -eq 0 ]]; then
    sleep 2
    return 0
  fi
  if [[ "$he" -eq 2 ]]; then
    return 1
  fi
  # Turno con trabajo real: se reinician los contadores de cortes y turnos vacíos.
  [[ -f "$OUT/.refuse-n" ]] && printf '0\n' >"$OUT/.refuse-n"
  [[ -f "$OUT/.empty-turn-n" ]] && printf '0\n' >"$OUT/.empty-turn-n"
  refresh_pivot --tick
  if pivot_stalled; then
    echo "[aegis] pivote estancado; paro el bucle" >&2
    logc "[aegis] — mismo nodo sin finding nuevo (stall). No persisto más. —"
    end_reason stalled
    return 1
  fi
  apply_pivot_cut
  if looks_harness_broken && [[ "$FAST" -ge 3 ]]; then
    if switch_to_backup "el harness no crea sesión"; then
      FAST=0
      touch "$OUT/.pivot-new-session"
      return 0
    fi
    echo "[aegis] el harness falla al crear sesión; paro el bucle" >&2
    logc "[aegis] — OpenCode/Codex no crea sesión (modelo o OAuth). Cambia de harness/modelo. —"
    end_reason harness
    return 1
  fi
  if [[ "$FAST" -ge 12 ]]; then
    local has_work=0
    if has_findings; then
      has_work=1
    fi
    if [[ "$has_work" -eq 0 ]]; then
      if switch_to_backup "el agente termina al instante una y otra vez"; then
        FAST=0
        touch "$OUT/.pivot-new-session"
        return 0
      fi
      echo "[aegis] el agente termina al instante repetidas veces (posible fallo de credenciales/modelo); paro el bucle" >&2
      logc "[aegis] — no puedo continuar: el agente termina al instante una y otra vez (revisa credenciales/modelo) —"
      end_reason failed
      return 1
    fi
    FAST=0
    logc "[aegis] — el agente se da por terminado; aún hay tiempo: persist seco —"
  fi
  local wait=2
  if [[ "$FAST" -gt 0 ]]; then
    wait=$((FAST * 5))
    if [[ "$wait" -gt 60 ]]; then wait=60; fi
  fi
  refresh_card
  if [[ -f "$OUT/PIVOT.md" ]]; then
    logc "[aegis] — persist: $(tr '\n' ' ' <"$OUT/PIVOT.md" | head -c 240) —"
  else
    logc "[aegis] — persist: (sin PIVOT) —"
  fi
  echo "[aegis] persistencia: reanudo agente (siguiente iteración=$((ITER + 1)), espera=${wait}s)" >&2
  local slept=0
  while [[ "$slept" -lt "$wait" ]]; do
    if [[ -f "$OUT/ABORT" ]]; then
      end_reason abort
      return 1
    fi
    sleep 1
    slept=$((slept + 1))
  done
  return 0
}

mkdir -p "$OUT/findings" "$OUT/.audit" "$WS" /tmp/opencode-data /tmp/opencode-cache /tmp/opencode-state /opt/aegis/codex-home /tmp/claude-home /tmp/claude-home/.claude

# nmap de Kali trae filecaps (cap_net_raw=eip). Con --security-opt
# no-new-privileges el kernel niega el exec. Copiar el ELF crea un
# inode sin capabilities; root + NET_RAW del contenedor bastan.
_fix_nmap() {
  local src=/usr/lib/nmap/nmap
  [[ -x "$src" ]] || return 0
  local tmp=/tmp/.nmap.bin.$$
  cp "$src" "$tmp" || return 0
  chmod 0755 "$tmp"
  if ! "$tmp" --version >/dev/null 2>&1; then
    rm -f "$tmp"
    return 0
  fi
  if mv -f "$tmp" "$src" 2>/dev/null; then
    return 0
  fi
  # overlay a veces no deja sustituir; el wrapper /usr/bin/nmap hace exec $src
  install -m 0755 "$tmp" /usr/local/bin/nmap 2>/dev/null || mv -f "$tmp" /usr/local/bin/nmap
  rm -f "$tmp"
}
_fix_nmap
chmod 700 /tmp/opencode-data /tmp/opencode-cache /tmp/opencode-state

if [[ -d "$BRIEF/workspace" ]]; then
  cp -a "$BRIEF/workspace/." "$WS/"
fi
if [[ ! -f "$WS/AGENTS.md" && -f "$BRIEF/BRIEF.md" ]]; then
  cp "$BRIEF/BRIEF.md" "$WS/AGENTS.md"
fi

# El workspace es efímero; out/ es lo único que sobrevive.
ln -sfn "$OUT" "$WS/out" || true
ln -sfn "$BRIEF" "$WS/brief" || true

export HOME=/root
export XDG_DATA_HOME=/tmp/opencode-data
export XDG_CACHE_HOME=/tmp/opencode-cache
export XDG_STATE_HOME=/tmp/opencode-state
# OpenCode de la máquina, montado por Aegis; si no está, el de la imagen.
if [[ -x /opt/aegis/opencode ]]; then
  mkdir -p /opt/aegis/bin
  ln -sf /opt/aegis/opencode /opt/aegis/bin/opencode
  export PATH="/opt/aegis/bin:$PATH"
fi
export BASH_ENV=/etc/aegis/bash_audit.sh
export AEGIS_AUDIT_LOG="$OUT/.audit/commands.jsonl"

cd "$WS"
# Health/sesión de OpenCode no deben pasar por workspace/bin/curl (wrapper).
if [[ -x /usr/bin/curl ]]; then
  AEGIS_CURL=/usr/bin/curl
else
  AEGIS_CURL="$(command -v curl || true)"
fi
export AEGIS_CURL
if [[ -d /opt/go/bin ]]; then
  export PATH="/opt/go/bin:$PATH"
fi
export PATH="$WS/bin:$PATH"

if [[ "${AEGIS_SMOKE:-0}" == "1" ]]; then
  echo "[aegis] smoke: sin modelo, finding de prueba" >&2
  mkdir -p "$OUT/findings/F-001"
  printf 'smoke ok\n' >"$OUT/findings/F-001/note.txt"
  cat >"$OUT/findings/F-001.json" <<'JSON'
{
  "id": "F-001",
  "title": "Smoke: sandbox y persistencia",
  "asset": "127.0.0.1",
  "severity": "info",
  "status": "proven",
  "mode_ok": ["full", "assess", "recon"],
  "summary": "El runner escribió evidencia en out/ antes de morir.",
  "evidence": ["findings/F-001/note.txt"],
  "reproduction": "aegis run --target 127.0.0.1 --i-am-authorized --smoke",
  "impact": "Ninguno. Prueba de arnés.",
  "timestamp": ""
}
JSON
  printf '{}\n' >"$OUT/session.opencode.json"
  printf 'smoke\n' >>"$OUT/console.log"
  exit 0
fi

CLAUDEBIN=""
CODEBIN=""
CURSORBIN=""

resolve_claude_bin() {
  [[ -n "$CLAUDEBIN" ]] && return 0
  export CLAUDE_CONFIG_DIR="${CLAUDE_CONFIG_DIR:-/tmp/claude-home/.claude}"
  # El runner va como root; Claude Code bloquea --dangerously-skip-permissions
  # salvo que se declare sandbox.
  export IS_SANDBOX=1
  export CLAUDE_CODE_SANDBOXED=1
  mkdir -p "$CLAUDE_CONFIG_DIR"
  for c in /opt/aegis/claude /usr/local/bin/claude; do
    if [[ -x "$c" ]]; then CLAUDEBIN="$c"; break; fi
  done
  if [[ -z "$CLAUDEBIN" ]]; then
    echo "[aegis] FATAL: binario Claude Code no montado en /opt/aegis/claude" >&2
    return 1
  fi
}

# auth.json del host: el proceso es root y el rename lo dejaría suyo.
own_cursor_auth() {
  [[ -n "${AEGIS_HOST_UID:-}" && -d /root/.config/cursor ]] || return 0
  chown -R "${AEGIS_HOST_UID}:${AEGIS_HOST_GID:-$AEGIS_HOST_UID}" /root/.config/cursor 2>/dev/null || true
}

resolve_cursor_bin() {
  [[ -n "$CURSORBIN" ]] && return 0
  if [[ -x /opt/aegis/cursor-cli/cursor-agent ]]; then
    CURSORBIN=/opt/aegis/cursor-cli/cursor-agent
    mkdir -p /root/.cursor
    # Copia: el agente renombra cli-config.json al arrancar.
    if [[ ! -f /root/.cursor/cli-config.json && -f /opt/aegis/cursor-cli-config.json ]]; then
      cp /opt/aegis/cursor-cli-config.json /root/.cursor/cli-config.json
      chmod 600 /root/.cursor/cli-config.json || true
    fi
    own_cursor_auth
    if [[ ! -f /tmp/aegis-cursor-own.pid ]]; then
      ( while true; do own_cursor_auth; sleep 20; done ) >/dev/null 2>&1 &
      echo $! >/tmp/aegis-cursor-own.pid
    fi
    return 0
  fi
  echo "[aegis] FATAL: Cursor Agent no montado en /opt/aegis/cursor-cli" >&2
  return 1
}

cursor_capture_last() {
  python3 - "$OUT/console.log" "$OUT/last-message.txt" <<'PY'
import json, sys
from pathlib import Path
src, dest = Path(sys.argv[1]), Path(sys.argv[2])
if not src.is_file():
    raise SystemExit(0)
text = ""
for line in src.read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        continue
    if obj.get("type") != "assistant":
        continue
    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
    parts = msg.get("content") if isinstance(msg.get("content"), list) else obj.get("content")
    if isinstance(parts, list):
        bits = []
        for p in parts:
            if isinstance(p, dict) and p.get("type") == "text" and (p.get("text") or "").strip():
                bits.append(p["text"].strip())
        if bits:
            text = "\n".join(bits)
    elif isinstance(obj.get("text"), str) and obj["text"].strip():
        text = obj["text"].strip()
if text:
    dest.write_text(text + "\n", encoding="utf-8")
PY
}

run_cursor_turn() {
  resolve_cursor_bin || { RC=1; return; }
  local ARGS=(--print --force --trust --sandbox disabled
        --output-format stream-json --workspace "$WS")
  if [[ -n "$MODEL" && "$MODEL" != "auto" ]]; then
    ARGS+=(--model "$MODEL")
  fi
  local use_continue=0
  if [[ "$ITER" -gt 1 && ! -f "$OUT/.pivot-new-session" ]]; then
    use_continue=1
  fi
  if [[ -f "$OUT/.pivot-new-session" ]]; then
    rm -f "$OUT/.pivot-new-session"
    logc "[aegis] — corte de sesión. No --continue. Contexto: RESUME.md. —"
  fi
  if [[ "$use_continue" -eq 1 ]]; then
    # --continue sin chat previo sale al momento.
    if [[ -d /root/.cursor/chats ]] && [[ -n "$(find /root/.cursor/chats -mindepth 1 -print -quit 2>/dev/null)" ]]; then
      ARGS+=(--continue)
    else
      use_continue=0
      logc "[aegis] — sin chat previo de Cursor; turno nuevo. —"
    fi
  fi
  if [[ "$ITER" -eq 1 ]]; then ARGS+=("$PROMPT"); else ARGS+=("$(continue_text "$use_continue")"); fi
  echo "[aegis] cursor print model=${MODEL:-} iter=${ITER} continue=$([[ "$use_continue" -eq 1 ]] && echo yes || echo no)" >&2
  local off
  off=$(wc -c <"$OUT/console.log" 2>/dev/null | tr -d ' ' || echo 0)
  T0=$(date +%s)
  set +e
  "${SETSID[@]}" "$CURSORBIN" "${ARGS[@]}" >>"$OUT/console.log" 2>&1 &
  set -e
  watch_agent $!
  DUR=$(( $(date +%s) - T0 ))
  echo "[aegis] cursor print exit=${RC} iter=${ITER} dur=${DUR}s" >&2
  # Un turno que falló antes de guardar el chat deja la carpeta de chats pero nada
  # que continuar: --continue sale con «No previous chats found». El siguiente, nuevo.
  if tail -c +"$(( ${off:-0} + 1 ))" "$OUT/console.log" 2>/dev/null | grep -q "No previous chats found"; then
    touch "$OUT/.pivot-new-session"
  fi
  cursor_capture_last || true
  own_cursor_auth
  if [[ -s "$OUT/last-message.txt" ]]; then
    logc "[agente] $(tr '\n' ' ' <"$OUT/last-message.txt" | head -c 900)"
  fi
}

resolve_codex_bin() {
  [[ -n "$CODEBIN" ]] && return 0
  export CODEX_HOME="${CODEX_HOME:-/opt/aegis/codex-home}"
  for c in /opt/aegis/codex /usr/local/bin/codex; do
    if [[ -x "$c" ]]; then CODEBIN="$c"; break; fi
  done
  if [[ -z "$CODEBIN" ]]; then
    echo "[aegis] FATAL: binario Codex no montado en /opt/aegis/codex" >&2
    return 1
  fi
}

ensure_opencode_serve() {
  if [[ -n "${SERVE_PID}" ]] && kill -0 "$SERVE_PID" 2>/dev/null; then
    return 0
  fi
  echo "[aegis] serve :${PORT} model=${MODEL}" >&2
  opencode serve --hostname 127.0.0.1 --port "$PORT" &
  SERVE_PID=$!
  for _ in $(seq 1 60); do
    if "${AEGIS_CURL:-curl}" -fsS -m 2 -u "aegis:${OPENCODE_SERVER_PASSWORD}" "http://127.0.0.1:${PORT}/global/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "[aegis] WARN: opencode serve no respondió a tiempo" >&2
}

cleanup() {
  local rc=$?
  echo "[aegis] cleanup rc=${rc}" >&2
  if command -v opencode >/dev/null 2>&1; then
    timeout 20 opencode export >"$OUT/session.opencode.json" 2>/dev/null \
      || echo '{}' >"$OUT/session.opencode.json"
  fi
  reap_orphans
  if [[ -n "${SERVE_PID}" ]]; then
    kill "$SERVE_PID" 2>/dev/null || true
    wait "$SERVE_PID" 2>/dev/null || true
  fi
  if [[ ! -s "$OUT/session.opencode.json" ]]; then
    printf '{}\n' >"$OUT/session.opencode.json"
  fi
  exit "$rc"
}
# Solo EXIT: INT/TERM al modelo (kill_agent) no pueden tumbar el PID 1.
# docker rm -f usa SIGKILL. Sin esto el corte de turno aborta la prórroga.
trap cleanup EXIT
trap '' INT TERM

run_claude_turn() {
  resolve_claude_bin || { RC=1; return; }
  local cut=0
  [[ -f "$OUT/.pivot-new-session" ]] && cut=1
  local ARGS=(--print --verbose --dangerously-skip-permissions --permission-mode bypassPermissions
        --output-format stream-json --add-dir "$WS" --add-dir "$OUT" --add-dir "$BRIEF")
  if [[ -n "$MODEL" ]]; then
    ARGS+=(--model "$MODEL")
  fi
  local use_continue=0
  if [[ "$ITER" -gt 1 && "$cut" != "1" ]]; then
    use_continue=1
  fi
  if [[ "$cut" == "1" ]]; then
    rm -f "$OUT/.pivot-new-session"
    logc "[aegis] — corte de sesión. No --continue. Contexto: RESUME.md. —"
  fi
  if [[ "$use_continue" -eq 1 ]]; then
    ARGS+=(--continue)
  fi
  if [[ "$ITER" -eq 1 ]]; then ARGS+=("$PROMPT"); else ARGS+=("$(continue_text "$use_continue")"); fi
  echo "[aegis] claude --print model=${MODEL:-} iter=${ITER} continue=$([[ "$use_continue" -eq 1 ]] && echo yes || echo no)" >&2
  T0=$(date +%s)
  set +e
  "${SETSID[@]}" "$CLAUDEBIN" "${ARGS[@]}" >>"$OUT/console.log" 2>&1 &
  set -e
  watch_agent $!
  DUR=$(( $(date +%s) - T0 ))
  echo "[aegis] claude print exit=${RC} iter=${ITER} dur=${DUR}s" >&2
}

run_codex_turn() {
  resolve_codex_bin || { RC=1; return; }
  # Codex exec es de un solo turno; la continuidad va por STATE.md/findings.
  local ARGS=(exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox
        --cd "$WS" --json --color never
        --output-last-message "$OUT/last-message.txt")
  if [[ -n "$MODEL" ]]; then
    ARGS+=(--model "$MODEL")
  fi
  if [[ "$ITER" -eq 1 ]]; then ARGS+=("$PROMPT"); else ARGS+=("$(continue_text 0)"); fi
  echo "[aegis] codex exec model=${MODEL:-} iter=${ITER}" >&2
  T0=$(date +%s)
  set +e
  "${SETSID[@]}" "$CODEBIN" "${ARGS[@]}" >>"$OUT/console.log" 2>&1 &
  set -e
  watch_agent $!
  DUR=$(( $(date +%s) - T0 ))
  echo "[aegis] codex exec exit=${RC} iter=${ITER} dur=${DUR}s" >&2
}

# OpenCode --format json a menudo solo emite step_start; el texto del modelo
# queda en la sesión. Lo bajamos para la UI y para detectar salvaguardas.
capture_opencode_last() {
  local sid text
  [[ -n "${OPENCODE_SERVER_PASSWORD:-}" ]] || return 0
  sid=$("${AEGIS_CURL:-curl}" -fsS -m 4 -u "aegis:${OPENCODE_SERVER_PASSWORD}" "http://127.0.0.1:${PORT}/session" \
    | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[0]['id'] if d else '')" 2>/dev/null || true)
  [[ -n "$sid" ]] || return 0
  text=$("${AEGIS_CURL:-curl}" -fsS -m 8 -u "aegis:${OPENCODE_SERVER_PASSWORD}" \
    "http://127.0.0.1:${PORT}/session/${sid}/message" | python3 -c '
import json, sys
msgs = json.load(sys.stdin)
text = ""
for m in reversed(msgs):
    role = (m.get("info") or {}).get("role") or m.get("role")
    if role != "assistant":
        continue
    for p in m.get("parts") or []:
        if p.get("type") == "text" and (p.get("text") or "").strip():
            text = p["text"].strip()
            break
    if text:
        break
print(text)
' 2>/dev/null || true)
  [[ -n "$text" ]] || return 0
  printf '%s\n' "$text" >"$OUT/last-message.txt"
  if [[ "${1:-}" != "quiet" ]]; then
    logc "[agente] $(printf '%s' "$text" | tr '\n' ' ' | head -c 900)"
  fi
}

run_opencode_turn() {
  ensure_opencode_serve
  local ATTACH="http://127.0.0.1:${PORT}"
  local ARGS=(run --attach "$ATTACH" --format json --auto --agent aegis --dir "$WS")
  if [[ -n "$MODEL" ]]; then
    ARGS+=(--model "$MODEL")
  fi
  local use_continue=0
  if [[ "$ITER" -gt 1 && ! -f "$OUT/.pivot-new-session" ]]; then
    use_continue=1
  fi
  if [[ -f "$OUT/.pivot-new-session" ]]; then
    rm -f "$OUT/.pivot-new-session"
    logc "[aegis] — corte de sesión (fase/nodo). No --continue. —"
  fi
  if [[ "$use_continue" -eq 1 ]]; then
    ARGS+=(--continue)
  fi
  if [[ "$ITER" -eq 1 ]]; then ARGS+=("$PROMPT"); else ARGS+=("$(continue_text "$use_continue")"); fi
  printf '[aegis] opencode run attach=%s model=%s iter=%s continue=%s\n' "$ATTACH" "${MODEL}" "$ITER" "$([[ "$use_continue" -eq 1 ]] && echo yes || echo no)" >&2
  T0=$(date +%s)
  set +e
  "${SETSID[@]}" opencode "${ARGS[@]}" >>"$OUT/console.log" 2>&1 &
  set -e
  watch_agent $!
  DUR=$(( $(date +%s) - T0 ))
  echo "[aegis] opencode run exit=${RC} iter=${ITER} dur=${DUR}s" >&2
  capture_opencode_last || true
}

# Docker on-failure / un restart a destiempo no debe volver a llamar al modelo
# si el run ya cerró o las flags del contrato ya están en disco.
if [[ -f "$OUT/ABORT" || -f "$OUT/.force-end" ]]; then
  end_reason abort
  echo "[aegis] ABORT al arrancar; no relanzo el agente" >&2
  logc "[aegis] — ABORT en disco. No relanzo. —"
  exit 0
fi
if [[ -f "$OUT/.end-reason" ]]; then
  why=$(tr -d '\n' <"$OUT/.end-reason")
  if { [[ -f "$OUT/.doc-grace-at" ]] || [[ -f "$OUT/.ctf-complete-at" ]]; } && doc_grace_left; then
    rm -f "$OUT/.end-reason"
    echo "[aegis] .end-reason prematuro (${why}); sigo la prórroga de cierre" >&2
    logc "[aegis] — .end-reason prematuro (${why}). Sigo documentando. —"
  else
    echo "[aegis] run ya cerrado (${why}); no relanzo el agente" >&2
    logc "[aegis] — run ya cerrado (${why}). No relanzo tras restart de Docker. —"
    exit 0
  fi
fi
if [[ -f "$OUT/.doc-grace-at" || -f "$OUT/.ctf-complete-at" ]] && ! doc_grace_left; then
  why=$(tr -d '\n' <"$OUT/.doc-grace-why" 2>/dev/null || true)
  [[ -z "$why" && -f "$OUT/.ctf-complete-at" ]] && why=completed
  [[ "$why" == "ctf" ]] && why=completed
  [[ -z "$why" ]] && why=timeout
  end_reason "$why"
  echo "[aegis] prórroga de cierre ya agotada (${why}); no relanzo" >&2
  logc "[aegis] — prórroga de cierre ya agotada. No relanzo. —"
  exit 0
fi
if ctf_complete; then
  ctf_mark_complete
  begin_doc_grace ctf
  if ! doc_grace_left; then
    end_reason completed
    echo "[aegis] contrato CTF ya completo al arrancar; no relanzo" >&2
    logc "[aegis] — contrato CTF ya estaba completo. No relanzo. —"
    exit 0
  fi
  echo "[aegis] CTF completo en gracia; un turno para documentar" >&2
fi
if [[ -f "$OUT/.doc-grace-at" ]] && doc_grace_left; then
  begin_doc_grace "$(tr -d '\n' <"$OUT/.doc-grace-why" 2>/dev/null || echo timeout)"
  echo "[aegis] cierre en gracia; un turno para documentar" >&2
fi

echo "[aegis] harness=${HARNESS} model=${MODEL} persist=${PERSIST}" >&2
if [[ -n "$BACKUP_MODEL" ]]; then
  echo "[aegis] backup=${BACKUP_HARNESS:-$HARNESS}/${BACKUP_MODEL}" >&2
  logc "[aegis] — respaldo preparado: ${BACKUP_HARNESS:-$HARNESS}/${BACKUP_MODEL}. Solo entra si el principal no puede seguir. —"
fi

RC=0
while true; do
  ITER=$((ITER + 1))
  logc "[aegis] T${ITER}: ${MODEL}"
  case "$HARNESS" in
    claude) run_claude_turn ;;
    codex) run_codex_turn ;;
    cursor) run_cursor_turn ;;
    *) run_opencode_turn ;;
  esac
  should_continue || break
done
exit "$RC"
