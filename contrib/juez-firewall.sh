#!/usr/bin/env bash
# Red del juez de Aegis (conciencia y comprobador): la red de Docker aegis-juez (puente
# br-aegis-juez) solo sale a internet, hacia el proveedor del modelo. Sin LAN, sin Tailscale, sin
# VPN y sin el propio host (la API de Aegis, Inspector…).
#
# Excepción opcional para servidores locales vLLM u Ollama en LAN:
#   Define AEGIS_JUEZ_ALLOW_LOCAL en el entorno o en el archivo .env del proyecto
#   (lista de IP:puerto separada por comas o espacios, solo TCP). Vacía: sin excepciones.
#
#   sudo bash contrib/juez-firewall.sh             aplica red y reglas (lo lanza el servicio)
#   sudo bash contrib/juez-firewall.sh --instalar  además deja el servicio para cada arranque
#   sudo bash contrib/juez-firewall.sh --quitar    quita servicio, reglas y red (lo usa uninstall.sh)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Ejecútalo con sudo"; exit 1; }
DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$DIR/.." 2>/dev/null && pwd || true)"
BR=br-aegis-juez
PRIVADAS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"
RAW="10.0.0.0/8 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"

# Lee AEGIS_JUEZ_ALLOW_LOCAL de un .env sin ejecutarlo como shell (solo parsing seguro)
read_allow_from_env_file() {
  local f="$1"
  [ -f "$f" ] || return 1
  awk '
    /^[[:space:]]*AEGIS_JUEZ_ALLOW_LOCAL[[:space:]]*=/ {
      val = $0
      sub(/^[[:space:]]*AEGIS_JUEZ_ALLOW_LOCAL[[:space:]]*=[[:space:]]*/, "", val)
      sub(/[[:space:]]*#.*$/, "", val)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      last = val
    }
    END { if (last != "") print last }
  ' "$f" | tr -d "\"'"
}

if [ "${1:-}" = "--quitar" ]; then
  systemctl disable --now aegis-juez-firewall.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aegis-juez-firewall.service /usr/local/sbin/aegis-juez-firewall.sh
  systemctl daemon-reload 2>/dev/null || true
  while iptables -D DOCKER-USER -j AEGIS-JUEZ 2>/dev/null; do :; done
  iptables -F AEGIS-JUEZ 2>/dev/null && iptables -X AEGIS-JUEZ 2>/dev/null || true
  while iptables -t raw -D PREROUTING -i $BR -j AEGIS-JUEZ-RAW 2>/dev/null; do :; done
  iptables -t raw -F AEGIS-JUEZ-RAW 2>/dev/null && iptables -t raw -X AEGIS-JUEZ-RAW 2>/dev/null || true
  for net in $RAW; do
    while iptables -t raw -D PREROUTING -i $BR -d "$net" -j DROP 2>/dev/null; do :; done
  done
  while iptables -D INPUT -i $BR -j DROP 2>/dev/null; do :; done
  docker network rm aegis-juez >/dev/null 2>&1 || true
  echo "Red aegis-juez y reglas quitadas."
  exit 0
fi

ALLOW_LOCAL="${AEGIS_JUEZ_ALLOW_LOCAL:-}"
if [ -z "$ALLOW_LOCAL" ]; then
  for cand in "${AEGIS_ENV_FILE:-}" "${REPO_ROOT:+$REPO_ROOT/.env}" "/etc/aegis/juez.env"; do
    [ -n "$cand" ] && [ -f "$cand" ] || continue
    ALLOW_LOCAL="$(read_allow_from_env_file "$cand" || true)"
    [ -n "$ALLOW_LOCAL" ] && break
  done
fi

valid_ip_port() {
  local entry="$1" ip port o1 o2 o3 o4
  [[ "$entry" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3}):([0-9]{1,5})$ ]] || return 1
  o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
  port="${BASH_REMATCH[5]}"
  (( o1 <= 255 && o2 <= 255 && o3 <= 255 && o4 <= 255 )) || return 1
  (( o1 != 0 && o1 != 127 )) || return 1
  (( port >= 1 && port <= 65535 )) || return 1
  return 0
}

ALLOWED_LIST=()
if [ -n "$ALLOW_LOCAL" ]; then
  IFS=', ' read -r -a _raw_items <<< "$ALLOW_LOCAL"
  for item in "${_raw_items[@]}"; do
    [ -z "$item" ] && continue
    if valid_ip_port "$item"; then
      ALLOWED_LIST+=("$item")
    else
      echo "Aviso: AEGIS_JUEZ_ALLOW_LOCAL ignora entrada inválida: $item" >&2
    fi
  done
fi

docker network inspect aegis-juez >/dev/null 2>&1 || docker network create \
  --subnet 172.30.40.0/24 -o com.docker.network.bridge.name=$BR aegis-juez >/dev/null

# Reenvío: excepciones TCP explícitas (vLLM/Ollama) antes del bloqueo de redes privadas
iptables -N AEGIS-JUEZ 2>/dev/null || iptables -F AEGIS-JUEZ
iptables -C DOCKER-USER -j AEGIS-JUEZ 2>/dev/null || iptables -I DOCKER-USER 1 -j AEGIS-JUEZ
for ep in "${ALLOWED_LIST[@]}"; do
  ip="${ep%:*}"
  port="${ep#*:}"
  iptables -A AEGIS-JUEZ -i $BR -p tcp -d "$ip" --dport "$port" -j ACCEPT
done
for net in $PRIVADAS; do
  iptables -A AEGIS-JUEZ -i $BR -d "$net" -j DROP
done
iptables -A AEGIS-JUEZ -j RETURN

# Lo mismo en raw, antes de FORWARD (Tailscale pone ts-forward delante de DOCKER-USER).
# Limpia reglas directas heredadas y usa la cadena dedicada AEGIS-JUEZ-RAW.
for net in $RAW; do
  while iptables -t raw -D PREROUTING -i $BR -d "$net" -j DROP 2>/dev/null; do :; done
done
iptables -t raw -N AEGIS-JUEZ-RAW 2>/dev/null || iptables -t raw -F AEGIS-JUEZ-RAW
iptables -t raw -C PREROUTING -i $BR -j AEGIS-JUEZ-RAW 2>/dev/null \
  || iptables -t raw -I PREROUTING 1 -i $BR -j AEGIS-JUEZ-RAW
for ep in "${ALLOWED_LIST[@]}"; do
  ip="${ep%:*}"
  port="${ep#*:}"
  iptables -t raw -A AEGIS-JUEZ-RAW -p tcp -d "$ip" --dport "$port" -j RETURN
done
for net in $RAW; do
  iptables -t raw -A AEGIS-JUEZ-RAW -d "$net" -j DROP
done
iptables -t raw -A AEGIS-JUEZ-RAW -j RETURN

# Al host, nada (su IP de la LAN, la de Tailscale, la de la propia red)
iptables -C INPUT -i $BR -j DROP 2>/dev/null || iptables -I INPUT 1 -i $BR -j DROP

if [ "${1:-}" = "--instalar" ]; then
  install -m 0755 "$DIR/juez-firewall.sh" /usr/local/sbin/aegis-juez-firewall.sh
  # Fija AEGIS_ENV_FILE al .env del repositorio en la unidad instalada
  sed "s|{{AEGIS_ENV_FILE}}|${REPO_ROOT}/.env|g" "$DIR/systemd/aegis-juez-firewall.service" \
    > /etc/systemd/system/aegis-juez-firewall.service
  chmod 0644 /etc/systemd/system/aegis-juez-firewall.service
  systemctl daemon-reload
  systemctl enable --now aegis-juez-firewall.service >/dev/null
  echo "Servicio aegis-juez-firewall instalado (se aplica en cada arranque; env: ${REPO_ROOT}/.env)."
fi
if [ "${#ALLOWED_LIST[@]}" -gt 0 ]; then
  echo "Red aegis-juez y reglas aplicadas (excepciones TCP locales: ${ALLOWED_LIST[*]})."
else
  echo "Red aegis-juez y reglas aplicadas (sin excepciones locales)."
fi
