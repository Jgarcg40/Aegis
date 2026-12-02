#!/usr/bin/env bash
# Red del juez de Aegis (conciencia y comprobador): la red de Docker aegis-juez (puente
# br-aegis-juez) solo sale a internet, hacia el proveedor del modelo. Sin LAN, sin Tailscale, sin
# VPN y sin el propio host (la API de Aegis, Inspector…).
#   sudo bash contrib/juez-firewall.sh             aplica red y reglas (lo lanza el servicio)
#   sudo bash contrib/juez-firewall.sh --instalar  además deja el servicio para cada arranque
#   sudo bash contrib/juez-firewall.sh --quitar    quita servicio, reglas y red (lo usa uninstall.sh)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Ejecútalo con sudo"; exit 1; }
DIR="$(cd "$(dirname "$0")" && pwd)"
BR=br-aegis-juez
PRIVADAS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"
RAW="10.0.0.0/8 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16"

if [ "${1:-}" = "--quitar" ]; then
  systemctl disable --now aegis-juez-firewall.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aegis-juez-firewall.service /usr/local/sbin/aegis-juez-firewall.sh
  systemctl daemon-reload 2>/dev/null || true
  while iptables -D DOCKER-USER -j AEGIS-JUEZ 2>/dev/null; do :; done
  iptables -F AEGIS-JUEZ 2>/dev/null && iptables -X AEGIS-JUEZ 2>/dev/null || true
  for net in $RAW; do
    while iptables -t raw -D PREROUTING -i $BR -d "$net" -j DROP 2>/dev/null; do :; done
  done
  while iptables -D INPUT -i $BR -j DROP 2>/dev/null; do :; done
  docker network rm aegis-juez >/dev/null 2>&1 || true
  echo "Red aegis-juez y reglas quitadas."
  exit 0
fi

docker network inspect aegis-juez >/dev/null 2>&1 || docker network create \
  --subnet 172.30.40.0/24 -o com.docker.network.bridge.name=$BR aegis-juez >/dev/null

# Reenvío: nada hacia redes privadas (la propia red sí, por la puerta de enlace no hace falta)
iptables -N AEGIS-JUEZ 2>/dev/null || iptables -F AEGIS-JUEZ
iptables -C DOCKER-USER -j AEGIS-JUEZ 2>/dev/null || iptables -I DOCKER-USER 1 -j AEGIS-JUEZ
for net in $PRIVADAS; do
  iptables -A AEGIS-JUEZ -i $BR -d "$net" -j DROP
done
iptables -A AEGIS-JUEZ -j RETURN
# Lo mismo en raw, antes de FORWARD: Tailscale pone su ts-forward delante de DOCKER-USER
for net in $RAW; do
  iptables -t raw -C PREROUTING -i $BR -d "$net" -j DROP 2>/dev/null \
    || iptables -t raw -I PREROUTING 1 -i $BR -d "$net" -j DROP
done
# Al host, nada (su IP de la LAN, la de Tailscale, la de la propia red)
iptables -C INPUT -i $BR -j DROP 2>/dev/null || iptables -I INPUT 1 -i $BR -j DROP

if [ "${1:-}" = "--instalar" ]; then
  install -m 0755 "$DIR/juez-firewall.sh" /usr/local/sbin/aegis-juez-firewall.sh
  install -m 0644 "$DIR/systemd/aegis-juez-firewall.service" /etc/systemd/system/aegis-juez-firewall.service
  systemctl daemon-reload
  systemctl enable --now aegis-juez-firewall.service >/dev/null
  echo "Servicio aegis-juez-firewall instalado (se aplica en cada arranque)."
fi
echo "Red aegis-juez y reglas aplicadas."
