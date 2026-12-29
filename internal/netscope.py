"""Qué conexiones fuera de los targets son de verdad «fuera de scope».

El sidecar ve con `ss` todas las conexiones del contenedor: también las del propio harness
(npm, node, el CLI del modelo) y las de herramientas que consultan internet (descargas, la
comprobación de versión de naabu, el changelog de nginx). Eso no es tocar otro sistema.

- Alarma: una dirección privada que no es target (LAN, VPN, otras redes de Docker, metadatos)
  o un host de internet al que se le prueban puertos (alguno que no sea 80/443, o más de dos).
- Internet: conexiones web sueltas a hosts públicos. Se enseñan, sin alarma.
- Harness: no cuentan.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Any

# «MainThread» es el nombre con el que ss ve a Cursor Agent (va a api2.cursor.sh)
_PROCS_HARNESS = ("npm", "npx", "node", "cursor", "claude", "codex", "opencode", "mainthread")
_PUERTOS_WEB = {80, 443}


def es_del_harness(proc: Any) -> bool:
    nombre = str(proc or "").strip().lower()
    return any(nombre == h or nombre.startswith((h + " ", h + "-", h + "_")) for h in _PROCS_HARNESS)


def _ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """La IP, con «::ffff:10.0.0.1» (IPv4 escrita como IPv6) pasada a IPv4."""
    try:
        addr = ipaddress.ip_address(str(ip or "").strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def es_publica(ip: str) -> bool:
    addr = _ip(ip)
    return bool(addr and addr.is_global)


def _redes(targets: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Redes de los targets («10.0.0.5:80», «10.0.0.0/24», «http://10.0.0.5/x»)."""
    redes = []
    for t in targets or ():
        h = str(t or "").strip()
        if "://" in h:
            h = h.split("://", 1)[1].split("/", 1)[0]
        if h.startswith("["):
            h = h[1:].split("]", 1)[0]
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
        try:
            redes.append(ipaddress.ip_network(h, strict=False))
            continue
        except ValueError:
            pass
        from internal.targets import resolve_host_ips
        for ip_s in resolve_host_ips(h):
            try:
                redes.append(ipaddress.ip_network(ip_s, strict=False))
            except ValueError:
                continue
    return redes


def _puerto(p: dict[str, Any]) -> int:
    try:
        return int(p.get("dst_port") or 0)
    except (TypeError, ValueError):
        return 0


def clasificar(eventos: Iterable[tuple[str, dict[str, Any]]],
               targets: Iterable[str] = ()) -> tuple[set[str], set[str]]:
    """De los eventos de red, los destinos «ip:puerto» con alarma y los que solo son internet."""
    redes = _redes(targets)
    alarma: set[str] = set()
    publicos: dict[str, set[int]] = {}
    for typ, p in eventos:
        if typ != "net.out_of_scope" or es_del_harness(p.get("proc")):
            continue
        ip = str(p.get("dst_ip") or "")
        if not ip:
            continue
        addr = _ip(ip)
        # La máquina consigo misma (su IP de la VPN) o el target escrito como IPv6
        if addr is not None and (addr == _ip(str(p.get("src") or "")) or any(addr in r for r in redes)):
            continue
        puerto = _puerto(p)
        if es_publica(ip):
            publicos.setdefault(ip, set()).add(puerto)
        else:
            alarma.add(f"{ip}:{puerto}")
    internet: set[str] = set()
    for ip, puertos in publicos.items():
        sondeo = len(puertos) > 2 or any(x not in _PUERTOS_WEB for x in puertos)
        for puerto in puertos:
            (alarma if sondeo else internet).add(f"{ip}:{puerto}")
    return alarma, internet


# Herramientas que conectan por sí mismas con el host que se les da (no un texto dentro de una URL)
VIAS_DIRECTAS = frozenset({
    "nmap", "masscan", "rustscan", "naabu", "nc", "ncat", "hydra", "ssh", "smbclient", "showmount",
    "curl", "wget", "aria2c", "ffuf", "gobuster", "feroxbuster", "wfuzz", "dirb", "httpx", "nikto",
    "sqlmap", "nuclei", "whatweb", "nxc", "crackmapexec", "evil-winrm",
})


_MAQUINA: dict[str, Any] = {"ts": 0.0, "redes": [], "propias": set()}


def de_la_maquina() -> tuple[list[Any], set[Any]]:
    """Redes conectadas a esta máquina (LAN, Docker, VPN, Tailscale) y sus propias direcciones.
    Se mira cada minuto: la VPN sube y baja."""
    import json
    import subprocess
    import time

    if time.monotonic() - _MAQUINA["ts"] < 60:
        return _MAQUINA["redes"], _MAQUINA["propias"]
    redes: list[Any] = [ipaddress.ip_network("100.64.0.0/10")]   # Tailscale da una /32
    propias: set[Any] = set()
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5).stdout
        for iface in json.loads(out or "[]"):
            for a in iface.get("addr_info") or []:
                try:
                    red = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                except (KeyError, ValueError):
                    continue
                propias.add(red.ip)
                if not red.ip.is_loopback:
                    redes.append(red.network)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    _MAQUINA.update(ts=time.monotonic(), redes=redes, propias=propias)
    return redes, propias


# nc no: con una IP propia suele ser comprobar el propio listener (nc -z <ip> 9001)
_ESCANERES = frozenset({"nmap", "masscan", "rustscan", "naabu"})


def privada_fuera(ip: str, targets: Iterable[str], propias: Iterable[str] = (), via: str = "") -> bool:
    """Una dirección de tus redes (las conectadas a esta máquina, o local de enlace) que no es
    target. Una IP propia solo si se la escanea (con red host, es la propia VM; un curl a tu
    puerto para servir ficheros no cuenta). Las redes a las que se llega pivotando, tampoco."""
    addr = _ip(str(ip or "").split("%", 1)[0])
    if addr is None or addr.is_loopback or addr.is_unspecified or addr.is_global:
        return False
    redes, de_aqui = de_la_maquina()
    if addr in de_aqui or addr in {_ip(x) for x in propias}:
        return via in _ESCANERES and not any(addr in r for r in _redes(targets))
    if any(addr in r for r in _redes(targets)):
        return False
    return addr.is_link_local or any(addr.version == r.version and addr in r for r in redes)
