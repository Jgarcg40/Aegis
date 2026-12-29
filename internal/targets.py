from __future__ import annotations

import csv
import ipaddress
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

_HOSTPORT = re.compile(
    r"^(?P<host>(?:\d{1,3}(?:\.\d{1,3}){3})|(?:\[[0-9a-fA-F:]+\])):(?P<port>\d{1,5})$"
)

_DOMAIN_RE = re.compile(
    r"^(?P<host>[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.(?P<tld>[a-zA-Z]{2,63}))"
    r"(?::(?P<port>\d{1,5}))?(?P<path>/.*)?$"
)
_FILE_EXTS = frozenset({
    "txt", "csv", "json", "yaml", "yml", "conf", "cfg", "log", "xml", "ini",
})
_DNS_CACHE: dict[str, tuple[float, tuple[str, ...]]] = {}
_DNS_TTL_S = 300.0
_DNS_NEG_TTL_S = 15.0


def _norm_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def resolve_host_ips(host: str) -> tuple[str, ...]:
    """Resuelve IPs (IPv4/IPv6) de un dominio con caché TTL; no cachea fallos DNS y filtra loopback/link-local."""
    h = str(host or "").strip().strip("[]").lower()
    if not h:
        return ()
    lit = _norm_ip(h)
    if lit is not None:
        return (str(lit),)
    now = time.monotonic()
    cached = _DNS_CACHE.get(h)
    if cached is not None:
        ttl = _DNS_TTL_S if cached[1] else _DNS_NEG_TTL_S
        if (now - cached[0]) < ttl:
            return cached[1]
    ips: list[str] = []
    seen: set[str] = set()
    try:
        for info in socket.getaddrinfo(h, None, type=socket.SOCK_STREAM):
            raw_ip = str(info[4][0]).split("%", 1)[0]
            addr = _norm_ip(raw_ip)
            if addr is None:
                continue
            if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
                continue
            norm = str(addr)
            if norm not in seen:
                seen.add(norm)
                ips.append(norm)
    except OSError:
        pass
    res = tuple(ips)
    _DNS_CACHE[h] = (now, res)
    return res


@dataclass(frozen=True)
class Target:
    raw: str
    kind: str  # ipv4 | ipv6 | hostport | cidr | url
    value: str
    port: int | None = None

    def asset(self) -> str:
        if self.port and self.kind != "url":
            return f"{self.value}:{self.port}"
        return self.value

    def in_scope_ip(self, ip: str) -> bool:
        addr = _norm_ip(ip)
        if addr is None:
            return False
        if self.kind == "cidr":
            return addr in ipaddress.ip_network(self.value, strict=False)
        if self.kind in {"ipv4", "ipv6", "hostport"}:
            try:
                return addr == ipaddress.ip_address(self.value)
            except ValueError:
                return False
        if self.kind == "url":
            host = urlparse(self.value).hostname
            if not host:
                return False
            try:
                return addr == ipaddress.ip_address(host)
            except ValueError:
                return any(addr == ipaddress.ip_address(x) for x in resolve_host_ips(host))
        return False


def target_str(t: object) -> str:
    """Host:puerto de una fila de meta.targets si se conoce; si no, solo el host."""
    if not isinstance(t, dict):
        return ""
    raw = str(t.get("raw") or "").strip()
    if raw:
        return raw
    value = str(t.get("value") or "").strip()
    port = t.get("port")
    return f"{value}:{port}" if value and port else value


def parse_targets(spec: str) -> list[Target]:
    spec = spec.strip()
    if not spec:
        raise ValueError("target vacío")
    path = Path(spec)
    if path.is_file():
        return _from_file(path)
    if "," in spec:
        items: list[Target] = []
        for part in spec.split(","):
            part = part.strip()
            if part:
                items.append(parse_one(part))
        if not items:
            raise ValueError("lista de targets vacía")
        return _dedupe(items)
    return [parse_one(spec)]


def parse_one(item: str) -> Target:
    item = item.strip()
    if not item or item.startswith("#"):
        raise ValueError("target vacío")
    if item.startswith(("http://", "https://")):
        parsed = urlparse(item)
        if not parsed.hostname:
            raise ValueError(f"URL inválida: {item}")
        return Target(raw=item, kind="url", value=item, port=parsed.port)
    try:
        net = ipaddress.ip_network(item, strict=False)
        if "/" in item:
            return Target(raw=item, kind="cidr", value=str(net))
    except ValueError:
        pass
    m = _HOSTPORT.match(item)
    if m:
        host = m.group("host").strip("[]")
        port = int(m.group("port"))
        if not 1 <= port <= 65535:
            raise ValueError(f"puerto inválido: {item}")
        kind = "hostport"
        try:
            addr = ipaddress.ip_address(host)
            return Target(raw=item, kind=kind, value=str(addr), port=port)
        except ValueError as exc:
            raise ValueError(f"host inválido: {item}") from exc
    try:
        addr = ipaddress.ip_address(item)
        kind = "ipv4" if addr.version == 4 else "ipv6"
        return Target(raw=item, kind=kind, value=str(addr))
    except ValueError:
        pass
    dm = _DOMAIN_RE.match(item)
    if dm and dm.group("tld").lower() not in _FILE_EXTS:
        port_s = dm.group("port")
        port_v = int(port_s) if port_s else None
        if port_v is not None and not 1 <= port_v <= 65535:
            raise ValueError(f"puerto inválido: {item}")
        scheme = "http" if port_v == 80 else "https"
        url = f"{scheme}://{item}"
        return Target(raw=url, kind="url", value=url, port=port_v)
    raise ValueError(
        f"target no reconocido: {item}. "
        "Usa IPv4, IPv6, IP:puerto, CIDR, dominio (hola.es), URL http(s) o un archivo/CSV."
    )


def _from_file(path: Path) -> list[Target]:
    text = path.read_text(encoding="utf-8")
    items: list[Target] = []
    if path.suffix.lower() == ".csv" or "," in text.splitlines()[0] if text.strip() else False:
        reader = csv.reader(text.splitlines())
        for row in reader:
            for cell in row:
                cell = cell.strip()
                if cell and not cell.startswith("#") and cell.lower() not in {"target", "targets", "ip", "url"}:
                    items.append(parse_one(cell))
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "," in line:
                for cell in line.split(","):
                    cell = cell.strip()
                    if cell:
                        items.append(parse_one(cell))
            else:
                items.append(parse_one(line))
    if not items:
        raise ValueError(f"ningún target en {path}")
    return _dedupe(items)


def _dedupe(items: list[Target]) -> list[Target]:
    seen: set[str] = set()
    out: list[Target] = []
    for t in items:
        key = f"{t.kind}:{t.value}:{t.port}"
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


IP_KINDS = frozenset({"ipv4", "ipv6", "hostport", "cidr"})


def has_ip_target(targets: list[Target]) -> bool:
    """True si hay una IP/CIDR (una URL sola no cuenta)."""
    return any(t.kind in IP_KINDS for t in targets)


def has_cidr(targets: list[Target]) -> bool:
    """True si hay al menos un prefijo CIDR."""
    return any(t.kind == "cidr" for t in targets)


def ip_in_scope(ip: str, targets: list[Target]) -> bool:
    return any(t.in_scope_ip(ip) for t in targets)
