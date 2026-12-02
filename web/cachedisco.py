"""Caché de lo que se calcula de un run ya terminado (detalle, consola compacta).

Un run cerrado casi no cambia, pero rehacer su detalle relee y analiza toda la consola (26 MB en
runs largos, varios segundos). Se guarda con una firma de sus ficheros: si cambia algo (renombrar,
editar una ficha, el interruptor de la conciencia) o cambia el código, se recalcula. Va en
data/host/<id>, que el contenedor no ve.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

_RAIZ = Path(__file__).resolve().parents[1]


def _version_codigo() -> str:
    h = hashlib.sha1()
    for carpeta in ("web", "internal"):
        for p in sorted((_RAIZ / carpeta).rglob("*.py")):
            try:
                st = p.stat()
            except OSError:
                continue
            h.update(f"{p.relative_to(_RAIZ)}:{st.st_mtime_ns}:{st.st_size};".encode())
    return h.hexdigest()[:16]


VERSION = _version_codigo()


def _entradas(carpeta: Path) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    try:
        with os.scandir(carpeta) as it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                # Los ficheros de esta misma caché no cuentan (si no, guardar cambiaría la firma)
                if stat.S_ISREG(st.st_mode) and not e.name.startswith("cache-"):
                    out.append((e.name, st.st_mtime_ns, st.st_size))
    except OSError:
        pass
    return sorted(out)


def firma_run(root: Path, host: Path | None = None) -> str:
    """Ficheros del run (los de arriba y las fichas), los del host y la versión del código."""
    h = hashlib.sha1(VERSION.encode())
    for carpeta in (root, root / "findings", host):
        if carpeta is not None:
            h.update(repr((str(carpeta.name), _entradas(carpeta))).encode())
    return h.hexdigest()


def firma_fichero(path: Path) -> str:
    try:
        st = path.stat()
    except OSError:
        return ""
    return f"{VERSION}:{st.st_mtime_ns}:{st.st_size}"


class Cache:
    """Memoria (pocas entradas) + disco en data/host/<id>/<nombre>."""

    def __init__(self, nombre: str, maximo: int = 16):
        self.nombre = nombre
        self.maximo = maximo
        self._mem: OrderedDict[str, tuple[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def leer(self, clave: str, firma: str, host: Path) -> Any | None:
        with self._lock:
            hit = self._mem.get(clave)
            if hit and hit[0] == firma:
                self._mem.move_to_end(clave)
                return hit[1]
        try:
            raw = json.loads((host / self.nombre).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict) or raw.get("firma") != firma:
            return None
        self._recordar(clave, firma, raw.get("datos"))
        return raw.get("datos")

    def guardar(self, clave: str, firma: str, host: Path, datos: Any) -> None:
        self._recordar(clave, firma, datos)
        try:
            host.mkdir(parents=True, exist_ok=True)
            tmp = host / (self.nombre + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"firma": firma, "datos": datos}, fh, ensure_ascii=False)
            os.replace(tmp, host / self.nombre)
        except OSError:
            pass

    def olvidar(self, clave: str = "") -> None:
        with self._lock:
            if clave:
                self._mem.pop(clave, None)
            else:
                self._mem.clear()

    def _recordar(self, clave: str, firma: str, datos: Any) -> None:
        with self._lock:
            self._mem[clave] = (firma, datos)
            self._mem.move_to_end(clave)
            while len(self._mem) > self.maximo:
                self._mem.popitem(last=False)
