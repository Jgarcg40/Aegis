"""Escribir en la carpeta de un run desde el host.

El contenedor (root) monta esa carpeta en escritura y puede dejar un enlace con el nombre de un
fichero que el host va a escribir (CONSCIENCE.md, console.log, meta.json…): con un write_text
normal, el host sobrescribiría el destino del enlace (p. ej. ~/.bashrc). Aquí nunca se siguen
enlaces y solo se escribe en ficheros normales.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def _abrir(path: Path, flags: int) -> int:
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(f"{path} no es un fichero normal")
    return fd


def escribir(path: Path | str, texto: str, *, anadir: bool = False) -> None:
    """write_text (o añadir al final) sin seguir enlaces."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if anadir else os.O_TRUNC)
    fd = _abrir(Path(path), flags)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(texto)


def escribir_bajo(raiz: Path | str, rel: str, texto: str) -> None:
    """Escribe raiz/rel sin seguir enlaces en ninguna carpeta por debajo de raiz: el contenedor
    puede cambiar findings/ por un enlace mientras el host escribe dentro."""
    partes = [p for p in Path(rel).parts if p not in ("", ".")]
    if not partes or ".." in partes or Path(rel).is_absolute():
        raise OSError(f"ruta no válida: {rel}")
    fd = os.open(raiz, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for nombre in partes[:-1]:
            try:
                os.mkdir(nombre, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            nuevo = os.open(nombre, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nuevo
        f = os.open(partes[-1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK,
                    0o644, dir_fd=fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(os.fstat(f).st_mode):
        os.close(f)
        raise OSError(f"{rel} no es un fichero normal")
    with os.fdopen(f, "w", encoding="utf-8") as fh:
        fh.write(texto)


def escribir_atomico(path: Path | str, texto: str, *, modo: int = 0o644) -> None:
    """Temporal nuevo (O_EXCL) y rename: ni el temporal ni el destino siguen enlaces."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    try:
        os.unlink(tmp)   # unlink no sigue el enlace: si el contenedor dejó uno, se va
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, modo)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(texto)
    os.replace(tmp, path)


def quitar_enlaces_fuera(raiz: Path | str) -> int:
    """Quita los enlaces de la carpeta del run que apuntan fuera de ella. Se hace antes del
    informe (el contenedor ya no corre): así lo que escribe el cierre no sale de la carpeta."""
    raiz = Path(raiz)
    real = os.path.realpath(raiz)
    quitados = 0
    for dirpath, dirnames, filenames in os.walk(raiz, followlinks=False):
        for nombre in dirnames + filenames:
            p = os.path.join(dirpath, nombre)
            if not os.path.islink(p):
                continue
            destino = os.path.realpath(p)
            if destino != real and not destino.startswith(real + os.sep):
                try:
                    os.unlink(p)
                    quitados += 1
                except OSError:
                    pass
    return quitados
