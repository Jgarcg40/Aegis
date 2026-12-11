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


def _abrir_bajo(raiz: Path | str, rel: str, flags: int, *, crear: bool) -> int:
    """fd de raiz/rel sin seguir enlaces en ninguna carpeta por debajo de raiz: el contenedor
    puede cambiar findings/ por un enlace mientras el host trabaja dentro."""
    partes = [p for p in Path(rel).parts if p not in ("", ".")]
    if not partes or ".." in partes or Path(rel).is_absolute():
        raise OSError(f"ruta no válida: {rel}")
    fd = os.open(raiz, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for nombre in partes[:-1]:
            if crear:
                try:
                    os.mkdir(nombre, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            nuevo = os.open(nombre, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nuevo
        f = os.open(partes[-1], flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644, dir_fd=fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(os.fstat(f).st_mode):
        os.close(f)
        raise OSError(f"{rel} no es un fichero normal")
    return f


def escribir_bajo(raiz: Path | str, rel: str, texto: str, *, anadir: bool = False) -> None:
    """Escribe (o añade al final de) raiz/rel sin seguir enlaces."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if anadir else os.O_TRUNC)
    with os.fdopen(_abrir_bajo(raiz, rel, flags, crear=True), "w", encoding="utf-8") as fh:
        fh.write(texto)


def leer_bajo(raiz: Path | str, rel: str, limite: int = -1) -> bytes:
    """Lee raiz/rel sin seguir enlaces: un enlace del contenedor no puede sacar ficheros del host."""
    with os.fdopen(_abrir_bajo(raiz, rel, os.O_RDONLY, crear=False), "rb") as fh:
        return fh.read(limite)


def leer_estado(raiz: Path | str, cap: int = 64_000) -> str:
    """STATE.md del run. Si el agente lleva el suyo, render_md deja el automático en
    STATE.auto.md; cuando ese es más reciente va debajo, para no quedarse con uno viejo."""
    def uno(nombre: str) -> tuple[str, int]:
        try:
            st = os.stat(Path(raiz) / nombre, follow_symlinks=False)
            return leer_bajo(raiz, nombre, cap).decode("utf-8", errors="replace"), st.st_mtime_ns
        except OSError:
            return "", 0

    agente, t_agente = uno("STATE.md")
    auto, t_auto = uno("STATE.auto.md")
    if not auto.strip() or t_auto <= t_agente:
        return agente
    if not agente.strip():
        return auto
    cuerpo = auto.split("\n", 1)[1] if auto.startswith("# ") else auto
    return agente.rstrip() + "\n\n## Estado automático (más reciente que el del agente)\n\n" + cuerpo.lstrip("\n")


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
