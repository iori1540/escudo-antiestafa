"""Funciones de la comunidad: reportes de estafas y mantenimiento de la lista negra.

No usa base de datos: los reportes se reenvían al administrador por Telegram y él
decide qué dominios entran a la lista. Así nadie puede "envenenar" la lista con
reportes falsos.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from pathlib import Path

from . import rules_data as R

_ETIQUETA = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMINIO_RE = re.compile(rf"^(?:{_ETIQUETA}\.)+[a-z]{{2,24}}$")

MAX_REPORTES = 5          # por usuario...
VENTANA_SEGUNDOS = 3600   # ...cada hora
MAX_CARACTERES = 1000


def limpiar_dominio(texto: str) -> str | None:
    """Convierte lo que escriba el administrador en un dominio limpio, o None si no sirve."""
    d = texto.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)          # quita http://
    d = re.sub(r"^hxxps?://", "", d)
    d = d.replace("[.]", ".")
    d = re.split(r"[/?#:\s]", d, maxsplit=1)[0]  # quita ruta, puerto, etc.
    d = d.removeprefix("www.")
    return d if _DOMINIO_RE.match(d) else None


def es_dominio_oficial(dominio: str) -> bool:
    """Evita bloquear por error a un banco o entidad oficial."""
    oficiales = {d for lista in R.MARCAS.values() for d in lista}
    if any(dominio == s or dominio.endswith("." + s) for s in R.SUFIJOS_OFICIALES):
        return True
    return any(dominio == o or dominio.endswith("." + o) for o in oficiales)


def agregar_a_lista(ruta: Path, dominio: str) -> None:
    """Añade el dominio al final del archivo de la lista negra."""
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("a", encoding="utf-8") as f:
        f.write(f"{dominio}\n")


class Limitador:
    """Limita cuántos reportes puede mandar cada usuario por hora (en memoria)."""

    def __init__(self, maximo: int = MAX_REPORTES, ventana: int = VENTANA_SEGUNDOS) -> None:
        self.maximo = maximo
        self.ventana = ventana
        self._marcas: dict[int, deque[float]] = defaultdict(deque)

    def permitir(self, usuario: int, ahora: float | None = None) -> bool:
        t = time.monotonic() if ahora is None else ahora
        cola = self._marcas[usuario]
        while cola and t - cola[0] > self.ventana:
            cola.popleft()
        if len(cola) >= self.maximo:
            return False
        cola.append(t)
        return True
