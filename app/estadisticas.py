"""Estadísticas en vivo del bot y del panel web.

Todo es ANÓNIMO y vive en memoria (se reinicia cuando el servidor se reinicia):
- No se guarda el texto de los mensajes, ni los enlaces, ni quién preguntó.
- Las "señales más frecuentes" se normalizan para quitar nombres de sitios.
"""
from __future__ import annotations

import asyncio
import re
import time
from collections import Counter, deque

MAX_RECIENTES = 40
HORAS_GRAFICO = 12
MAX_SUSCRIPTORES = 100


def normalizar_senal(motivo: str) -> str:
    """Deja el tipo de señal sin datos del usuario: «bcp» -> «…», (sitio) -> nada, 12 -> N."""
    m = re.sub(r"«[^»]*»", "«…»", motivo)
    m = re.sub(r"\([^)]*\)", "", m)
    m = re.sub(r"\d+", "N", m)
    return re.sub(r"\s+", " ", m).strip(" .:")


class Estadisticas:
    def __init__(self) -> None:
        self.inicio = time.time()
        self.total = 0
        self.niveles: Counter[str] = Counter()
        self.origenes: Counter[str] = Counter()
        self.senales: Counter[str] = Counter()
        self.paginas_revisadas = 0
        self._horas: dict[int, list[int]] = {}   # hora (época//3600) -> [total, peligrosos]
        self.recientes: deque[dict] = deque(maxlen=MAX_RECIENTES)
        self._suscriptores: set[asyncio.Queue] = set()

    # ------------------------------------------------------------ registrar
    def registrar(self, origen: str, resultado, ahora: float | None = None) -> dict:
        t = time.time() if ahora is None else ahora
        nivel = resultado.nivel
        self.total += 1
        self.niveles[nivel] += 1
        self.origenes[origen] += 1
        self.paginas_revisadas += resultado.paginas_revisadas
        for motivo in resultado.motivos:
            self.senales[normalizar_senal(motivo)] += 1

        hora = int(t // 3600)
        celda = self._horas.setdefault(hora, [0, 0])
        celda[0] += 1
        celda[1] += 1 if nivel == "PELIGROSO" else 0
        for h in [h for h in self._horas if h < hora - 48]:
            del self._horas[h]

        evento = {
            "t": int(t * 1000),
            "origen": origen,
            "nivel": nivel,
            "puntaje": resultado.puntaje,
            "senales": len(resultado.motivos),
            "paginas": resultado.paginas_revisadas,
        }
        self.recientes.append(evento)
        for cola in list(self._suscriptores):
            try:
                cola.put_nowait(evento)
            except asyncio.QueueFull:
                pass  # un cliente lento se pierde algún evento, no pasa nada
        return evento

    # ------------------------------------------------------------ consultar
    def instantanea(self, ahora: float | None = None) -> dict:
        t = time.time() if ahora is None else ahora
        hora = int(t // 3600)
        horas = []
        for h in range(hora - HORAS_GRAFICO + 1, hora + 1):
            total, peligrosos = self._horas.get(h, [0, 0])
            horas.append({"t": h * 3600 * 1000, "total": total, "peligrosos": peligrosos})
        return {
            "total": self.total,
            "niveles": {
                "PELIGROSO": self.niveles["PELIGROSO"],
                "SOSPECHOSO": self.niveles["SOSPECHOSO"],
                "SIN_SENALES": self.niveles["SIN_SENALES"],
                "SIN_ENLACES": self.niveles["SIN_ENLACES"],
            },
            "origenes": dict(self.origenes),
            "paginas_revisadas": self.paginas_revisadas,
            "senales": [{"texto": s, "n": n} for s, n in self.senales.most_common(8)],
            "horas": horas,
            "recientes": list(self.recientes)[-15:][::-1],
            "desde": int(self.inicio * 1000),
        }

    # ----------------------------------------------------------- tiempo real
    def suscribir(self) -> asyncio.Queue | None:
        if len(self._suscriptores) >= MAX_SUSCRIPTORES:
            return None
        cola: asyncio.Queue = asyncio.Queue(maxsize=50)
        self._suscriptores.add(cola)
        return cola

    def desuscribir(self, cola: asyncio.Queue) -> None:
        self._suscriptores.discard(cola)

    @property
    def conectados(self) -> int:
        return len(self._suscriptores)
