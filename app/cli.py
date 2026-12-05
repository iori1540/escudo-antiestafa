"""Prueba el analizador desde la consola, sin Telegram ni claves.

Uso:
    python -m app.cli "Tu cuenta será bloqueada, ingresa a bit.ly/abc123"
    python -m app.cli            (te pide el mensaje)
"""
from __future__ import annotations

import sys

from .analyzer import analizar_mensaje, cargar_lista
from .config import RAIZ
from .formato import formatear


def main() -> None:
    texto = " ".join(sys.argv[1:]) or input("Pega el mensaje a analizar: ")
    lista_negra = cargar_lista(RAIZ / "data" / "dominios_sospechosos.txt")
    resultado = analizar_mensaje(texto, lista_negra)
    print()
    print(formatear(resultado, usar_html=False))
    print(f"\n[puntaje: {resultado.puntaje} | nivel: {resultado.nivel}]")


if __name__ == "__main__":
    main()
