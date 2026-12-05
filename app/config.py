"""Lectura de la configuración desde el archivo .env (o variables de entorno)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Config:
    telegram_token: str
    safe_browsing_key: str
    virustotal_key: str
    ruta_lista_negra: Path


def cargar_config(exigir_token: bool = True) -> Config:
    load_dotenv(RAIZ / ".env")
    token = os.getenv("TELEGRAM_TOKEN", "").strip()
    if exigir_token and not token:
        raise SystemExit(
            "Falta TELEGRAM_TOKEN. Copia .env.example a .env y pega ahí el token "
            "que te dio @BotFather en Telegram."
        )
    return Config(
        telegram_token=token,
        safe_browsing_key=os.getenv("SAFE_BROWSING_API_KEY", "").strip(),
        virustotal_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        ruta_lista_negra=RAIZ / "data" / "dominios_sospechosos.txt",
    )
