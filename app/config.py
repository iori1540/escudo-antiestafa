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
    admin_chat_id: int | None = None   # quién recibe los reportes y puede usar /agregar
    canal_alertas: str = ""            # enlace del canal de Telegram con las alertas
    webhook_url: str = ""              # si hay URL pública, el bot usa webhook (nube)
    puerto: int = 8080


def _entero(valor: str) -> int | None:
    try:
        return int(valor.strip())
    except ValueError:
        return None


def cargar_config(exigir_token: bool = True) -> Config:
    load_dotenv(RAIZ / ".env")
    token = os.getenv("TELEGRAM_TOKEN", "").strip()
    if exigir_token and not token:
        raise SystemExit(
            "Falta TELEGRAM_TOKEN. Copia .env.example a .env y pega ahí el token "
            "que te dio @BotFather en Telegram."
        )
    # Render define RENDER_EXTERNAL_URL solo; en otros sitios usa WEBHOOK_URL.
    webhook = (os.getenv("WEBHOOK_URL") or os.getenv("RENDER_EXTERNAL_URL") or "").strip().rstrip("/")
    return Config(
        telegram_token=token,
        safe_browsing_key=os.getenv("SAFE_BROWSING_API_KEY", "").strip(),
        virustotal_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        ruta_lista_negra=RAIZ / "data" / "dominios_sospechosos.txt",
        admin_chat_id=_entero(os.getenv("ADMIN_CHAT_ID", "")),
        canal_alertas=os.getenv("CANAL_ALERTAS", "").strip(),
        webhook_url=webhook,
        puerto=_entero(os.getenv("PORT", "")) or 8080,
    )
