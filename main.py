"""Punto de entrada: python main.py

Arranca TODO en un solo proceso:
  - el bot de Telegram
  - el panel web (http://localhost:8080 en tu PC, o la dirección de Render en la nube)

En tu PC el bot usa "polling" (pregunta a Telegram si hay mensajes).
En la nube (Render) usa "webhook" (Telegram le avisa al servidor cuando hay un mensaje).
"""
import asyncio
import hashlib
import logging

import uvicorn
from telegram import Update

from app.bot import crear_aplicacion
from app.config import cargar_config
from app.web import crear_web


async def correr() -> None:
    cfg = cargar_config()
    app = crear_aplicacion(cfg)
    en_la_nube = bool(cfg.webhook_url)

    # La ruta y el secreto se derivan del token para no exponerlo en ninguna dirección.
    ruta = hashlib.sha256(("ruta" + cfg.telegram_token).encode()).hexdigest()[:40]
    secreto = hashlib.sha256(("secreto" + cfg.telegram_token).encode()).hexdigest()[:40]

    web = crear_web(app, ruta if en_la_nube else "", secreto)
    servidor = uvicorn.Server(
        uvicorn.Config(web, host="0.0.0.0", port=cfg.puerto, log_level="warning", access_log=False)
    )
    # uvicorn ya maneja Ctrl+C y el apagado del hosting; no dejamos que lo pise otro manejador.
    async with app:
        await app.start()
        try:
            if en_la_nube:
                await app.bot.set_webhook(
                    url=f"{cfg.webhook_url}/telegram/{ruta}",
                    secret_token=secreto,
                    allowed_updates=Update.ALL_TYPES,
                )
                print("Escudo Antiestafa en marcha (nube): bot + panel web.")
            else:
                await app.bot.delete_webhook()
                await app.updater.start_polling(allowed_updates=Update.ALL_TYPES)
                print(f"Escudo Antiestafa en marcha. Panel web: http://localhost:{cfg.puerto}")
                print("Pulsa Ctrl+C para detenerlo.")
            await servidor.serve()
        finally:
            if not en_la_nube and app.updater and app.updater.running:
                await app.updater.stop()
            await app.stop()
            await app.bot_data["http"].aclose()


def main() -> None:
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        level=logging.INFO,
    )
    # No registramos el contenido de los mensajes, solo eventos del sistema.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        asyncio.run(correr())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
