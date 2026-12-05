"""Punto de entrada: python main.py

- En tu PC usa "polling" (el bot pregunta a Telegram si hay mensajes).
- En la nube (Render) usa "webhook" (Telegram le avisa al bot cuando hay un mensaje).
"""
import hashlib
import logging

from app.bot import crear_aplicacion
from app.config import cargar_config


def main() -> None:
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        level=logging.INFO,
    )
    # No registramos el contenido de los mensajes, solo eventos del sistema.
    logging.getLogger("httpx").setLevel(logging.WARNING)

    cfg = cargar_config()
    app = crear_aplicacion(cfg)

    if cfg.webhook_url:
        # La ruta y el secreto se derivan del token para no exponerlo en la URL.
        ruta = hashlib.sha256(("ruta" + cfg.telegram_token).encode()).hexdigest()[:40]
        secreto = hashlib.sha256(("secreto" + cfg.telegram_token).encode()).hexdigest()[:40]
        print("Escudo Antiestafa en marcha (modo nube / webhook).")
        app.run_webhook(
            listen="0.0.0.0",
            port=cfg.puerto,
            url_path=ruta,
            webhook_url=f"{cfg.webhook_url}/{ruta}",
            secret_token=secreto,
        )
    else:
        print("Escudo Antiestafa en marcha. Pulsa Ctrl+C para detenerlo.")
        app.run_polling()


if __name__ == "__main__":
    main()
