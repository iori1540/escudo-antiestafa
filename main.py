"""Punto de entrada: python main.py"""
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
    print("Escudo Antiestafa en marcha. Pulsa Ctrl+C para detenerlo.")
    app.run_polling()


if __name__ == "__main__":
    main()
