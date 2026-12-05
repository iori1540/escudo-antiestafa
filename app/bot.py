"""Bot de Telegram. Recibe mensajes, los analiza y responde con el nivel de riesgo.

El bot NUNCA abre los enlaces y NO guarda los mensajes.
"""
from __future__ import annotations

import html
import logging

import httpx
from telegram import Update
from telegram.constants import ParseMode
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from .analyzer import analizar_mensaje, analizar_nombre_archivo, cargar_lista
from .config import Config
from .formato import TEXTO_AYUDA, TEXTO_INICIO, formatear
from .reputation import (
    MAX_URLS_VT,
    TRADUCCION_AMENAZAS,
    consultar_safe_browsing,
    consultar_virustotal,
)

log = logging.getLogger(__name__)


async def _enriquecer(resultado, cfg: Config, cliente: httpx.AsyncClient) -> None:
    """Suma la opinión de Safe Browsing y VirusTotal (si hay claves configuradas)."""
    urls = [u.url for u in resultado.urls]
    if not urls:
        return

    for url, tipos in (await consultar_safe_browsing(cliente, cfg.safe_browsing_key, urls)).items():
        nombres = ", ".join(TRADUCCION_AMENAZAS.get(t, t) for t in tipos)
        resultado.agregar_extra(8, f"Google Safe Browsing lo marca como peligroso ({nombres})")

    for url in urls[:MAX_URLS_VT]:
        veredicto = await consultar_virustotal(cliente, cfg.virustotal_key, url)
        if veredicto is None:
            continue
        malicioso, sospechoso = veredicto
        if malicioso >= 3:
            resultado.agregar_extra(6, f"VirusTotal: {malicioso} motores de seguridad lo marcan como malicioso")
        elif malicioso + sospechoso >= 1:
            resultado.agregar_extra(2, f"VirusTotal: {malicioso + sospechoso} motor(es) lo marcan como sospechoso")


async def _inicio(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(TEXTO_INICIO, parse_mode=ParseMode.HTML)


async def _ayuda(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(TEXTO_AYUDA, parse_mode=ParseMode.HTML)


async def _texto(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    texto = msg.text or msg.caption or ""
    cfg: Config = context.application.bot_data["cfg"]
    lista_negra: set[str] = context.application.bot_data["lista_negra"]
    cliente: httpx.AsyncClient = context.application.bot_data["http"]

    resultado = analizar_mensaje(texto, lista_negra)
    await _enriquecer(resultado, cfg, cliente)
    await msg.reply_text(
        formatear(resultado),
        parse_mode=ParseMode.HTML,
        disable_web_page_preview=True,
    )


async def _documento(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Revisa solo el nombre del archivo. El archivo NO se descarga."""
    msg = update.message
    nombre = msg.document.file_name or ""
    resultado = analizar_nombre_archivo(nombre)
    if resultado.puntaje == 0:
        await msg.reply_text(
            f"No descargué «{html.escape(nombre)}» y no puedo revisar su contenido. "
            "Si no lo esperabas, no lo abras.",
            parse_mode=ParseMode.HTML,
        )
        return
    resultado.hallazgos_extra.insert(0, f"Archivo recibido: {nombre}")
    await msg.reply_text(formatear(resultado), parse_mode=ParseMode.HTML)


async def _al_iniciar(app: Application) -> None:
    app.bot_data["http"] = httpx.AsyncClient(timeout=8.0)


async def _al_cerrar(app: Application) -> None:
    await app.bot_data["http"].aclose()


def crear_aplicacion(cfg: Config) -> Application:
    app = (
        Application.builder()
        .token(cfg.telegram_token)
        .post_init(_al_iniciar)
        .post_shutdown(_al_cerrar)
        .build()
    )
    app.bot_data["cfg"] = cfg
    app.bot_data["lista_negra"] = cargar_lista(cfg.ruta_lista_negra)

    privado = filters.ChatType.PRIVATE
    app.add_handler(CommandHandler("start", _inicio, filters=privado))
    app.add_handler(CommandHandler("ayuda", _ayuda, filters=privado))
    app.add_handler(MessageHandler(privado & filters.Document.ALL, _documento))
    app.add_handler(MessageHandler(privado & (filters.TEXT | filters.CAPTION) & ~filters.COMMAND, _texto))
    return app
