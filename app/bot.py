"""Bot de Telegram. Recibe mensajes, los analiza y responde con el nivel de riesgo.

El bot entra a las páginas desde su servidor (nunca desde el teléfono de la persona),
sin ejecutar nada, y NO guarda los mensajes.
"""
from __future__ import annotations

import asyncio
import html
import logging
from urllib.parse import urlparse

import httpx
from telegram import Update
from telegram.constants import ParseMode
from telegram.error import TelegramError
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from .analyzer import _dominio_base, analizar_mensaje, analizar_nombre_archivo, cargar_lista, ocultar_enlace
from .comunidad import (
    MAX_CARACTERES,
    Limitador,
    agregar_a_lista,
    es_dominio_oficial,
    limpiar_dominio,
)
from .config import Config
from .formato import TEXTO_AYUDA, TEXTO_INICIO, formatear
from .inspector import es_sitio_oficial, revisar_pagina
from .reputation import (
    MAX_URLS_VT,
    TRADUCCION_AMENAZAS,
    consultar_safe_browsing,
    consultar_virustotal,
)

log = logging.getLogger(__name__)

MAX_PAGINAS = 2           # páginas que se revisan por mensaje
MAX_REVISIONES_HORA = 15  # revisiones por persona cada hora
REVISIONES_A_LA_VEZ = 3   # visitas simultáneas en todo el bot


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


async def _inspeccionar(resultado, user_id: int, context: ContextTypes.DEFAULT_TYPE) -> None:
    """El bot entra a las páginas por la persona y suma lo que encuentre."""
    bd = context.application.bot_data
    candidatas = [u for u in resultado.urls if u.puntaje < 10 and not es_sitio_oficial(u.host)][:MAX_PAGINAS]
    if not candidatas:
        return
    if not bd["limitador_paginas"].permitir(user_id):
        resultado.agregar_extra(0, "No revisé la página porque pediste muchas revisiones en la última hora")
        return
    async with bd["semaforo"]:
        for u in candidatas:
            try:
                insp, hallazgos = await revisar_pagina(u.url, bd["lista_negra"], bd["http"])
            except Exception:  # una página rara nunca debe tumbar la respuesta
                log.exception("Falló la revisión de una página")
                continue
            if insp.entro:
                resultado.paginas_revisadas += 1
            if insp.entro and insp.url_final and insp.url_final not in resultado.destinos:
                host_final = (urlparse(insp.url_final).hostname or "").lower()
                if host_final and _dominio_base(host_final) != _dominio_base(u.host):
                    resultado.destinos.append(insp.url_final)  # el enlace llevaba a otro sitio
            for puntos, motivo in hallazgos:
                resultado.agregar_extra(puntos, motivo)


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
    if resultado.urls:
        try:
            await msg.chat.send_action("typing")
        except Exception:
            pass
        await _inspeccionar(resultado, msg.from_user.id, context)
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


USO_REPORTAR = (
    "📩 <b>Reportar una estafa</b>\n\n"
    "Escribe <code>/reportar</code> seguido del mensaje o enlace, o responde al mensaje "
    "sospechoso con <code>/reportar</code>.\n\n"
    "Tu reporte se envía <b>sin tu nombre</b> al administrador, que decide si el dominio "
    "entra a la lista de bloqueo. No pongas datos personales ni claves."
)


async def _reportar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    cfg: Config = context.application.bot_data["cfg"]
    if cfg.admin_chat_id is None:
        await msg.reply_text("Los reportes todavía no están activados en este bot.")
        return

    texto = " ".join(context.args) if context.args else ""
    if not texto and msg.reply_to_message:
        texto = msg.reply_to_message.text or msg.reply_to_message.caption or ""
    texto = texto.strip()
    if not texto:
        await msg.reply_text(USO_REPORTAR, parse_mode=ParseMode.HTML)
        return

    limitador: Limitador = context.application.bot_data["limitador"]
    if not limitador.permitir(msg.from_user.id):
        await msg.reply_text("Ya enviaste varios reportes en la última hora. Intenta más tarde.")
        return

    texto = texto[:MAX_CARACTERES]
    lista_negra: set[str] = context.application.bot_data["lista_negra"]
    resultado = analizar_mensaje(texto, lista_negra)
    # Apagamos los enlaces para que el administrador no los toque sin querer.
    seguro = texto
    for u in sorted(resultado.urls, key=lambda x: len(x.url), reverse=True):
        seguro = seguro.replace(u.url, ocultar_enlace(u.url))
    enlaces = ", ".join(ocultar_enlace(u.url) for u in resultado.urls[:5]) or "ninguno"
    aviso = (
        "📩 Nuevo reporte (anónimo)\n"
        f"Análisis automático: {resultado.nivel} (puntaje {resultado.puntaje})\n"
        f"Enlaces: {enlaces}\n\n"
        f"Texto:\n{seguro}\n\n"
        "Para bloquear un dominio: /agregar dominio.com"
    )
    try:
        await context.bot.send_message(chat_id=cfg.admin_chat_id, text=aviso, disable_web_page_preview=True)
    except TelegramError:
        log.exception("No se pudo enviar el reporte al administrador")
        await msg.reply_text("⚠️ No pude enviar tu reporte ahora. Inténtalo más tarde.")
        return
    await msg.reply_text("✅ Gracias. Tu reporte fue enviado. Mientras tanto, no abras ese enlace.")


async def _miid(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"Tu ID de Telegram es: <code>{update.effective_user.id}</code>",
        parse_mode=ParseMode.HTML,
    )


async def _alertas(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cfg: Config = context.application.bot_data["cfg"]
    if cfg.canal_alertas:
        await update.message.reply_text(
            f"🔔 Únete al canal de alertas para enterarte de las estafas nuevas:\n{cfg.canal_alertas}"
        )
    else:
        await update.message.reply_text("Todavía no hay un canal de alertas configurado.")


async def _agregar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Solo para el administrador: bloquea un dominio de inmediato."""
    msg = update.message
    cfg: Config = context.application.bot_data["cfg"]
    if cfg.admin_chat_id is None or update.effective_user.id != cfg.admin_chat_id:
        return  # los demás no ven este comando
    dominio = limpiar_dominio(" ".join(context.args)) if context.args else None
    if not dominio:
        await msg.reply_text("Uso: /agregar dominio.com")
        return
    if es_dominio_oficial(dominio):
        await msg.reply_text(f"No lo agrego: {dominio} parece un sitio oficial.")
        return
    lista_negra: set[str] = context.application.bot_data["lista_negra"]
    if dominio in lista_negra:
        await msg.reply_text(f"{dominio} ya estaba en la lista.")
        return
    lista_negra.add(dominio)
    agregar_a_lista(cfg.ruta_lista_negra, dominio)
    await msg.reply_text(
        f"✅ Bloqueado: {dominio}\n\n"
        "Ya funciona, pero en la nube se borra al reiniciar. Para que quede permanente, "
        f"agrega la línea «{dominio}» a data/dominios_sospechosos.txt en GitHub."
    )


async def _al_iniciar(app: Application) -> None:
    app.bot_data["http"] = httpx.AsyncClient(timeout=8.0)
    app.bot_data["semaforo"] = asyncio.Semaphore(REVISIONES_A_LA_VEZ)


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
    app.bot_data["limitador"] = Limitador()
    app.bot_data["limitador_paginas"] = Limitador(maximo=MAX_REVISIONES_HORA)

    privado = filters.ChatType.PRIVATE
    app.add_handler(CommandHandler("start", _inicio, filters=privado))
    app.add_handler(CommandHandler("ayuda", _ayuda, filters=privado))
    app.add_handler(CommandHandler("reportar", _reportar, filters=privado))
    app.add_handler(CommandHandler("alertas", _alertas, filters=privado))
    app.add_handler(CommandHandler("miid", _miid, filters=privado))
    app.add_handler(CommandHandler("agregar", _agregar, filters=privado))
    app.add_handler(MessageHandler(privado & filters.Document.ALL, _documento))
    app.add_handler(MessageHandler(privado & (filters.TEXT | filters.CAPTION) & ~filters.COMMAND, _texto))
    return app
