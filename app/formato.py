"""Convierte un Resultado en el texto que ve el usuario (HTML de Telegram o texto plano)."""
from __future__ import annotations

import html

from . import telefonos as TEL

from .analyzer import (
    NIVEL_PELIGROSO,
    NIVEL_SIN_ENLACES,
    NIVEL_SIN_SENALES,
    NIVEL_SOSPECHOSO,
    Resultado,
    ocultar_enlace,
)

TEXTO_INICIO = (
    "🛡️ <b>Escudo Antiestafa</b>\n\n"
    "Reenvíame o pega aquí un mensaje o enlace que te parezca raro y te digo "
    "si tiene señales de estafa.\n\n"
    "• Tú no abres nada: si hay un enlace, entro yo a la página desde mis servidores, sin ejecutar nada.\n"
    "• No guardo tus mensajes.\n"
    "• Puedo equivocarme: si dudas, no hagas clic.\n\n"
    "Escribe /ayuda para ver ejemplos."
)

TEXTO_AYUDA = (
    "ℹ️ <b>Cómo usarme</b>\n\n"
    "1. Copia el mensaje o enlace sospechoso (de WhatsApp, SMS, etc.).\n"
    "2. Pégalo aquí o reenvíamelo.\n"
    "3. Te respondo con el nivel de riesgo y los motivos.\n\n"
    "<b>Regla de oro:</b> el banco, Yape o la SUNAT nunca te piden tu clave, "
    "un código de verificación ni que instales apps por mensaje.\n\n"
    "Si ya diste datos o instalaste algo, llama a tu banco por el número oficial "
    "de tu tarjeta y cambia tus claves desde otro dispositivo.\n\n"
    "<b>Sobre las revisiones:</b> la página ve la dirección de mi servidor, nunca la tuya. "
    "Algunas estafas se esconden de los robots, así que un resultado sin señales no es una garantía.\n\n"
    "<b>Comandos:</b>\n"
    "/reportar — avisa de una estafa que encontraste\n"
    "/alertas — canal con las estafas nuevas\n"
    "/ayuda — este mensaje"
)

_ENCABEZADOS = {
    NIVEL_PELIGROSO: "🚨 <b>PELIGROSO — no abras ese enlace</b>",
    NIVEL_SOSPECHOSO: "⚠️ <b>SOSPECHOSO — no lo abras ni des datos</b>",
    NIVEL_SIN_SENALES: "🔎 <b>No encontré señales claras de riesgo</b>\nEso no garantiza que sea seguro.",
    NIVEL_SIN_ENLACES: "ℹ️ <b>No encontré enlaces ni números de teléfono en el mensaje.</b>",
}

_CONSEJOS = (
    "\n<b>Qué hacer:</b>\n"
    "• No hagas clic ni instales nada.\n"
    "• No compartas claves ni códigos.\n"
    "• Bloquea y reporta el número.\n"
    "• Si ya diste datos, llama a tu banco por su número oficial."
)

_MAX_MOTIVOS = 8


def formatear(resultado: Resultado, usar_html: bool = True) -> str:
    """Devuelve el mensaje de respuesta. Con usar_html=False devuelve texto plano."""
    lineas = [_ENCABEZADOS[resultado.nivel]]

    motivos = resultado.motivos[:_MAX_MOTIVOS]
    if motivos:
        lineas.append("\n<b>Motivos:</b>")
        lineas += [f"• {html.escape(m)}" for m in motivos]

    if resultado.urls:
        lineas.append("\n<b>Enlaces analizados</b> (los muestro «apagados» para que no los toques):")
        for u in resultado.urls[:5]:
            lineas.append(f"• <code>{html.escape(ocultar_enlace(u.url))}</code>")

    if resultado.paginas_revisadas:
        lineas.append("\n🕵️ Entré a la página por ti desde mis servidores (tú no la abriste).")
    for d in resultado.destinos[:3]:
        lineas.append(f"Destino final: <code>{html.escape(ocultar_enlace(d))}</code>")

    for ficha in resultado.fichas[:2]:
        lineas.append("\n<b>Qu\u00e9 encontr\u00e9 en la p\u00e1gina:</b>")
        lineas.append("\u2022 Tipo de contenido: " + html.escape(ficha["contenido"]))
        if ficha.get("archivo"):
            lineas.append("\u2022 Archivo: " + html.escape(ficha["archivo"]))
        lineas.append("\u2022 Tipo de amenaza probable: " + html.escape(ficha["amenaza"]))
        lineas.append("<i>" + html.escape(ficha["nota"]) + "</i>")

    if resultado.telefonos:
        lineas.append("\n<b>Números de teléfono:</b>")
        for t in resultado.telefonos[:5]:
            partes = [t["pais"], t["tipo"]]
            if t.get("operador"):
                partes.append("operador original: " + t["operador"])
            if t.get("zona"):
                partes.append(t["zona"])
            lineas.append(f"• <code>{html.escape(t['numero'])}</code> — " + html.escape(", ".join(partes)))
            for alerta in t.get("alertas", []):
                lineas.append("  ⚠️ " + html.escape(alerta))
        lineas.append("<i>" + html.escape(TEL.NOTA_LIMITES) + "</i>")

    if resultado.extorsion or any(t.get("reportado") for t in resultado.telefonos):
        lineas.append("\n🆘 <b>Si es una extorsión:</b>")
        lineas += ["• " + html.escape(p) for p in TEL.GUIA_EXTORSION]

    if resultado.nivel in (NIVEL_PELIGROSO, NIVEL_SOSPECHOSO):
        lineas.append(_CONSEJOS)

    texto = "\n".join(lineas)
    if usar_html:
        return texto[:4000]
    return _a_texto_plano(texto)


def _a_texto_plano(texto: str) -> str:
    for etiqueta in ("<b>", "</b>", "<code>", "</code>", "<i>", "</i>"):
        texto = texto.replace(etiqueta, "")
    return html.unescape(texto)
