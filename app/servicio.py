"""Lógica compartida entre el bot de Telegram y el panel web.

Un solo flujo: analizar el texto -> entrar a las páginas -> consultar reputación -> registrar
la estadística anónima. Así el bot y el panel dan siempre el mismo resultado.
"""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlparse

import httpx

from .analyzer import _dominio_base, analizar_mensaje, cargar_lista, ocultar_enlace
from .comunidad import Limitador
from . import telefonos as TEL
from .config import Config
from .estadisticas import Estadisticas
from .inspector import es_sitio_oficial, revisar_pagina
from .reputation import (
    MAX_URLS_VT,
    TRADUCCION_AMENAZAS,
    consultar_safe_browsing,
    consultar_virustotal,
)

log = logging.getLogger(__name__)

MAX_PAGINAS = 2             # páginas que se revisan por mensaje
MAX_REVISIONES_HORA = 15    # revisiones por persona cada hora
MAX_ANALISIS_WEB_HORA = 30  # consultas por dirección IP cada hora en el panel web
REVISIONES_A_LA_VEZ = 3     # visitas simultáneas en todo el servidor


def preparar(bot_data: dict, cfg: Config) -> None:
    """Crea lo que comparten el bot y el panel (listas, límites, estadísticas, cliente HTTP)."""
    bot_data["cfg"] = cfg
    bot_data["lista_negra"] = cargar_lista(cfg.ruta_lista_negra)
    bot_data["ruta_telefonos"] = cfg.ruta_lista_negra.with_name("telefonos_reportados.txt")
    bot_data["telefonos_reportados"] = TEL.cargar_reportados(bot_data["ruta_telefonos"])
    bot_data["limitador"] = Limitador()                                   # reportes
    bot_data["limitador_paginas"] = Limitador(maximo=MAX_REVISIONES_HORA)  # visitas a páginas
    bot_data["limitador_web"] = Limitador(maximo=MAX_ANALISIS_WEB_HORA)    # panel web
    bot_data["semaforo"] = asyncio.Semaphore(REVISIONES_A_LA_VEZ)
    bot_data["estadisticas"] = Estadisticas()
    bot_data["http"] = httpx.AsyncClient(timeout=8.0)


async def enriquecer(resultado, cfg: Config, cliente: httpx.AsyncClient) -> None:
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


async def inspeccionar_paginas(resultado, usuario, bd: dict) -> None:
    """El servidor entra a las páginas por la persona y suma lo que encuentre."""
    candidatas = [u for u in resultado.urls if u.puntaje < 10 and not es_sitio_oficial(u.host)][:MAX_PAGINAS]
    if not candidatas:
        return
    if not bd["limitador_paginas"].permitir(usuario):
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
                try:
                    from .inspector import crear_ficha
                    resultado.fichas.append(crear_ficha(insp, hallazgos))
                except Exception:  # la ficha es un extra: nunca debe tumbar la respuesta
                    log.exception("No pude armar la ficha de la pagina")
            if insp.entro and insp.url_final and insp.url_final not in resultado.destinos:
                host_final = (urlparse(insp.url_final).hostname or "").lower()
                if host_final and _dominio_base(host_final) != _dominio_base(u.host):
                    resultado.destinos.append(insp.url_final)  # el enlace llevaba a otro sitio
            for puntos, motivo in hallazgos:
                resultado.agregar_extra(puntos, motivo)


async def analizar_completo(texto: str, bd: dict, usuario, origen: str):
    """Flujo completo. 'usuario' es solo la clave para los límites; no se guarda."""
    conteos = {k: len(v) for k, v in bd.get("reportes_telefonos", {}).items()}
    resultado = analizar_mensaje(texto, bd["lista_negra"], bd.get("telefonos_reportados"), conteos)
    if resultado.urls:
        await inspeccionar_paginas(resultado, usuario, bd)
    await enriquecer(resultado, bd["cfg"], bd["http"])
    bd["estadisticas"].registrar(origen, resultado)
    return resultado


def a_json(resultado) -> dict:
    """Respuesta para el panel web (los enlaces siempre van «apagados»)."""
    return {
        "nivel": resultado.nivel,
        "puntaje": resultado.puntaje,
        "motivos": resultado.motivos[:10],
        "enlaces": [ocultar_enlace(u.url) for u in resultado.urls[:5]],
        "destinos": [ocultar_enlace(d) for d in resultado.destinos[:3]],
        "paginas_revisadas": resultado.paginas_revisadas,
        "fichas": resultado.fichas[:2],
        "telefonos": resultado.telefonos[:5],
        "extorsion": resultado.extorsion,
        "guia_extorsion": list(TEL.GUIA_EXTORSION) if (resultado.extorsion or any(t["reportado"] for t in resultado.telefonos)) else [],
        "nota_telefonos": TEL.NOTA_LIMITES if resultado.telefonos else "",
    }
