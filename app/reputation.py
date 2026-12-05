"""Consultas opcionales a servicios de reputación (Google Safe Browsing y VirusTotal).

Solo se envía la DIRECCIÓN del enlace a esos servicios; nunca se abre el enlace
ni se envía el texto completo del mensaje. VirusTotal solo se consulta, no se
sube nada nuevo (así no se hace público el enlace).
"""
from __future__ import annotations

import base64
import logging

import httpx

log = logging.getLogger(__name__)

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls/{id}"
MAX_URLS_VT = 3  # el plan gratuito de VirusTotal tiene un límite bajo por minuto

TRADUCCION_AMENAZAS = {
    "MALWARE": "programa malicioso",
    "SOCIAL_ENGINEERING": "suplantación / phishing",
    "UNWANTED_SOFTWARE": "software no deseado",
    "POTENTIALLY_HARMFUL_APPLICATION": "app potencialmente dañina",
}


async def consultar_safe_browsing(
    cliente: httpx.AsyncClient, api_key: str, urls: list[str]
) -> dict[str, list[str]]:
    """Devuelve {url: [tipos de amenaza]} solo para las URLs que Google marca como peligrosas."""
    if not api_key or not urls:
        return {}
    cuerpo = {
        "client": {"clientId": "escudo-antiestafa", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": list(TRADUCCION_AMENAZAS),
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u if "://" in u else "http://" + u} for u in urls],
        },
    }
    try:
        resp = await cliente.post(SAFE_BROWSING_URL, params={"key": api_key}, json=cuerpo)
        resp.raise_for_status()
        encontrados: dict[str, list[str]] = {}
        for m in resp.json().get("matches", []):
            url = m.get("threat", {}).get("url", "")
            encontrados.setdefault(url, []).append(m.get("threatType", ""))
        return encontrados
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("Safe Browsing no disponible: %s", exc)
        return {}


async def consultar_virustotal(
    cliente: httpx.AsyncClient, api_key: str, url: str
) -> tuple[int, int] | None:
    """Devuelve (malicioso, sospechoso) si VirusTotal ya conoce la URL; None si no."""
    if not api_key:
        return None
    url_completa = url if "://" in url else "http://" + url
    ident = base64.urlsafe_b64encode(url_completa.encode()).decode().strip("=")
    try:
        resp = await cliente.get(
            VIRUSTOTAL_URL.format(id=ident), headers={"x-apikey": api_key}
        )
        if resp.status_code != 200:
            return None
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        log.warning("VirusTotal no disponible: %s", exc)
        return None
