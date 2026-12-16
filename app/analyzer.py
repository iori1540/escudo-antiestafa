"""Analizador de enlaces y mensajes sospechosos.

IMPORTANTE: este módulo NUNCA abre ni descarga los enlaces. Solo examina el texto.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import rules_data as R
from . import telefonos as TEL

log = logging.getLogger(__name__)

NIVEL_PELIGROSO = "PELIGROSO"
NIVEL_SOSPECHOSO = "SOSPECHOSO"
NIVEL_SIN_SENALES = "SIN_SENALES"
NIVEL_SIN_ENLACES = "SIN_ENLACES"

UMBRAL_PELIGROSO = 6
UMBRAL_SOSPECHOSO = 3

_TLDS = "|".join(sorted(
    R.TLDS_COMUNES | R.TLDS_ALTO_RIESGO | R.TLDS_MEDIO, key=len, reverse=True
))
_RUTA = r"(?:/[^\s<>\"'()\[\]]*)?"
URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()\[\]]+"
    r"|"
    r"(?<![@\w./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + _TLDS + r")(?![a-z0-9-])" + _RUTA,
    re.IGNORECASE,
)
_SEGUNDO_NIVEL = {"com", "org", "net", "gob", "edu", "mil", "co", "gov"}


@dataclass
class UrlAnalizada:
    url: str
    host: str
    puntaje: int = 0
    hallazgos: list[str] = field(default_factory=list)

    def agregar(self, puntos: int, motivo: str) -> None:
        self.puntaje += puntos
        self.hallazgos.append(motivo)


@dataclass
class Resultado:
    urls: list[UrlAnalizada] = field(default_factory=list)
    hallazgos_texto: list[str] = field(default_factory=list)
    puntaje_texto: int = 0
    puntaje_extra: int = 0
    hallazgos_extra: list[str] = field(default_factory=list)
    paginas_revisadas: int = 0                       # páginas a las que entró el bot
    fichas: list[dict] = field(default_factory=list)  # ficha de cada pagina revisada
    destinos: list[str] = field(default_factory=list)  # destinos finales tras redirecciones
    telefonos: list[dict] = field(default_factory=list)  # fichas de los numeros de telefono
    extorsion: bool = False                           # el texto habla de extorsion o amenaza

    @property
    def puntaje(self) -> int:
        mejor_url = max((u.puntaje for u in self.urls), default=0)
        return mejor_url + self.puntaje_texto + self.puntaje_extra

    @property
    def nivel(self) -> str:
        p = self.puntaje
        if p >= UMBRAL_PELIGROSO:
            return NIVEL_PELIGROSO
        if p >= UMBRAL_SOSPECHOSO:
            return NIVEL_SOSPECHOSO
        return NIVEL_SIN_SENALES if (self.urls or self.telefonos or self.extorsion) else NIVEL_SIN_ENLACES

    def agregar_extra(self, puntos: int, motivo: str) -> None:
        """Para sumar resultados de servicios externos (Safe Browsing, VirusTotal)."""
        self.puntaje_extra += puntos
        self.hallazgos_extra.append(motivo)

    @property
    def motivos(self) -> list[str]:
        vistos: list[str] = []
        todos = [m for u in self.urls for m in u.hallazgos] + self.hallazgos_texto + self.hallazgos_extra
        for m in todos:
            if m not in vistos:
                vistos.append(m)
        return vistos


# ---------------------------------------------------------------- utilidades

def cargar_lista(ruta: str | Path) -> set[str]:
    """Lee un archivo con un dominio por línea (ignora vacías y # comentarios)."""
    p = Path(ruta)
    if not p.exists():
        return set()
    dominios = set()
    for linea in p.read_text(encoding="utf-8").splitlines():
        linea = linea.strip().lower()
        if linea and not linea.startswith("#"):
            dominios.add(linea)
    return dominios


def ocultar_enlace(url: str) -> str:
    """Convierte un enlace en texto no clicable (hxxp, [.]) para mostrarlo sin riesgo."""
    u = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    return u.replace(".", "[.]")


def extraer_urls(texto: str) -> list[str]:
    """Devuelve los enlaces/dominios encontrados en el texto, sin repetir."""
    encontrados: list[str] = []
    for m in URL_RE.finditer(texto):
        u = m.group(0).rstrip(".,;:!?)]}\"'»")
        if u and u.lower() not in (x.lower() for x in encontrados):
            encontrados.append(u)
    return encontrados


def _coincide(host: str, dominio: str) -> bool:
    return host == dominio or host.endswith("." + dominio)


def _dominio_base(host: str) -> str:
    etiquetas = host.split(".")
    if len(etiquetas) >= 3 and len(etiquetas[-1]) == 2 and etiquetas[-2] in _SEGUNDO_NIVEL:
        return ".".join(etiquetas[-3:])
    return ".".join(etiquetas[-2:])


def _es_oficial(host: str, oficiales: list[str]) -> bool:
    if any(host == s or host.endswith("." + s) for s in R.SUFIJOS_OFICIALES):
        return True
    return any(_coincide(host, d) for d in oficiales)


def _menciona_marca(host: str, palabra: str) -> bool:
    return re.search(rf"(^|[.\-]){re.escape(palabra)}|{re.escape(palabra)}($|[.\-])", host) is not None


# ------------------------------------------------------------ análisis de URL

def analizar_url(url: str, lista_negra: set[str] | None = None) -> UrlAnalizada:
    lista_negra = lista_negra or set()
    con_esquema = re.match(r"^[a-z][a-z0-9+.\-]*://", url, re.IGNORECASE) is not None
    try:
        p = urlparse(url if con_esquema else "http://" + url)
        host = (p.hostname or "").lower().rstrip(".")
        netloc, ruta = p.netloc, (p.path or "").lower()
        esquema = p.scheme.lower()
    except ValueError:
        return UrlAnalizada(url, "", 3, ["La dirección está mal formada"])

    r = UrlAnalizada(url=url, host=host)
    if not host:
        return r

    # Lista de dominios reportados
    if any(_coincide(host, d) for d in lista_negra):
        r.agregar(10, "El dominio está en la lista de dominios reportados como estafa")

    # Acortadores
    if any(_coincide(host, a) for a in R.ACORTADORES):
        r.agregar(2, "Enlace acortado: no se ve a dónde lleva realmente")

    # IP en lugar de nombre
    try:
        ipaddress.ip_address(host)
        r.agregar(3, "Usa una dirección IP en lugar de un nombre de sitio")
    except ValueError:
        pass

    # Trucos en la dirección
    if "@" in netloc:
        r.agregar(3, "Contiene «@», un truco para ocultar el destino real")
    if "xn--" in host:
        r.agregar(3, "Usa caracteres especiales que imitan letras (puede ser un dominio falso)")

    # Terminación del dominio
    tld = host.rsplit(".", 1)[-1]
    if tld in R.TLDS_ALTO_RIESGO:
        r.agregar(2, f"Termina en «.{tld}», muy usado en páginas fraudulentas")
    elif tld in R.TLDS_MEDIO:
        r.agregar(1, f"Termina en «.{tld}», poco común en sitios oficiales")

    # Imitación de marcas
    base = _dominio_base(host)
    for palabra, oficiales in R.MARCAS.items():
        if _menciona_marca(host, palabra) and not _es_oficial(host, oficiales):
            r.agregar(5, f"Parece imitar a «{palabra}», pero el sitio no es el oficial ({base})")
            break

    # Palabras cebo y forma del dominio
    if any(c in host for c in R.PALABRAS_CEBO):
        r.agregar(1, "El nombre del sitio usa palabras típicas de páginas falsas (clave, crédito, verifica…)")
    if host.count("-") >= 2:
        r.agregar(1, "El nombre del sitio tiene muchos guiones")
    if len(host.split(".")) - len(base.split(".")) >= 3:
        r.agregar(1, "Tiene demasiados subdominios")

    # Protocolo y largo
    if con_esquema and esquema == "http":
        r.agregar(1, "No usa HTTPS (conexión sin cifrar)")
    if len(url) > 120 and not any(_es_oficial(host, ofs) for ofs in R.MARCAS.values()):
        r.agregar(1, "Enlace muy largo")

    # Archivos peligrosos
    if ruta.endswith(R.EXT_MUY_PELIGROSAS):
        r.agregar(6, "Descarga directa de un archivo .apk (instalación fuera de la tienda oficial)")
    elif ruta.endswith(R.EXT_PELIGROSAS):
        r.agregar(3, "Descarga directa de un programa ejecutable")
    elif ruta.endswith(R.EXT_SOSPECHOSAS):
        r.agregar(1, "Descarga un archivo comprimido")

    return r


# ----------------------------------------------------------- análisis de texto

def _analizar_texto(texto: str) -> tuple[int, list[str]]:
    puntos, motivos = 0, []

    urgencia = 0
    for patron, pts, motivo in R.REGLAS_URGENCIA:
        if re.search(patron, texto, re.IGNORECASE):
            urgencia += pts
            motivos.append(motivo)
    puntos += min(urgencia, R.TOPE_URGENCIA)

    for patron, pts, motivo in (R.REGLA_DATOS_SECRETOS, R.REGLA_APK_TEXTO, R.REGLA_INSTALAR_APP):
        if re.search(patron, texto, re.IGNORECASE):
            puntos += pts
            motivos.append(motivo)
    return puntos, motivos


def analizar_mensaje(texto: str, lista_negra: set[str] | None = None,
                     telefonos_reportados: set[str] | None = None,
                     conteos_telefonos: dict[str, int] | None = None) -> Resultado:
    """Analiza el texto de un mensaje. No abre ningún enlace."""
    texto = texto or ""
    resultado = Resultado()
    resultado.urls = [analizar_url(u, lista_negra) for u in extraer_urls(texto)]
    resultado.puntaje_texto, resultado.hallazgos_texto = _analizar_texto(texto)
    try:
        for numero in TEL.extraer_telefonos(texto):
            ficha, puntos, motivos = TEL.describir(numero, telefonos_reportados, conteos_telefonos)
            resultado.telefonos.append(ficha)
            resultado.puntaje_extra = min(resultado.puntaje_extra + puntos, 10)
            for motivo in motivos:
                if motivo not in resultado.hallazgos_extra:
                    resultado.hallazgos_extra.append(motivo)
        hay, puntos, motivo = TEL.detectar_extorsion(texto)
        resultado.extorsion = hay
        if puntos:
            resultado.agregar_extra(puntos, motivo)
    except Exception:  # el analisis de telefonos es un extra: nunca debe tumbar la respuesta
        log.exception("No pude analizar los telefonos")
    return resultado


def analizar_nombre_archivo(nombre: str) -> Resultado:
    """Revisa solo el NOMBRE de un archivo recibido (no se descarga)."""
    resultado = Resultado()
    n = (nombre or "").lower()
    if n.endswith(R.EXT_MUY_PELIGROSAS):
        resultado.agregar_extra(6, "Es un archivo .apk: instalarlo fuera de la tienda oficial es muy riesgoso")
    elif n.endswith(R.EXT_PELIGROSAS):
        resultado.agregar_extra(5, "Es un programa ejecutable: puede instalar malware")
    elif n.endswith(R.EXT_SOSPECHOSAS):
        resultado.agregar_extra(2, "Es un archivo comprimido: puede esconder programas peligrosos")
    return resultado
