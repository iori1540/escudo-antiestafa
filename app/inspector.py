"""Inspector de páginas: el bot entra al enlace POR TI y busca señales de fraude.

Seguridad (lo importante):
- La visita la hace el servidor del bot, nunca el teléfono ni el computador de la persona.
- No ejecuta JavaScript ni descarga archivos: solo lee hasta 300 KB de HTML como texto.
- Bloquea direcciones internas (localhost, redes privadas, metadatos de la nube) antes
  de CADA salto de redirección, para que nadie use el bot para espiar la red del servidor.
- Máximo 5 redirecciones, solo puertos 80 y 443, tiempos límite cortos, sin cookies.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from . import rules_data as R
from .analyzer import _analizar_texto, _dominio_base, _es_oficial, analizar_url, ocultar_enlace

MAX_BYTES = 300_000
MAX_REDIRECCIONES = 5
PLAZO_TOTAL = 15.0          # segundos máximos por página
PUERTOS_PERMITIDOS = (None, 80, 443)
USER_AGENT = "Mozilla/5.0 (compatible; EscudoAntiestafa/2.0; revision de enlaces)"

# Palabras de marca que también son palabras comunes en español: no sirven como señal.
MARCAS_AMBIGUAS = {"claro"}

SENSIBLE_RE = re.compile(
    r"cvv|cvc|tarjeta|card|\bpin\b|clave|otp|token|c[oó]digo|dni|seguridad|"
    r"contrase|password|pass|sms|verific",
    re.IGNORECASE,
)
_JS_REDIR_RE = re.compile(
    r"""(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\(\s*)["'](https?://[^"']+)["']""",
    re.IGNORECASE,
)
_META_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";\s]+)", re.IGNORECASE)
_REDIRECCIONES = {301, 302, 303, 307, 308}


@dataclass
class Inspeccion:
    url_inicial: str
    url_final: str = ""
    cadena: list[str] = field(default_factory=list)
    estado: int | None = None
    error: str = ""
    bloqueada: str = ""          # "interna", "noresuelve" u "otro" si no se visitó
    tipo_contenido: str = ""
    descarga: str = ""           # "apk" u otro tipo si la URL es una descarga
    archivo: str = ""
    tamano: int = 0
    titulo: str = ""
    texto: str = ""
    campos: list[dict] = field(default_factory=list)
    acciones_formulario: list[str] = field(default_factory=list)
    iframes_ocultos: int = 0
    redireccion_auto: str = ""   # destino de una redirección por <meta> o JavaScript

    @property
    def entro(self) -> bool:
        """True si realmente se pudo cargar la página."""
        return self.estado is not None and not self.bloqueada and not self.error


# ------------------------------------------------------------- lectura del HTML

class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.titulo = ""
        self._en_titulo = False
        self._ignorar = 0
        self._trozos: list[str] = []
        self._largo = 0
        self.campos: list[dict] = []
        self.acciones: list[str] = []
        self.iframes_ocultos = 0
        self.meta_refresh = ""

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self._en_titulo = True
        elif tag in ("script", "style"):
            self._ignorar += 1
        elif tag == "form" and len(self.acciones) < 10:
            self.acciones.append(a.get("action", ""))
        elif tag in ("input", "textarea") and len(self.campos) < 60:
            desc = " ".join(a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete", "aria-label"))
            self.campos.append({"type": a.get("type", "text").lower(), "desc": desc.lower()})
        elif tag == "iframe":
            estilo = a.get("style", "").lower().replace(" ", "")
            chico = a.get("width", "") in ("0", "1", "0px", "1px") or a.get("height", "") in ("0", "1", "0px", "1px")
            if chico or "display:none" in estilo or "visibility:hidden" in estilo:
                self.iframes_ocultos += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = _META_URL_RE.search(a.get("content", ""))
            if m:
                self.meta_refresh = m.group(1)

    def handle_endtag(self, tag):
        if tag == "title":
            self._en_titulo = False
        elif tag in ("script", "style") and self._ignorar:
            self._ignorar -= 1

    def handle_data(self, data):
        if self._en_titulo:
            self.titulo = (self.titulo + data)[:200]
        elif not self._ignorar and self._largo < 4000:
            self._trozos.append(data)
            self._largo += len(data)

    @property
    def texto(self) -> str:
        return re.sub(r"\s+", " ", " ".join(self._trozos)).strip()[:4000]


# ------------------------------------------------------------------ red segura

async def _ips_del_host(host: str) -> set[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return {i[4][0] for i in infos}


def _ip_publica(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


async def destino_permitido(url: str, resolver=_ips_del_host) -> str:
    """Devuelve '' si se puede visitar, o el motivo ('interna', 'noresuelve', 'otro')."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return "otro"
    try:
        if p.port not in PUERTOS_PERMITIDOS:
            return "otro"
    except ValueError:
        return "otro"
    host = p.hostname
    try:
        ipaddress.ip_address(host)
        ips = {host}
    except ValueError:
        try:
            ips = await resolver(host)
        except (OSError, UnicodeError):
            return "noresuelve"
    if not ips:
        return "noresuelve"
    return "" if all(_ip_publica(i) for i in ips) else "interna"


async def _leer(r: httpx.Response, insp: Inspeccion) -> None:
    tipo = r.headers.get("content-type", "").split(";")[0].strip().lower()
    insp.tipo_contenido = tipo
    disp_orig = r.headers.get("content-disposition", "")
    if "filename" in disp_orig.lower() and "=" in disp_orig:
        insp.archivo = disp_orig.split("=", 1)[1].strip().strip(chr(34)).split(";")[0][:80]
    largo = r.headers.get("content-length", "")
    insp.tamano = int(largo) if largo.isdigit() else 0
    disp = r.headers.get("content-disposition", "").lower()
    es_apk = tipo == "application/vnd.android.package-archive" or ".apk" in disp
    es_descarga = (
        "attachment" in disp
        or tipo.startswith(("application/vnd.android", "application/zip", "application/x-msdownload",
                            "application/octet-stream", "application/x-rar", "application/x-7z"))
    )
    if es_apk or es_descarga:
        insp.descarga = "apk" if es_apk else (tipo or "archivo")
        return  # no se lee el cuerpo
    if tipo and not (tipo.startswith("text/") or "html" in tipo or "xml" in tipo):
        return

    trozos, total = [], 0
    async for chunk in r.aiter_bytes():
        trozos.append(chunk)
        total += len(chunk)
        if total >= MAX_BYTES:
            break
    crudo = b"".join(trozos)[:MAX_BYTES]
    try:
        html = crudo.decode(r.encoding or "utf-8", errors="replace")
    except LookupError:
        html = crudo.decode("utf-8", errors="replace")

    parser = _Parser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # HTML muy roto: nos quedamos con lo que se alcanzó a leer
        pass
    insp.titulo = parser.titulo.strip()
    insp.texto = parser.texto
    insp.campos = parser.campos
    insp.acciones_formulario = parser.acciones
    insp.iframes_ocultos = parser.iframes_ocultos
    insp.redireccion_auto = parser.meta_refresh
    if not insp.redireccion_auto:
        m = _JS_REDIR_RE.search(html)
        if m:
            insp.redireccion_auto = m.group(1)


async def _visitar(url: str, insp: Inspeccion, transport, resolver) -> None:
    actual = url
    async with httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(6.0),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT, "Accept-Language": "es-PE,es;q=0.9",
                 "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"},
    ) as cliente:
        for _ in range(MAX_REDIRECCIONES + 1):
            motivo = await destino_permitido(actual, resolver)
            if motivo:
                insp.bloqueada, insp.url_final = motivo, actual
                return
            insp.cadena.append(actual)
            try:
                async with cliente.stream("GET", actual) as r:
                    insp.estado = r.status_code
                    destino = r.headers.get("location")
                    if r.status_code in _REDIRECCIONES and destino:
                        actual = urljoin(actual, destino)
                        continue
                    insp.url_final = actual
                    await _leer(r, insp)
                    return
            except httpx.HTTPError as e:
                insp.estado, insp.url_final, insp.error = None, actual, type(e).__name__
                return
        insp.estado, insp.url_final, insp.error = None, actual, "demasiadas redirecciones"


async def inspeccionar(url: str, *, transport=None, resolver=_ips_del_host) -> Inspeccion:
    """Visita la página (sin ejecutar nada) y devuelve lo que encontró."""
    insp = Inspeccion(url_inicial=url)
    if re.match(r"^https?://", url, re.IGNORECASE):
        candidatos = [url]
    else:
        candidatos = ["https://" + url, "http://" + url]
    for cand in candidatos:
        insp.error, insp.bloqueada, insp.cadena, insp.estado = "", "", [], None
        await _visitar(cand, insp, transport, resolver)
        if insp.estado is not None or insp.bloqueada:
            break
    return insp


# ----------------------------------------------------------------- evaluación

def es_sitio_oficial(host: str) -> bool:
    return bool(host) and any(_es_oficial(host, ofs) for ofs in R.MARCAS.values())


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def evaluar(insp: Inspeccion, lista_negra: set[str] | None = None) -> list[tuple[int, str]]:
    """Convierte lo que se vio en la página en (puntos, motivo)."""
    h: list[tuple[int, str]] = []
    host_final = _host(insp.url_final)
    host_inicial = _host(insp.cadena[0]) if insp.cadena else _host(insp.url_inicial)

    # ¿Se pudo entrar?
    if insp.bloqueada == "interna":
        return [(3, "El enlace apunta a una dirección interna de red, no a un sitio público de internet")]
    if insp.bloqueada == "noresuelve":
        return [(0, "No pude abrir la página: el sitio no existe o ya no responde")]
    if insp.bloqueada:
        return [(0, "No visité la página por seguridad (puerto o protocolo no permitido)")]
    if insp.estado is None:
        h.append((0, "No pude abrir la página (puede estar caída o bloquear a los robots)"))
    elif insp.estado >= 400:
        h.append((0, f"La página respondió con error {insp.estado} (puede estar caída o bloquear a los robots)"))

    if es_sitio_oficial(host_final):
        return h  # dominio oficial reconocido: no se aplican reglas de contenido

    if len(insp.cadena) >= 4:
        h.append((1, "Pasa por varias redirecciones antes de llegar al sitio final"))

    # ¿A dónde lleva realmente? (sirve para acortadores)
    if host_final and host_inicial and _dominio_base(host_final) != _dominio_base(host_inicial):
        final = analizar_url(insp.url_final, lista_negra)
        if final.puntaje:
            motivos = [f"Destino final: {m}" for m in final.hallazgos]
            h.append((final.puntaje, motivos[0]))
            h += [(0, m) for m in motivos[1:]]

    if insp.descarga == "apk":
        h.append((8, "La página descarga directamente una app .apk (instalación fuera de la tienda oficial)"))
        return h
    if insp.descarga:
        h.append((5, "La página descarga un archivo directamente al abrirla"))
        return h

    # Contenido de la página
    campos = [c for c in insp.campos if c["type"] not in ("hidden", "submit", "button", "checkbox", "radio")]
    tiene_clave = any(c["type"] == "password" for c in campos)
    pide_sensible = tiene_clave or any(SENSIBLE_RE.search(c["desc"]) for c in campos)
    if tiene_clave:
        h.append((2, "La página pide una contraseña"))
    if pide_sensible:
        h.append((3, "Pide datos sensibles (clave, tarjeta, código de verificación o DNI)"))

    for accion in insp.acciones_formulario:
        if accion.lower().startswith(("http://", "https://")):
            destino = _host(accion)
            if destino and _dominio_base(destino) != _dominio_base(host_final):
                h.append((3, f"El formulario envía tus datos a otro sitio ({ocultar_enlace(destino)})"))
                break

    if pide_sensible:
        texto = f"{insp.titulo} {insp.texto}".lower()
        for palabra, oficiales in R.MARCAS.items():
            if palabra in MARCAS_AMBIGUAS:
                continue
            if re.search(rf"\b{re.escape(palabra)}\b", texto) and not _es_oficial(host_final, oficiales):
                h.append((5, f"La página se presenta como «{palabra}» y pide datos, pero no es el sitio oficial"))
                break

    if insp.iframes_ocultos:
        h.append((2, "Tiene elementos ocultos (iframes) que cargan otros sitios sin que los veas"))

    if insp.redireccion_auto:
        destino = _host(urljoin(insp.url_final, insp.redireccion_auto))
        if destino and _dominio_base(destino) != _dominio_base(host_final):
            h.append((2, f"Te redirige automáticamente a otro sitio ({ocultar_enlace(destino)})"))

    if campos:  # solo si la página pide algo, para no marcar noticias sobre estafas
        puntos, motivos = _analizar_texto(f"{insp.titulo} {insp.texto}"[:3000])
        if puntos:
            etiquetados = [f"En la página: {m}" for m in motivos]
            h.append((puntos, etiquetados[0]))
            h += [(0, m) for m in etiquetados[1:]]
    return h


# ------------------------------------------------------------ antigüedad (RDAP)

async def antiguedad_dias(dominio: str, cliente: httpx.AsyncClient) -> int | None:
    """Días desde que se registró el dominio (consulta pública RDAP). None si no se sabe."""
    try:
        r = await cliente.get(f"https://rdap.org/domain/{dominio}", timeout=4.0, follow_redirects=True)
        if r.status_code != 200:
            return None
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                fecha = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                if fecha.tzinfo is None:
                    fecha = fecha.replace(tzinfo=timezone.utc)
                return max(0, (datetime.now(timezone.utc) - fecha).days)
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return None
    return None


def evaluar_edad(dias: int | None) -> tuple[int, str] | None:
    if dias is None:
        return None
    if dias < 30:
        return (4, f"El dominio se registró hace solo {dias} días (las estafas usan sitios muy nuevos)")
    if dias < 90:
        return (2, f"El dominio es muy reciente: tiene {dias} días de registrado")
    return None


async def revisar_pagina(
    url: str,
    lista_negra: set[str] | None,
    cliente: httpx.AsyncClient | None,
    *,
    transport=None,
    resolver=_ips_del_host,
) -> tuple[Inspeccion, list[tuple[int, str]]]:
    """Visita la página y devuelve lo visto más los motivos con sus puntos."""
    try:
        insp = await asyncio.wait_for(inspeccionar(url, transport=transport, resolver=resolver), PLAZO_TOTAL)
    except asyncio.TimeoutError:
        insp = Inspeccion(url_inicial=url, error="tiempo agotado")
    hallazgos = evaluar(insp, lista_negra)

    host = _host(insp.url_final) or _host(url)
    es_ip = False
    try:
        ipaddress.ip_address(host)
        es_ip = True
    except ValueError:
        pass
    if cliente is not None and host and not es_ip and insp.bloqueada != "interna" and not es_sitio_oficial(host):
        edad = evaluar_edad(await antiguedad_dias(_dominio_base(host), cliente))
        if edad:
            hallazgos.append(edad)
    return insp, hallazgos


# ------------------------------------------------------------ ficha de la pagina

_TIPOS_CONTENIDO = {
    "text/html": "P\u00e1gina web (HTML)",
    "application/xhtml+xml": "P\u00e1gina web (HTML)",
    "application/vnd.android.package-archive": "App de Android (.apk)",
    "application/zip": "Archivo comprimido (.zip)",
    "application/x-zip-compressed": "Archivo comprimido (.zip)",
    "application/x-rar-compressed": "Archivo comprimido (.rar)",
    "application/x-7z-compressed": "Archivo comprimido (.7z)",
    "application/x-msdownload": "Programa de Windows (.exe)",
    "application/x-msdos-program": "Programa de Windows (.exe)",
    "application/vnd.microsoft.portable-executable": "Programa de Windows (.exe)",
    "application/pdf": "Documento PDF",
    "application/octet-stream": "Archivo binario descargable",
    "application/json": "Datos (JSON)",
}
_EXT_PROGRAMA = ("exe", "msi", "scr", "bat", "cmd", "vbs", "ps1", "jar")
_NOTA_FICHA = ("Es una estimaci\u00f3n por se\u00f1ales, no un an\u00e1lisis de antivirus: no descargo ni ejecuto "
               "archivos, as\u00ed que no puedo decir la familia exacta del malware.")


def _tamano_legible(n: int) -> str:
    if n <= 0:
        return ""
    if n < 1024 * 1024:
        return f"{n / 1024:.0f} KB"
    return f"{n / 1024 / 1024:.1f} MB"


def crear_ficha(insp: Inspeccion, hallazgos: list[tuple[int, str]]) -> dict:
    """Resumen de lo que hay detras del enlace: tipo de contenido, archivo y amenaza probable."""
    tipo = insp.tipo_contenido
    if tipo in _TIPOS_CONTENIDO:
        contenido = _TIPOS_CONTENIDO[tipo]
    elif tipo.startswith("image/"):
        contenido = "Imagen"
    elif tipo.startswith("text/"):
        contenido = "Texto (" + tipo + ")"
    elif tipo:
        contenido = tipo
    else:
        contenido = "No pude determinarlo"

    archivo = insp.archivo
    if not archivo and insp.descarga:
        ultimo = urlparse(insp.url_final).path.rsplit("/", 1)[-1]
        if "." in ultimo:
            archivo = ultimo[:80]
    ext = archivo.lower().rsplit(".", 1)[-1] if "." in archivo else ""
    peso = _tamano_legible(insp.tamano)
    if archivo and peso:
        archivo += " (" + peso + ")"

    motivos = " ".join(m for _, m in hallazgos).lower()
    host = _host(insp.url_final)
    if insp.estado is None or insp.estado >= 400:
        amenaza = "No pude ver el contenido de la p\u00e1gina (est\u00e1 ca\u00edda o bloquea a los robots), as\u00ed que no puedo evaluarla."
    elif insp.descarga == "apk" or ext == "apk":
        amenaza = ("App de Android falsa (.apk). Suelen ser troyanos bancarios o esp\u00edas que piden "
                   "permisos para leer tus SMS y robar claves y c\u00f3digos.")
    elif ext in _EXT_PROGRAMA or "msdownload" in tipo or "msdos-program" in tipo:
        amenaza = "Programa ejecutable para Windows: posible troyano, ladr\u00f3n de claves o ransomware."
    elif insp.descarga and (ext in ("zip", "rar", "7z") or "zip" in tipo or "rar" in tipo or "7z" in tipo):
        amenaza = "Archivo comprimido: puede esconder un programa malicioso dentro."
    elif insp.descarga:
        amenaza = "Archivo desconocido que se descarga solo al abrir el enlace: no lo abras."
    elif es_sitio_oficial(host):
        amenaza = "Sitio oficial reconocido: no se aplicaron las reglas de contenido."
    elif "se presenta como" in motivos:
        amenaza = "Phishing: la p\u00e1gina imita a una marca para robar claves, tarjetas o c\u00f3digos."
    elif "pide datos sensibles" in motivos or "pide una contrase" in motivos:
        amenaza = "Posible phishing: la p\u00e1gina pide datos sensibles."
    elif "elementos ocultos" in motivos:
        amenaza = "P\u00e1gina trampa: carga otros sitios ocultos sin que los veas."
    elif "redirige autom" in motivos:
        amenaza = "Redirecci\u00f3n autom\u00e1tica a otro sitio: puede llevarte a una p\u00e1gina falsa."
    else:
        amenaza = "No encontr\u00e9 se\u00f1ales de malware ni de robo de datos en lo que pude ver."

    return {"sitio": ocultar_enlace(host), "contenido": contenido, "archivo": archivo,
            "amenaza": amenaza, "nota": _NOTA_FICHA}
