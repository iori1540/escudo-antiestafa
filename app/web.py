"""Panel web: revisa mensajes y enlaces desde cualquier dispositivo y muestra todo en vivo.

Rutas:
  /                 página del panel
  /api/analizar     POST {"texto": "..."} -> resultado (mismo motor que el bot de Telegram)
  /api/stats        contadores anónimos
  /api/eventos      flujo en tiempo real (Server-Sent Events)
  /telegram/<ruta>  entrada del webhook de Telegram (solo en la nube)
  /salud            para que el hosting sepa que el servicio está vivo
"""
from __future__ import annotations

import asyncio
import json
import hashlib
import hmac
import logging
import os
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route
from telegram import Update

from .comunidad import Limitador
from . import vision
from .servicio import a_json, analizar_completo

log = logging.getLogger(__name__)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
MAX_TEXTO = 2000
MAX_CUERPO = 8192
MAX_CUERPO_IMAGEN = 3 * 1024 * 1024
IA_POR_IP_HORA = 6
IA_GLOBAL_DIA = 100
LIMITE_GLOBAL_HORA = 300   # tope para todo el panel, por si alguien falsea su IP

_OCR = ("https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/ "
        "https://cdn.jsdelivr.net/npm/tesseract.js-core@7.0.0/ "
        "https://cdn.jsdelivr.net/npm/@tesseract.js-data/spa@1.0.0/")
_CABECERAS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; "
        "script-src 'self' 'wasm-unsafe-eval' " + _OCR + "; worker-src 'self' blob:; " +
        "connect-src 'self' " + _OCR + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class _Seguridad(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        respuesta = await call_next(request)
        for k, v in _CABECERAS.items():
            respuesta.headers.setdefault(k, v)
        return respuesta


def _ip(request: Request) -> str:
    reenviada = request.headers.get("x-forwarded-for", "")
    if reenviada:
        return reenviada.split(",")[0].strip()
    return request.client.host if request.client else "desconocida"


def crear_web(application, ruta_telegram: str = "", secreto: str = "") -> Starlette:
    bd = application.bot_data
    est = bd["estadisticas"]
    limite_global = Limitador(maximo=LIMITE_GLOBAL_HORA)
    limite_ia_ip = Limitador(maximo=IA_POR_IP_HORA)
    limite_ia_dia = Limitador(maximo=IA_GLOBAL_DIA, ventana=86400)
    sal = os.urandom(8).hex()   # cambia en cada arranque: los resumenes de IP no se pueden reconstruir
    limite_reporte_ip = Limitador(maximo=5)                    # reportes de numeros por IP cada hora
    limite_reporte_dia = Limitador(maximo=300, ventana=86400)  # tope global diario
    limite_admin = Limitador(maximo=8)   # intentos de clave de administrador por IP cada hora

    def archivo(nombre: str, tipo: str):
        async def servir(request: Request):
            return FileResponse(WEB_DIR / nombre, media_type=tipo, headers={"Cache-Control": "no-cache"})
        return servir

    async def api_analizar(request: Request):
        if int(request.headers.get("content-length", "0") or 0) > MAX_CUERPO:
            return JSONResponse({"error": "El mensaje es demasiado largo."}, status_code=413)
        try:
            datos = json.loads((await request.body())[:MAX_CUERPO] or b"{}")
            texto = str(datos.get("texto", "")).strip()[:MAX_TEXTO]
        except (ValueError, AttributeError):
            return JSONResponse({"error": "Petición inválida."}, status_code=400)
        if not texto:
            return JSONResponse({"error": "Escribe o pega un mensaje o enlace."}, status_code=400)
        ip = _ip(request)
        if not bd["limitador_web"].permitir(ip) or not limite_global.permitir("global"):
            return JSONResponse({"error": "Muchas consultas seguidas. Intenta en un rato."}, status_code=429)
        resultado = await analizar_completo(texto, bd, f"web:{ip}", "web")
        return JSONResponse(a_json(resultado), headers={"Cache-Control": "no-store"})

    async def api_imagen(request: Request):
        if int(request.headers.get("content-length", "0") or 0) > MAX_CUERPO_IMAGEN:
            return JSONResponse({"error": "La imagen es demasiado grande."}, status_code=413)
        try:
            datos = json.loads((await request.body())[:MAX_CUERPO_IMAGEN + 1] or b"{}")
            imagen = str(datos.get("imagen", ""))
        except (ValueError, AttributeError):
            return JSONResponse({"error": "Petici\u00f3n inv\u00e1lida."}, status_code=400)
        if not imagen:
            return JSONResponse({"error": "Falta la imagen."}, status_code=400)
        if not vision.clave():
            return JSONResponse({"error": "El an\u00e1lisis con IA a\u00fan no est\u00e1 activado en este servidor."}, status_code=503)
        if not limite_ia_ip.permitir(_ip(request)):
            return JSONResponse({"error": "Ya usaste el an\u00e1lisis con IA varias veces. Intenta en una hora."}, status_code=429)
        if not limite_ia_dia.permitir("global"):
            return JSONResponse({"error": "La IA alcanz\u00f3 su tope de hoy. Int\u00e9ntalo ma\u00f1ana."}, status_code=429)
        try:
            res = await vision.analizar_imagen(bd["http"], imagen)
        except vision.ErrorIA as e:
            return JSONResponse({"error": e.mensaje}, status_code=e.estado)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    async def api_reportar_telefono(request: Request):
        """Cualquiera puede reportar; un numero solo cuenta como senal con varias personas distintas."""
        try:
            datos = json.loads((await request.body())[:1000] or b"{}")
            entrada = str(datos.get("numero", ""))
        except (ValueError, AttributeError):
            return JSONResponse({"error": "Petición inválida."}, status_code=400)
        from . import telefonos as TEL
        numero = TEL.normalizar(entrada)
        if not numero:
            return JSONResponse({"error": "Ese no parece un número de teléfono válido. Usa el código de país, por ejemplo +51987654321."}, status_code=400)
        if not limite_reporte_ip.permitir(_ip(request)):
            return JSONResponse({"error": "Ya enviaste varios reportes. Intenta en una hora."}, status_code=429)
        if not limite_reporte_dia.permitir("global"):
            return JSONResponse({"error": "Hoy se alcanzó el tope de reportes. Inténtalo mañana."}, status_code=429)
        # solo se guarda un resumen irreversible de la IP, para contar personas distintas
        persona = hashlib.sha256((sal + "|" + _ip(request)).encode("utf-8")).hexdigest()[:16]
        reportes = bd.setdefault("reportes_telefonos", {})
        if len(reportes) > 5000 and numero not in reportes:
            return JSONResponse({"error": "No puedo recibir más reportes ahora."}, status_code=503)
        reportes.setdefault(numero, set()).add(persona)
        total = len(reportes[numero])
        return JSONResponse({"mensaje": "Gracias. Tu reporte fue recibido (" + str(total) + " en total para ese número). "
                             "Con " + str(TEL.UMBRAL_REPORTES) + " personas distintas, el panel avisará a quien lo consulte."},
                            headers={"Cache-Control": "no-store"})

    async def api_admin_telefono(request: Request):
        """Solo con la clave de administrador (variable ADMIN_CLAVE en Render)."""
        clave_real = os.getenv("ADMIN_CLAVE", "").strip()
        if len(clave_real) < 8:
            return JSONResponse({"error": "La administración no está activada en este servidor."}, status_code=503)
        if not limite_admin.permitir(_ip(request)):
            return JSONResponse({"error": "Demasiados intentos. Prueba en una hora."}, status_code=429)
        try:
            datos = json.loads((await request.body())[:2000] or b"{}")
            clave = str(datos.get("clave", ""))
            entrada = str(datos.get("numero", ""))
        except (ValueError, AttributeError):
            return JSONResponse({"error": "Petición inválida."}, status_code=400)
        if not hmac.compare_digest(clave.encode("utf-8"), clave_real.encode("utf-8")):
            return JSONResponse({"error": "Clave incorrecta."}, status_code=403)
        from . import telefonos as TEL
        numero = TEL.normalizar(entrada)
        if not numero:
            return JSONResponse({"error": "Ese no parece un número de teléfono válido. Usa el código de país, por ejemplo +51987654321."}, status_code=400)
        reportados = bd.setdefault("telefonos_reportados", set())
        if numero in reportados:
            return JSONResponse({"mensaje": numero + " ya estaba en la lista.", "total": len(reportados)})
        reportados.add(numero)
        try:
            TEL.agregar_reportado(bd["ruta_telefonos"], numero)
        except OSError:
            log.warning("No pude escribir la lista de telefonos")
        return JSONResponse({"mensaje": "Listo: " + numero + " quedó marcado como estafa.", "total": len(reportados)},
                            headers={"Cache-Control": "no-store"})

    async def api_texto_ia(request: Request):
        try:
            datos = json.loads((await request.body())[:20000] or b"{}")
            texto = str(datos.get("texto", "")).strip()
        except (ValueError, AttributeError):
            return JSONResponse({"error": "Petición inválida."}, status_code=400)
        if not texto:
            return JSONResponse({"error": "Escribe un mensaje para analizar."}, status_code=400)
        if len(texto) > 2000:
            return JSONResponse({"error": "El mensaje es demasiado largo (máximo 2000 caracteres)."}, status_code=413)
        if not vision.clave():
            return JSONResponse({"error": "El análisis con IA aún no está activado en este servidor."}, status_code=503)
        if not limite_ia_ip.permitir(_ip(request)):
            return JSONResponse({"error": "Ya usaste el análisis con IA varias veces. Intenta en una hora."}, status_code=429)
        if not limite_ia_dia.permitir("global"):
            return JSONResponse({"error": "La IA alcanzó su tope de hoy. Inténtalo mañana."}, status_code=429)
        try:
            from .telefonos import extraer_telefonos, e164
            numeros = [e164(n) for n in extraer_telefonos(texto)]
            res = await vision.analizar_texto(bd["http"], texto, numeros)
        except vision.ErrorIA as e:
            return JSONResponse({"error": e.mensaje}, status_code=e.estado)
        return JSONResponse(res, headers={"Cache-Control": "no-store"})

    async def api_stats(request: Request):
        datos = est.instantanea()
        datos["conectados"] = est.conectados
        return JSONResponse(datos, headers={"Cache-Control": "no-store"})

    async def api_eventos(request: Request):
        cola = est.suscribir()
        if cola is None:
            return JSONResponse({"error": "Demasiadas personas mirando en vivo."}, status_code=503)

        async def flujo():
            try:
                yield "retry: 3000\n\n"
                while True:
                    try:
                        evento = await asyncio.wait_for(cola.get(), timeout=15)
                        yield f"event: analisis\ndata: {json.dumps(evento)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"   # mantiene viva la conexión
                    if await request.is_disconnected():
                        break
            finally:
                est.desuscribir(cola)

        return StreamingResponse(
            flujo(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def salud(request: Request):
        return PlainTextResponse("ok")

    rutas = [
        Route("/", archivo("index.html", "text/html; charset=utf-8")),
        Route("/app.css", archivo("app.css", "text/css; charset=utf-8")),
        Route("/app.js", archivo("app.js", "text/javascript; charset=utf-8")),
        Route("/tema.js", archivo("tema.js", "text/javascript; charset=utf-8")),
        Route("/manifest.json", archivo("manifest.json", "application/manifest+json")),
        Route("/icono.svg", archivo("icono.svg", "image/svg+xml")),
        Route("/api/analizar", api_analizar, methods=["POST"]),
        Route("/api/imagen", api_imagen, methods=["POST"]),
        Route("/api/texto-ia", api_texto_ia, methods=["POST"]),
        Route("/api/admin/telefono", api_admin_telefono, methods=["POST"]),
        Route("/api/reportar-telefono", api_reportar_telefono, methods=["POST"]),
        Route("/api/stats", api_stats),
        Route("/api/eventos", api_eventos),
        Route("/salud", salud),
    ]

    if ruta_telegram:
        async def telegram(request: Request):
            if request.headers.get("x-telegram-bot-api-secret-token", "") != secreto:
                return Response(status_code=403)
            try:
                datos = await request.json()
                await application.update_queue.put(Update.de_json(datos, application.bot))
            except (ValueError, TypeError):
                return Response(status_code=400)
            return Response(status_code=200)

        rutas.append(Route(f"/telegram/{ruta_telegram}", telegram, methods=["POST"]))

    app = Starlette(routes=rutas)
    app.add_middleware(_Seguridad)
    return app
