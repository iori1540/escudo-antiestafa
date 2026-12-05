import asyncio

import httpx

from app.inspector import (
    destino_permitido,
    evaluar,
    evaluar_edad,
    inspeccionar,
    revisar_pagina,
)

PUBLICA = "93.184.216.34"


async def _resolver_publico(host):
    return {PUBLICA}


async def _resolver_interno(host):
    return {"10.0.0.5"}


def _transporte(rutas):
    """rutas: {(host, ruta): (estado, cabeceras, cuerpo)}"""
    def manejador(request: httpx.Request) -> httpx.Response:
        clave = (request.url.host, request.url.path)
        estado, cabeceras, cuerpo = rutas.get(clave, (404, {}, b"no encontrado"))
        return httpx.Response(estado, headers=cabeceras, content=cuerpo)
    return httpx.MockTransport(manejador)


def correr(corutina):
    return asyncio.run(corutina)


PAGINA_FALSA = b"""<html><head><title>BCP - Banca por Internet</title></head><body>
<h1>Verifica tu cuenta BCP</h1>
<form action="https://recolector.example.net/guardar" method="post">
<input type="text" name="dni" placeholder="DNI"><input type="password" name="clave">
<input type="text" name="codigo_sms" placeholder="Codigo SMS"></form>
<iframe src="https://otro.example.org" width="0" height="0"></iframe>
<script>var x = 1;</script></body></html>"""


def test_pagina_de_phishing_suma_muchas_senales():
    t = _transporte({("bcp-creditos.xyz", "/login"): (200, {"content-type": "text/html; charset=utf-8"}, PAGINA_FALSA)})
    insp = correr(inspeccionar("https://bcp-creditos.xyz/login", transport=t, resolver=_resolver_publico))
    assert insp.entro and "BCP" in insp.titulo
    motivos = " | ".join(m for _, m in evaluar(insp))
    total = sum(p for p, _ in evaluar(insp))
    assert "contraseña" in motivos
    assert "se presenta como «bcp»" in motivos
    assert "otro sitio" in motivos          # formulario a otro dominio
    assert "ocultos" in motivos             # iframe invisible
    assert total >= 10


def test_acortador_se_resuelve_y_se_evalua_el_destino_final():
    t = _transporte({
        ("bit.ly", "/abc"): (302, {"location": "https://bcp-creditos.xyz/login"}, b""),
        ("bcp-creditos.xyz", "/login"): (200, {"content-type": "text/html"}, b"<html><title>hola</title></html>"),
    })
    insp = correr(inspeccionar("https://bit.ly/abc", transport=t, resolver=_resolver_publico))
    assert insp.url_final == "https://bcp-creditos.xyz/login"
    assert insp.cadena == ["https://bit.ly/abc", "https://bcp-creditos.xyz/login"]
    assert any("Destino final" in m and "imitar" in m for _, m in evaluar(insp))


def test_bloquea_direcciones_internas():
    assert correr(destino_permitido("http://127.0.0.1/admin")) == "interna"
    assert correr(destino_permitido("http://169.254.169.254/latest/meta-data")) == "interna"
    assert correr(destino_permitido("http://[::1]/")) == "interna"
    assert correr(destino_permitido("http://evil.example.com/", _resolver_interno)) == "interna"
    assert correr(destino_permitido("http://ejemplo.com:8080/")) == "otro"
    assert correr(destino_permitido("ftp://ejemplo.com/")) == "otro"
    assert correr(destino_permitido("https://ejemplo.com/", _resolver_publico)) == ""


def test_redireccion_hacia_red_interna_se_corta():
    t = _transporte({("amigable.com", "/"): (302, {"location": "http://169.254.169.254/latest/meta-data"}, b"")})
    insp = correr(inspeccionar("https://amigable.com/", transport=t, resolver=_resolver_publico))
    assert insp.bloqueada == "interna" and not insp.entro
    assert any("interna" in m for _, m in evaluar(insp))


def test_descarga_de_apk_no_se_lee():
    t = _transporte({("descarga.xyz", "/app"): (200, {"content-type": "application/vnd.android.package-archive"}, b"PK\x03\x04...")})
    insp = correr(inspeccionar("https://descarga.xyz/app", transport=t, resolver=_resolver_publico))
    assert insp.descarga == "apk" and insp.texto == ""
    assert sum(p for p, _ in evaluar(insp)) >= 8


def test_sitio_oficial_no_recibe_reglas_de_contenido():
    t = _transporte({("www.viabcp.com", "/"): (200, {"content-type": "text/html"}, PAGINA_FALSA)})
    insp = correr(inspeccionar("https://www.viabcp.com/", transport=t, resolver=_resolver_publico))
    assert sum(p for p, _ in evaluar(insp)) == 0


def test_pagina_inalcanzable_no_suma_puntos_pero_avisa():
    def falla(request):
        raise httpx.ConnectError("sin conexion")
    insp = correr(inspeccionar("https://caido.xyz/", transport=httpx.MockTransport(falla), resolver=_resolver_publico))
    assert not insp.entro
    h = evaluar(insp)
    assert sum(p for p, _ in h) == 0 and any("No pude abrir" in m for _, m in h)


def test_sin_esquema_prueba_https_y_luego_http():
    t = _transporte({("solo-http.com", "/"): (200, {"content-type": "text/html"}, b"<title>ok</title>")})
    insp = correr(inspeccionar("solo-http.com", transport=t, resolver=_resolver_publico))
    assert insp.entro


def test_lee_como_maximo_300kb():
    grande = b"<html><title>x</title><body>" + b"a" * 2_000_000 + b"</body></html>"
    t = _transporte({("grande.com", "/"): (200, {"content-type": "text/html"}, grande)})
    insp = correr(inspeccionar("https://grande.com/", transport=t, resolver=_resolver_publico))
    assert insp.entro and len(insp.texto) <= 4000


def test_demasiadas_redirecciones():
    t = _transporte({("bucle.com", "/"): (302, {"location": "https://bucle.com/"}, b"")})
    insp = correr(inspeccionar("https://bucle.com/", transport=t, resolver=_resolver_publico))
    assert insp.error == "demasiadas redirecciones"


def test_la_palabra_claro_no_dispara_imitacion_de_marca():
    html = b"<title>Contacto</title><p>Claro que si, escribenos</p><input type='text' name='codigo'>"
    t = _transporte({("tienda.com", "/"): (200, {"content-type": "text/html"}, html)})
    insp = correr(inspeccionar("https://tienda.com/", transport=t, resolver=_resolver_publico))
    assert not any("se presenta como" in m for _, m in evaluar(insp))


def test_edad_del_dominio():
    assert evaluar_edad(5)[0] == 4
    assert evaluar_edad(60)[0] == 2
    assert evaluar_edad(400) is None and evaluar_edad(None) is None


def test_revisar_pagina_suma_edad_con_rdap_simulado():
    def rdap(request):
        return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "2999-01-01T00:00:00Z"}]})
    cliente = httpx.AsyncClient(transport=httpx.MockTransport(rdap))
    t = _transporte({("nuevo.xyz", "/"): (200, {"content-type": "text/html"}, b"<title>hola</title>")})

    async def main():
        try:
            return await revisar_pagina("https://nuevo.xyz/", set(), cliente, transport=t, resolver=_resolver_publico)
        finally:
            await cliente.aclose()
    insp, h = correr(main())
    assert any("registró hace solo" in m for _, m in h)
