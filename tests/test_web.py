import tempfile
from pathlib import Path

import httpx
from starlette.testclient import TestClient
from telegram.ext import Application

from app import servicio
from app.config import Config
from app.inspector import Inspeccion
from app.web import crear_web

SECRETO = "secreto-de-prueba"
RUTA = "ruta123"
ESTAFA = "Tu cuenta será bloqueada, ingresa a bcp-creditos.xyz/login y envía tu código"


def hacer(monkeypatch=None):
    cfg = Config("123:ABC", "", "", Path(tempfile.mkdtemp()) / "lista.txt")
    app = Application.builder().token("123:ABC").updater(None).build()
    servicio.preparar(app.bot_data, cfg)
    return app, TestClient(crear_web(app, RUTA, SECRETO))


async def _sin_internet(url, lista, cliente, **kw):
    return Inspeccion(url_inicial=url, error="prueba"), []


def test_pagina_principal_y_cabeceras_de_seguridad():
    _, c = hacer()
    r = c.get("/")
    assert r.status_code == 200 and "Escudo Antiestafa" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    for ruta in ("/app.js", "/app.css", "/manifest.json", "/icono.svg", "/salud"):
        assert c.get(ruta).status_code == 200


def test_analizar_devuelve_lo_mismo_que_el_bot(monkeypatch):
    monkeypatch.setattr(servicio, "revisar_pagina", _sin_internet)
    app, c = hacer()
    r = c.post("/api/analizar", json={"texto": ESTAFA})
    d = r.json()
    assert r.status_code == 200 and d["nivel"] == "PELIGROSO" and d["puntaje"] >= 6
    assert d["enlaces"] == ["bcp-creditos[.]xyz/login"]      # siempre «apagados»
    assert any("imitar" in m for m in d["motivos"])
    # se registró la estadística anónima
    s = c.get("/api/stats").json()
    assert s["total"] == 1 and s["origenes"] == {"web": 1} and "bcp-creditos" not in str(s)


def test_errores_de_entrada():
    _, c = hacer()
    assert c.post("/api/analizar", json={"texto": "   "}).status_code == 400
    assert c.post("/api/analizar", content=b"no es json").status_code == 400
    assert c.post("/api/analizar", content=b"x" * 9000, headers={"content-type": "application/json"}).status_code == 413
    assert c.get("/api/analizar").status_code == 405


def test_limite_por_direccion_ip():
    from app.comunidad import Limitador
    app, c = hacer()
    app.bot_data["limitador_web"] = Limitador(maximo=2)
    codigos = [c.post("/api/analizar", json={"texto": "hola"}).status_code for _ in range(3)]
    assert codigos == [200, 200, 429]


def test_webhook_de_telegram_exige_el_secreto():
    app, c = hacer()
    update = {"update_id": 1, "message": {"message_id": 1, "date": 1, "chat": {"id": 5, "type": "private"},
                                          "from": {"id": 5, "is_bot": False, "first_name": "x"}, "text": "hola"}}
    assert c.post(f"/telegram/{RUTA}", json=update).status_code == 403
    assert c.post(f"/telegram/{RUTA}", json=update, headers={"x-telegram-bot-api-secret-token": "malo"}).status_code == 403
    assert c.post("/telegram/otra", json=update, headers={"x-telegram-bot-api-secret-token": SECRETO}).status_code == 404
    ok = c.post(f"/telegram/{RUTA}", json=update, headers={"x-telegram-bot-api-secret-token": SECRETO})
    assert ok.status_code == 200
    assert app.update_queue.get_nowait().message.text == "hola"


def test_sin_ruta_de_telegram_en_modo_local():
    from app.web import crear_web as nueva
    app = Application.builder().token("123:ABC").build()
    servicio.preparar(app.bot_data, Config("123:ABC", "", "", Path(tempfile.mkdtemp()) / "l.txt"))
    assert TestClient(nueva(app, "", "")).post("/telegram/x", json={}).status_code == 404
