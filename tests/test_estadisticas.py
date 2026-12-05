import asyncio
from types import SimpleNamespace as NS

from app.estadisticas import MAX_SUSCRIPTORES, Estadisticas, normalizar_senal


def resultado(nivel="PELIGROSO", puntaje=11, motivos=(), paginas=0):
    return NS(nivel=nivel, puntaje=puntaje, motivos=list(motivos), paginas_revisadas=paginas)


def test_normalizar_senal_quita_datos_del_usuario():
    assert normalizar_senal("Parece imitar a «bcp», pero el sitio no es el oficial (bcp-creditos.xyz)") == \
        "Parece imitar a «…», pero el sitio no es el oficial"
    assert normalizar_senal("El formulario envía tus datos a otro sitio (x[.]ejemplo[.]net)") == \
        "El formulario envía tus datos a otro sitio"
    assert normalizar_senal("El dominio se registró hace solo 5 días (las estafas usan sitios muy nuevos)") == \
        "El dominio se registró hace solo N días"


def test_registrar_cuenta_y_no_guarda_datos_personales():
    est = Estadisticas()
    ev = est.registrar("web", resultado(motivos=["Parece imitar a «bcp», pero no es oficial (mi-sitio.xyz)"], paginas=1), ahora=1000.0)
    est.registrar("telegram", resultado("SIN_SENALES", 0), ahora=1001.0)
    s = est.instantanea(ahora=1002.0)
    assert s["total"] == 2 and s["niveles"]["PELIGROSO"] == 1 and s["niveles"]["SIN_SENALES"] == 1
    assert s["origenes"] == {"web": 1, "telegram": 1} and s["paginas_revisadas"] == 1
    assert set(ev) == {"t", "origen", "nivel", "puntaje", "senales", "paginas"}
    assert "mi-sitio" not in str(s)          # nada del usuario en las estadísticas
    assert len(s["horas"]) == 12 and s["horas"][-1]["total"] == 2 and s["horas"][-1]["peligrosos"] == 1
    assert s["recientes"][0]["origen"] == "telegram"   # el más nuevo primero


def test_los_eventos_llegan_a_los_suscriptores():
    async def main():
        est = Estadisticas()
        cola = est.suscribir()
        est.registrar("web", resultado())
        ev = await asyncio.wait_for(cola.get(), 1)
        est.desuscribir(cola)
        est.registrar("web", resultado())
        return ev, est.conectados
    ev, conectados = asyncio.run(main())
    assert ev["nivel"] == "PELIGROSO" and conectados == 0


def test_limite_de_suscriptores():
    async def main():
        est = Estadisticas()
        colas = [est.suscribir() for _ in range(MAX_SUSCRIPTORES)]
        return est.suscribir(), len(colas)
    extra, n = asyncio.run(main())
    assert extra is None and n == MAX_SUSCRIPTORES
