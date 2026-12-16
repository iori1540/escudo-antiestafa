from app import telefonos as T
from app.analyzer import analizar_mensaje
from app.formato import formatear


def test_extrae_formatos_peruanos_y_extranjeros():
    nums = T.extraer_telefonos("Llama al 987 654 321 o al +1 305 555 0182, DNI 45678912")
    assert [T.e164(n) for n in nums] == ["+51987654321", "+13055550182"]


def test_ignora_numeros_que_no_son_telefonos():
    assert T.extraer_telefonos("pagó S/ 1500 el 2026-12-15, cuenta 12345678901234567, ejemplo.com/987654321") == []


def test_ficha_peruana_sin_alertas():
    ficha, puntos, _ = T.describir(T.extraer_telefonos("987654321")[0])
    assert ficha["pais"] == "Perú" and ficha["tipo"] == "móvil" and puntos == 0 and not ficha["alertas"]


def test_prefijo_extranjero_suma_poco():
    r = analizar_mensaje("Te llamo desde +1 305 555 0182")
    assert r.telefonos and 0 < r.puntaje < 3 and r.nivel == "SIN_SENALES"


def test_numero_reportado_es_peligroso():
    r = analizar_mensaje("Llama al 987654321", None, {"+51987654321"})
    assert r.nivel == "PELIGROSO" and r.telefonos[0]["reportado"]
    assert "987" not in " ".join(r.motivos)


def test_amenaza_activa_guia_de_extorsion():
    r = analizar_mensaje("Tenemos a tu hijo, deposita o lo matamos")
    assert r.extorsion and "1818" in formatear(r)


def test_mensaje_sin_nada_sigue_sin_enlaces():
    assert analizar_mensaje("hola, buen día").nivel == "SIN_ENLACES"


def test_lista_de_reportados(tmp_path):
    ruta = tmp_path / "t.txt"
    ruta.write_text("# x\n+51 987 654 321\nmalo\n", encoding="utf-8")
    assert T.cargar_reportados(ruta) == {"+51987654321"}
    T.agregar_reportado(ruta, "+13055550182")
    assert "+13055550182" in T.cargar_reportados(ruta)
    assert T.normalizar("dominio.com") is None
