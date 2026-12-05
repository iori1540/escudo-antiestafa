from app.analyzer import (
    NIVEL_PELIGROSO,
    NIVEL_SIN_ENLACES,
    NIVEL_SIN_SENALES,
    NIVEL_SOSPECHOSO,
    analizar_mensaje,
    analizar_nombre_archivo,
    cargar_lista,
    extraer_urls,
    ocultar_enlace,
)


def test_acortador_con_urgencia_es_sospechoso():
    r = analizar_mensaje("Tu cuenta será bloqueada, ingresa a bit.ly/abc123 ahora")
    assert r.nivel in (NIVEL_SOSPECHOSO, NIVEL_PELIGROSO)


def test_dominio_que_imita_al_bcp_es_peligroso():
    r = analizar_mensaje("https://bcp-creditos.xyz/login")
    assert r.nivel == NIVEL_PELIGROSO
    assert any("imitar" in m for m in r.motivos)


def test_sitio_oficial_no_genera_alerta():
    r = analizar_mensaje("Mira https://www.viabcp.com/seguridad")
    assert r.nivel == NIVEL_SIN_SENALES
    assert r.puntaje == 0


def test_sitio_del_estado_no_genera_alerta():
    r = analizar_mensaje("Consulta en https://www.sunat.gob.pe/")
    assert r.nivel == NIVEL_SIN_SENALES


def test_descarga_apk_es_peligrosa():
    r = analizar_mensaje("Instala aquí: http://descargas.ejemplo.com/credito.apk")
    assert r.nivel == NIVEL_PELIGROSO


def test_pedir_clave_sin_enlaces_es_sospechoso():
    r = analizar_mensaje("Hola, soy del banco, envíame tu clave de 6 dígitos")
    assert r.nivel in (NIVEL_SOSPECHOSO, NIVEL_PELIGROSO)
    assert not r.urls


def test_mensaje_normal_sin_enlaces():
    r = analizar_mensaje("Hola, ¿cómo estás? Nos vemos a las 5")
    assert r.nivel == NIVEL_SIN_ENLACES


def test_extrae_dominio_sin_esquema():
    assert "bcp-creditos.xyz" in extraer_urls("entra a bcp-creditos.xyz ya")


def test_no_toma_correos_como_enlaces():
    assert extraer_urls("escríbeme a juan@gmail.com") == []


def test_quita_puntuacion_final():
    assert extraer_urls("visita www.sunat.gob.pe.") == ["www.sunat.gob.pe"]


def test_ip_y_arroba_suben_el_riesgo():
    r = analizar_mensaje("http://192.168.10.5/login")
    assert any("IP" in m for m in r.motivos)
    r2 = analizar_mensaje("https://www.viabcp.com@malo.xyz/entrar")
    assert any("@" in m for m in r2.motivos)


def test_lista_negra(tmp_path):
    f = tmp_path / "lista.txt"
    f.write_text("# comentario\nmalo.example\n", encoding="utf-8")
    lista = cargar_lista(f)
    r = analizar_mensaje("https://pagos.malo.example/x", lista)
    assert r.nivel == NIVEL_PELIGROSO


def test_ocultar_enlace():
    assert ocultar_enlace("https://bit.ly/abc") == "hxxps://bit[.]ly/abc"


def test_nombre_de_archivo_apk():
    assert analizar_nombre_archivo("Credito_BCP.apk").nivel == NIVEL_PELIGROSO
    assert analizar_nombre_archivo("foto.jpg").puntaje == 0
