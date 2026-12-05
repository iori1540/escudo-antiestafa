from app.comunidad import Limitador, es_dominio_oficial, limpiar_dominio


def test_limpiar_dominio_quita_esquema_ruta_y_www():
    assert limpiar_dominio("https://www.Estafa-Banco.xyz/login?x=1") == "estafa-banco.xyz"
    assert limpiar_dominio("hxxps://estafa-banco[.]xyz/login") == "estafa-banco.xyz"
    assert limpiar_dominio("estafa.com:8080/a") == "estafa.com"


def test_limpiar_dominio_rechaza_basura():
    assert limpiar_dominio("hola") is None
    assert limpiar_dominio("") is None
    assert limpiar_dominio("no es un dominio") is None


def test_no_permite_bloquear_sitios_oficiales():
    assert es_dominio_oficial("bcp.com.pe")
    assert es_dominio_oficial("sub.viabcp.com")
    assert es_dominio_oficial("sunat.gob.pe")
    assert not es_dominio_oficial("bcp-creditos.xyz")


def test_limitador_por_usuario():
    lim = Limitador(maximo=2, ventana=100)
    assert lim.permitir(1, ahora=0)
    assert lim.permitir(1, ahora=1)
    assert not lim.permitir(1, ahora=2)
    assert lim.permitir(2, ahora=2)        # otro usuario no se ve afectado
    assert lim.permitir(1, ahora=200)      # pasó la ventana
