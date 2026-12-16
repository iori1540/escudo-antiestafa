"""Análisis de números de teléfono.

Qué hace: detecta números en un mensaje y dice de qué país es la línea, qué tipo es, qué operador
la recibió originalmente y si la comunidad la reportó como estafa.

Qué NO hace: no dice de quién es un número. Ese dato lo tienen las operadoras y solo lo pueden pedir
la Policía y la Fiscalía. Tampoco sabe desde dónde llaman realmente: los números se pueden falsear.
"""
from __future__ import annotations

import re
from pathlib import Path

import phonenumbers
from phonenumbers import PhoneNumberType as T
from phonenumbers import carrier, geocoder

PAIS_LOCAL = "PE"
MAX_TELEFONOS = 5

# Dígitos seguidos (987654321, +51987654321) o en grupos separados por un espacio o guion.
_CANDIDATO = re.compile(
    r"(?<![\w.,/+-])"
    r"(?:(?:\+|00)?\d{7,15}|(?:\+|00)?\(?\d{1,4}\)?(?:[ -]\d{1,9}){1,5})"
    r"(?![\w-])"
)

_TIPOS = {
    T.MOBILE: "móvil",
    T.FIXED_LINE: "fijo",
    T.FIXED_LINE_OR_MOBILE: "fijo o móvil",
    T.TOLL_FREE: "gratuito (0800)",
    T.PREMIUM_RATE: "tarifa premium",
    T.SHARED_COST: "costo compartido",
    T.VOIP: "por internet (VoIP)",
    T.PERSONAL_NUMBER: "personal",
    T.UAN: "corporativo",
}

_AMENAZAS = re.compile(
    r"\b(?:"
    r"(?:te|lo|la|les|los|nos)\s+vamos\s+a\s+(?:matar|balear|quemar|secuestrar|hacer\s+da[ñn]o)"
    r"|secuestr(?:amos|ado|ada|aron|o)"
    r"|tenemos\s+a\s+(?:tu|su)\s+(?:hij[oa]|espos[oa]|madre|padre|mam[aá]|pap[aá]|familiar|hermano|hermana)"
    r"|sabemos\s+d[oó]nde\s+(?:vives|trabajas|estudia|viven|vive)"
    r")\b",
    re.IGNORECASE,
)
_MENCION_EXTORSION = re.compile(r"\bextors\w*", re.IGNORECASE)


def _parsear(candidato: str):
    """Devuelve el número solo si parece un teléfono de verdad (así no se confunde con DNI, fechas o montos)."""
    c = candidato.strip()
    digitos = re.sub(r"\D", "", c)
    if not digitos:
        return None
    if c.startswith("+"):
        crudo = "+" + digitos
    elif c.startswith("00"):
        crudo = "+" + digitos[2:]
    elif len(digitos) == 9 and digitos[0] == "9":      # móvil peruano
        crudo = digitos
    elif digitos[0] == "0" and 8 <= len(digitos) <= 10:  # fijo con código de área: 01 456 7890
        crudo = digitos
    else:
        return None
    try:
        n = phonenumbers.parse(crudo, PAIS_LOCAL)
    except phonenumbers.NumberParseException:
        return None
    return n if phonenumbers.is_valid_number(n) else None


def extraer_telefonos(texto: str) -> list:
    """Busca números de teléfono en el texto (sin repetir, máximo MAX_TELEFONOS)."""
    vistos: dict[str, object] = {}
    for m in _CANDIDATO.finditer(texto or ""):
        n = _parsear(m.group(0))
        if n is not None:
            vistos.setdefault(phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164), n)
        if len(vistos) >= MAX_TELEFONOS:
            break
    return list(vistos.values())


def e164(n) -> str:
    return phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)


UMBRAL_REPORTES = 5   # personas distintas para pasar de SOSPECHOSO a PELIGROSO (con 1 ya avisa)


def describir(n, reportados: set[str] | None = None,
              conteos: dict[str, int] | None = None) -> tuple[dict, int, list[str]]:
    """Ficha del número + puntos de riesgo + motivos generales (los motivos nunca llevan el número)."""
    region = phonenumbers.region_code_for_number(n) or ""
    pais = geocoder.country_name_for_number(n, "es") or region or "desconocido"
    zona = geocoder.description_for_number(n, "es") or ""
    if zona == pais:
        zona = ""
    tipo_codigo = phonenumbers.number_type(n)
    ficha = {
        "numero": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "pais": pais,
        "tipo": _TIPOS.get(tipo_codigo, "desconocido"),
        "operador": carrier.name_for_number(n, "es") or "",
        "zona": zona,
        "reportado": False,
        "alertas": [],
    }
    puntos, motivos = 0, []
    if reportados and e164(n) in reportados:
        ficha["reportado"] = True
        ficha["alertas"].append("Este número fue reportado como estafa por la comunidad.")
        puntos += 6
        motivos.append("Un número del mensaje fue reportado como estafa por la comunidad")
    cuantos = (conteos or {}).get(e164(n), 0)
    if cuantos and not ficha["reportado"]:
        ficha["reportes"] = cuantos
        if cuantos >= UMBRAL_REPORTES:
            ficha["alertas"].append(f"{cuantos} personas reportaron este número como estafa o extorsión (reportes sin verificar).")
            puntos += 6
            motivos.append("Muchas personas reportaron un número del mensaje (reportes sin verificar)")
        else:
            ficha["alertas"].append(f"{cuantos} persona(s) reportaron este número como estafa o extorsión (reportes sin verificar).")
            puntos += 3
            motivos.append("Alguien reportó un número del mensaje (reporte sin verificar)")
    if region != PAIS_LOCAL:
        ficha["alertas"].append(
            f"Es un número de {pais} (+{n.country_code}). Las autoridades peruanas piden desconfiar "
            "de llamadas y mensajes con un prefijo distinto a +51."
        )
        puntos += 2
        motivos.append("Hay un número con prefijo extranjero (no +51)")
    if tipo_codigo in (T.PREMIUM_RATE, T.SHARED_COST):
        ficha["alertas"].append("Es un número de tarifa especial: devolver la llamada puede costarte dinero.")
        puntos += 2
        motivos.append("Hay un número de tarifa especial: devolver la llamada puede costar dinero")
    if tipo_codigo == T.VOIP:
        ficha["alertas"].append("Es un número por internet (VoIP): es fácil de crear y de cambiar.")
        puntos += 1
        motivos.append("Hay un número por internet (VoIP), fácil de crear y de cambiar")
    return ficha, puntos, motivos


def detectar_extorsion(texto: str) -> tuple[bool, int, str]:
    """(hay_extorsion, puntos, motivo). Una amenaza suma puntos; solo mencionar 'extorsión' muestra la guía."""
    if _AMENAZAS.search(texto or ""):
        return True, 4, "El mensaje contiene amenazas: puede ser un intento de extorsión"
    if _MENCION_EXTORSION.search(texto or ""):
        return True, 0, ""
    return False, 0, ""


GUIA_EXTORSION = (
    "No contestes ni pagues. Anota el número y guarda capturas, audios y mensajes.",
    "Denuncia a la Policía: Línea 1818 o 942 841 978 (Mininter), o la Central 111 (anónima).",
    "Orientación gratuita del Ministerio de Justicia: Fono Alegra 1884.",
    "El titular de tu línea puede pedir a su operadora el registro de llamadas recibidas y OSIPTEL recibe pedidos para suspender líneas usadas en extorsión.",
    "Verifica siempre los números vigentes en gob.pe antes de llamar.",
)

NOTA_LIMITES = (
    "Esto solo muestra el origen de la línea. No sé quién es el dueño ni desde dónde llaman: "
    "los números se pueden falsear. Solo la Policía y la Fiscalía pueden pedir esos datos a la operadora."
)


# ------------------------------------------------------------ lista de números reportados

def normalizar(texto: str) -> str | None:
    """Convierte lo que escriba el administrador en +51987654321, o None si no es un teléfono válido."""
    t = (texto or "").strip()
    if not re.fullmatch(r"[+\d ()-]{7,25}", t):
        return None
    n = _parsear(t)
    return e164(n) if n else None


def cargar_reportados(ruta: str | Path) -> set[str]:
    ruta = Path(ruta)
    if not ruta.exists():
        return set()
    salida = set()
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea and not linea.startswith("#"):
            num = normalizar(linea)
            if num:
                salida.add(num)
    return salida


def agregar_reportado(ruta: str | Path, numero: str) -> None:
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("a", encoding="utf-8") as f:
        f.write(f"{numero}\n")
