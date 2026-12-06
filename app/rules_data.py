"""Listas y reglas que usa el analizador.

Edita este archivo para ampliar la detección: cada regla de texto es una
tupla (expresión regular, puntos, motivo que se le muestra al usuario).
"""

# Servicios que acortan enlaces: no se ve el destino real.
ACORTADORES = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at",
    "goo.gl", "ow.ly", "buff.ly", "tiny.cc", "s.id", "v.gd", "lnkd.in", "t.co",
    "rebrand.ly", "bl.ink", "clck.ru", "shorturl.asia", "n9.cl", "acortar.link",
}

# Terminaciones de dominio muy usadas en estafas (riesgo alto) o con uso mixto (medio).
TLDS_ALTO_RIESGO = {
    "xyz", "top", "click", "icu", "buzz", "cfd", "sbs", "tk", "ml", "ga", "cf",
    "gq", "rest", "monster", "cyou", "zip", "mov", "loan", "bid", "men",
}
TLDS_MEDIO = {"online", "site", "shop", "live", "life", "vip", "work", "fit", "quest", "wang"}

# Terminaciones comunes (para reconocer dominios escritos sin http://).
TLDS_COMUNES = {
    "com", "net", "org", "pe", "info", "io", "co", "me", "ly", "gl", "gd", "to",
    "cc", "app", "link", "page", "gob", "edu", "biz", "us", "es", "mx", "ar",
}

# Palabra clave que aparece en el dominio -> dominios oficiales de esa marca.
# Si el dominio contiene la palabra clave pero NO es uno oficial, se marca como imitación.
MARCAS = {
    "bcp": ["viabcp.com", "bcp.com.pe", "yape.com.pe"],
    "viabcp": ["viabcp.com", "bcp.com.pe", "yape.com.pe"],
    "yape": ["yape.com.pe", "viabcp.com", "bcp.com.pe"],
    "interbank": ["interbank.pe"],
    "bbva": ["bbva.pe", "bbva.com"],
    "scotiabank": ["scotiabank.com.pe", "scotiabank.com"],
    "mibanco": ["mibanco.com.pe"],
    "bancodelanacion": ["bn.com.pe"],
    "pichincha": ["pichincha.pe", "pichincha.com"],
    "falabella": ["falabella.com.pe", "falabella.com", "bancofalabella.pe"],
    "ripley": ["ripley.com.pe", "bancoripley.com.pe"],
    "sunat": ["sunat.gob.pe"],
    "reniec": ["reniec.gob.pe"],
    "essalud": ["essalud.gob.pe"],
    "onpe": ["onpe.gob.pe"],
    "whatsapp": ["whatsapp.com", "wa.me", "whatsapp.net"],
    "facebook": ["facebook.com", "fb.com", "fb.me"],
    "netflix": ["netflix.com"],
    "movistar": ["movistar.com.pe"],
    "claro": ["claro.com.pe", "claromusica.com", "clarovideo.com"],
}

# Cualquier dominio que termine en estos sufijos se considera oficial del Estado.
SUFIJOS_OFICIALES = ("gob.pe",)

# Palabras que suelen usar las páginas falsas en su dirección.
PALABRAS_CEBO = (
    "verifica", "verificar", "seguridad", "clave", "login", "actualiza",
    "credito", "prestamo", "bono", "premio", "soporte", "acceso", "segura",
)

# Extensiones de archivo peligrosas en un enlace.
EXT_MUY_PELIGROSAS = (".apk",)
EXT_PELIGROSAS = (".exe", ".msi", ".scr", ".bat", ".jar", ".cmd", ".vbs", ".ps1")
EXT_SOSPECHOSAS = (".zip", ".rar", ".7z")

# Reglas sobre el texto del mensaje: (regex, puntos, motivo).
# La suma de estas reglas se limita a TOPE_URGENCIA para no inflar el resultado.
REGLAS_URGENCIA = [
    (r"cuenta\W+(ser[aá]|est[aá]|fue|ha sido|quedar[aá])\W+(bloquead|suspendid|limitad|cancelad)",
     2, "Amenaza con bloquear o suspender tu cuenta"),
    (r"(cr[eé]dito|pr[eé]stamo)\W+(pre)?aprobad",
     2, "Ofrece un crédito o préstamo aprobado que no pediste"),
    (r"(has ganado|ganaste|felicidades|premio|sorteo)",
     1, "Habla de premios o sorteos"),
    (r"(urgente|[uú]ltimo aviso|[uú]ltima oportunidad|hoy mismo|inmediatamente|en las pr[oó]ximas \d+ horas)",
     1, "Mete prisa para que actúes sin pensar"),
    (r"(verifica|actualiza|confirma|valida)\w*\W+(\w+\W+){0,3}(datos|cuenta|identidad|informaci[oó]n)",
     1, "Te pide verificar o actualizar tus datos"),
    (r"(devoluci[oó]n|reembolso|bono|subsidio|herencia)",
     1, "Promete dinero, bonos o devoluciones"),
    (r"(transferencia|dep[oó]sito|pago)\W+(pendiente|retenid|bloquead)",
     1, "Dice que hay un pago o transferencia retenida"),
    (r"(haz clic|ingresa|entra|pulsa|click)\w*\W+(aqu[ií]|al enlace|al siguiente|en el enlace|al link)",
     1, "Te empuja a hacer clic en un enlace"),
]
TOPE_URGENCIA = 4

# Pedidos de datos secretos: es la señal más fuerte de estafa.
REGLA_DATOS_SECRETOS = (
    r"(env[ií]a|comparte|dame|ingresa|escribe|confirma|proporciona|dime|brinda|pasa)\w*\W+(\w+\W+){0,4}"
    r"(clave|contrase[ñn]a|cvv|pin|c[oó]digo|token)",
    3, "Te pide tu clave, PIN o un código (nadie legítimo lo pide)",
)

# Menciones a instalar archivos o apps.
REGLA_APK_TEXTO = (r"\bapk\b", 3, "Menciona un archivo APK (instalación fuera de la tienda oficial)")
REGLA_INSTALAR_APP = (
    r"(instala|descarga)\w*\W+(\w+\W+){0,3}(app|aplicaci[oó]n)",
    2, "Te pide instalar una aplicación",
)
