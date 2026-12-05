# 🛡️ Escudo Antiestafa

Bot de Telegram que analiza mensajes y enlaces sospechosos (los que llegan por
WhatsApp, SMS, etc.) y avisa si tienen señales de estafa, phishing o malware.

**Cómo se usa:** copias el mensaje sospechoso, se lo pegas o reenvías al bot y
te responde con el nivel de riesgo y los motivos.

## Qué hace y qué NO hace

| ✅ Hace | ❌ No hace |
|---|---|
| Detecta enlaces acortados, dominios que imitan al banco, `.apk`, pedidos de clave | No abre ni descarga los enlaces |
| Reconoce frases típicas de estafa en español | No lee tu WhatsApp (no existe forma oficial) |
| Consulta Google Safe Browsing y VirusTotal (opcional) | No analiza el contenido de archivos |
| Muestra los enlaces «apagados» (`hxxp://sitio[.]com`) | No guarda tus mensajes |

> ⚠️ Ningún detector es perfecto. El bot nunca dice «es seguro»: dice «no encontré
> señales claras». Si dudas, no hagas clic.

## Estructura

```
escudo-antiestafa/
├── main.py                  # arranca el bot
├── iniciar.bat              # arranque con doble clic en Windows
├── requirements.txt         # librerías
├── .env.example             # plantilla de configuración
├── app/
│   ├── analyzer.py          # cerebro: analiza enlaces y texto
│   ├── rules_data.py        # listas y reglas (aquí amplías la detección)
│   ├── reputation.py        # Safe Browsing y VirusTotal (opcional)
│   ├── formato.py           # textos de respuesta
│   ├── bot.py               # bot de Telegram
│   ├── cli.py               # prueba desde consola, sin Telegram
│   └── config.py            # lee el .env
├── data/dominios_sospechosos.txt   # tu lista de dominios de estafa
└── tests/test_analyzer.py   # pruebas automáticas
```

## Paso 1: probar el analizador SIN Telegram (2 minutos)

Abre PowerShell dentro de la carpeta del proyecto y ejecuta:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.cli "Tu cuenta será bloqueada, ingresa a bcp-creditos.xyz/login"
```

Si PowerShell bloquea el `Activate.ps1`, usa una vez:
`Set-ExecutionPolicy -Scope Process Bypass`

## Paso 2: crear tu bot en Telegram

1. En Telegram busca **@BotFather** y escribe `/newbot`.
2. Elige un nombre y un usuario que termine en `bot`.
3. BotFather te da un **token** (una cadena larga). Cópialo.
4. Copia `.env.example` como `.env` y pega el token en `TELEGRAM_TOKEN=`.

> 🔐 El token es como una contraseña. No lo pegues en chats ni lo subas a GitHub
> (el `.gitignore` ya excluye el `.env`). Si se filtra, pide uno nuevo con
> `/revoke` en BotFather.

## Paso 3: ejecutar el bot

```powershell
python main.py
```

O haz doble clic en `iniciar.bat`. Luego abre tu bot en Telegram, escribe `/start`
y pégale un mensaje sospechoso.

## Paso 4 (opcional): activar Safe Browsing y VirusTotal

- **Google Safe Browsing:** crea un proyecto en Google Cloud, activa la
  «Safe Browsing API» y genera una clave. Pégala en `SAFE_BROWSING_API_KEY`.
  El uso gratuito es para proyectos no comerciales; revisa sus condiciones
  si vas a vender el servicio.
- **VirusTotal:** crea una cuenta gratuita y copia tu clave en `VIRUSTOTAL_API_KEY`.
  El plan gratuito tiene un límite bajo de consultas por minuto y no permite uso comercial.

Sin claves, el bot funciona igual con las reglas propias.

## Pruebas automáticas

```powershell
pip install pytest
python -m pytest
```

## Cómo ampliar la detección

- **Nuevas frases de estafa:** agrega líneas a `REGLAS_URGENCIA` en `app/rules_data.py`.
- **Nuevos bancos o marcas a vigilar:** agrégalos al diccionario `MARCAS`
  con sus dominios oficiales.
- **Dominios de estafa que encuentres:** escríbelos en `data/dominios_sospechosos.txt`.

## Privacidad

- El bot no abre enlaces, no descarga archivos y no guarda los mensajes.
- A Safe Browsing y VirusTotal solo se les envía la **dirección** del enlace.
- Si algún día lo ofreces a otras personas, aplica la ley peruana de protección
  de datos personales y publica un aviso de privacidad claro.

## Siguientes pasos sugeridos

1. Probarlo con mensajes reales (de tus compañeros) y anotar falsos positivos.
2. Mantener la lista de dominios reportados al día.
3. Hacer una **extensión de Chrome** que use `app/analyzer.py` como base de reglas.
4. Agregar una versión web simple (Flask o FastAPI) con la misma lógica.
5. Más adelante: app Android (tiene restricciones de Google Play para leer notificaciones).
