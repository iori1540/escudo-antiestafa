# 🛡️ Escudo Antiestafa

Bot de Telegram que analiza mensajes y enlaces sospechosos (los que llegan por
WhatsApp, SMS, etc.) y avisa si tienen señales de estafa, phishing o malware.

**Cómo se usa:** copias el mensaje sospechoso, se lo pegas o reenvías al bot y
te responde con el nivel de riesgo y los motivos.

## Qué hace y qué NO hace

| ✅ Hace | ❌ No hace |
|---|---|
| Detecta enlaces acortados, dominios que imitan al banco, `.apk`, pedidos de clave | No ejecuta JavaScript ni descarga archivos de las páginas |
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

- El bot entra a las páginas desde su servidor (nunca desde el teléfono de quien pregunta), no ejecuta
  JavaScript, no descarga archivos y no guarda los mensajes.
- La página visitada ve la dirección del servidor del bot. La consulta de antigüedad del dominio
  (RDAP) solo envía el nombre del dominio.
- A Safe Browsing y VirusTotal solo se les envía la **dirección** del enlace.
- Si algún día lo ofreces a otras personas, aplica la ley peruana de protección
  de datos personales y publica un aviso de privacidad claro.

## Siguientes pasos sugeridos

1. Probarlo con mensajes reales (de tus compañeros) y anotar falsos positivos.
2. Mantener la lista de dominios reportados al día.
3. Hacer una **extensión de Chrome** que use `app/analyzer.py` como base de reglas.
4. Agregar una versión web simple (Flask o FastAPI) con la misma lógica.
5. Más adelante: app Android (tiene restricciones de Google Play para leer notificaciones).

---

# Versión 2: comunidad y nube

## Comandos nuevos

| Comando | Quién | Qué hace |
|---|---|---|
| `/reportar` | Todos | Envía un mensaje o enlace de estafa al administrador (sin nombre). Máximo 5 por hora por persona. |
| `/alertas` | Todos | Muestra el enlace del canal de Telegram con las estafas nuevas. |
| `/miid` | Todos | Muestra tu ID de Telegram (lo necesitas para `ADMIN_CHAT_ID`). |
| `/agregar dominio.com` | Solo el administrador | Bloquea el dominio al instante y avisa cómo dejarlo permanente. |

Los reportes **no se guardan en ninguna base de datos**: llegan al chat del administrador
y él decide qué dominios entran a la lista. Así nadie puede llenar la lista con reportes falsos.
Para que un dominio quede permanente, agrégalo a `data/dominios_sospechosos.txt` y haz `git push`.

## Configurar al administrador y el canal (opcional)

1. Escríbele `/miid` a tu bot y copia el número.
2. En `.env`: `ADMIN_CHAT_ID=ese_numero`
3. Crea un **canal** de Telegram (Nuevo canal → público), publica ahí las alertas y pon
   en `.env`: `CANAL_ALERTAS=https://t.me/nombre_del_canal`

## Publicarlo gratis en Render

1. Sube el proyecto a GitHub (`git add .`, `git commit`, `git push`).
2. En render.com: **New → Blueprint**, conecta tu repositorio. Lee `render.yaml`.
3. Render pide los valores: pega `TELEGRAM_TOKEN` (y `ADMIN_CHAT_ID`, `CANAL_ALERTAS` si los usas).
4. Pulsa **Apply**. Al terminar, el bot responde en Telegram.

Notas del plan gratis:
- Tras ~15 minutos sin uso el servicio se duerme; el siguiente mensaje puede tardar cerca de 1 minuto.
- El disco no es permanente: lo que agregues con `/agregar` se pierde al reiniciar,
  salvo que lo subas a GitHub.
- El token va solo en las variables de Render, nunca en el código.


## Inspector de páginas (el bot entra por ti)

Cuando el mensaje trae un enlace, el bot lo **visita desde su servidor** y revisa:

| Qué mira | Puntos |
|---|---|
| El enlace es una descarga `.apk` | +8 |
| La descarga es otro archivo | +5 |
| La página imita a una marca (BCP, Yape...) y pide datos | +5 |
| Dominio registrado hace menos de 30 días (RDAP) / menos de 90 | +4 / +2 |
| Pide datos sensibles (clave, tarjeta, código, DNI) | +3 |
| El formulario envía los datos a otro sitio | +3 |
| Pide una contraseña | +2 |
| Iframes ocultos / redirección automática a otro sitio | +2 |
| Muchas redirecciones | +1 |
| Un acortador que termina en un sitio sospechoso | suma lo que valga el destino final |

Los sitios oficiales de la lista de marcas no reciben reglas de contenido.

**Seguridad del inspector** (`app/inspector.py`):
- No ejecuta JavaScript ni descarga archivos: lee como máximo 300 KB de HTML como texto.
- Bloquea direcciones internas (localhost, redes privadas) antes de cada redirección.
- Máximo 5 redirecciones, solo puertos 80 y 443, sin cookies, con tiempo límite.
- Máximo 2 páginas por mensaje, 15 revisiones por persona cada hora y 3 visitas a la vez.

**Límites:** hay estafas que muestran una página limpia a los robots (cloaking) o que
cargan todo con JavaScript. Un resultado sin señales nunca es una garantía.


---

# Panel web en vivo

El mismo servidor del bot sirve un **panel web** que funciona en cualquier celular, tablet o computador.

- En la nube: abre la dirección de tu servicio en Render, por ejemplo `https://escudo-antiestafa.onrender.com`.
- En tu PC: `python main.py` y abre http://localhost:8080.

**Qué tiene:**
- Caja para pegar un mensaje o enlace y ver el resultado (el servidor entra a la página por ti).
- Contadores en vivo: revisiones, peligrosos, sospechosos, sin señales y páginas visitadas.
- Gráfico de las últimas 12 horas, señales más frecuentes y un registro en vivo (Server-Sent Events).
- Se puede "instalar" en el celular: menú del navegador → **Agregar a la pantalla de inicio**.

**Privacidad:** las estadísticas son anónimas y viven en memoria (se reinician con el servidor).
El registro en vivo solo muestra la hora, el nivel, el puntaje y de dónde vino (Telegram o web).
Nunca muestra el texto ni los enlaces de nadie. Las «señales más frecuentes» se limpian para
quitar nombres de sitios.

**Límites contra abuso:** 30 consultas por hora por dirección IP en el panel, 300 por hora en total,
mensajes de hasta 2000 caracteres y máximo 100 personas mirando en vivo.

**Cuidado al probar en tu PC con el mismo token de la nube:** al arrancar en tu PC el bot borra el
webhook de Render y la nube deja de recibir mensajes de Telegram. Para volver, reinicia el servicio
en Render (**Manual Deploy → Deploy latest commit**). Lo más cómodo es probar con otro bot de prueba
o probar directamente en Render.

## Estructura

| Archivo | Para qué sirve |
|---|---|
| `main.py` | Arranca bot + panel en un solo proceso |
| `app/web.py` | Rutas del panel: `/`, `/api/analizar`, `/api/stats`, `/api/eventos`, `/telegram/...` |
| `app/servicio.py` | Flujo único que usan el bot y el panel |
| `app/estadisticas.py` | Contadores anónimos y eventos en tiempo real |
| `web/` | Página, estilos y script del panel |
