@echo off
rem Inicia el bot en Windows: crea el entorno la primera vez e instala lo necesario.
cd /d "%~dp0"

if not exist ".env" (
    echo Falta el archivo .env. Copia .env.example como .env y pega tu TELEGRAM_TOKEN.
    pause
    exit /b 1
)

if not exist ".venv" (
    echo Creando entorno virtual...
    py -m venv .venv
)

call .venv\Scripts\activate
pip install -q -r requirements.txt
python main.py
pause
