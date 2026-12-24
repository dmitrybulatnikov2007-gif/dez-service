@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem Windows не загружает DLL по пути длиннее 260 символов: из глубокой папки окружение выносится в профиль
set VENV=.venv
for /f "delims=" %%i in ('python -c "import os; print('.venv' if len(os.getcwd()) < 130 else os.path.join(os.path.expanduser('~'), '.dezservice-venv'))"') do set VENV=%%i
set PY=%VENV%\Scripts\python.exe
"%PY%" -c "import flask_sqlalchemy, flask_wtf, waitress, psycopg2, bcrypt, cryptography" >nul 2>&1
if errorlevel 1 (
  echo Устанавливаю библиотеки, это займёт пару минут...
  python -m venv --clear "%VENV%" || goto fail
  "%PY%" -m pip install --quiet --disable-pip-version-check -r requirements.txt || goto fail
)
"%PY%" manage.py setup || goto fail
"%PY%" manage.py run
goto end
:fail
echo.
echo Запуск не удался, причина указана выше. Нужен Python 3.12 или новее: https://www.python.org
:end
pause
