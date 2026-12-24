"""Подготовка PostgreSQL: портативный сервер, роли, схема, права."""
import os
import shutil
import socket
import subprocess
from importlib.util import find_spec
from pathlib import Path

import psycopg2
from dotenv import dotenv_values, set_key
from psycopg2 import sql

BASE = Path(__file__).resolve().parent
VAR, ENV, ENV_ADMIN = BASE / "var", BASE / ".env", BASE / ".env.admin"
DATA, SETUP_LOG = VAR / "pgdata", VAR / "setup.log"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
EMPTY_DIRS = (
    "pg_commit_ts", "pg_dynshmem", "pg_notify", "pg_replslot", "pg_serial", "pg_snapshots", "pg_stat_tmp",
    "pg_tblspc", "pg_twophase", "pg_logical/mappings", "pg_logical/snapshots", "pg_wal/archive_status",
)

# Приложению нельзя менять и удалять записи журналов, удалять заявки, людей и талоны
INSERT_ONLY = ("audit_logs", "address_access_log")
DELETABLE = ("user_sessions", "rate_limits")


# --- портативный сервер ---
def _program_dir() -> Path:
    """initdb не работает, если путь к его файлам содержит кириллицу. Данных базы это не касается."""
    fallback = (Path.home() / ".dezservice-pg", Path(os.environ.get("ProgramData", "/var/tmp")) / "dezservice-pg")
    return next((p for p in (VAR / "pg", *fallback) if str(p).isascii()), VAR / "pg")


PG = _program_dir()

def _exe(name: str) -> str:
    return str(PG / "bin" / (name + (".exe" if os.name == "nt" else "")))


def _run(*args, check=True) -> int:
    # Вывод идёт в файл: сервер наследует дескрипторы, и чтение из канала зависло бы
    with open(SETUP_LOG, "ab") as log:
        code = subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, creationflags=NO_WINDOW, timeout=180,
        ).returncode
    if check and code:
        raise RuntimeError(f"{Path(args[0]).name} завершился с кодом {code}. Подробности: {SETUP_LOG}")
    return code

def _unpack():
    """Копирует сервер из пакета в короткий путь: в .venv он упирается в лимит 260 символов."""
    if (PG / "bin").exists():
        return
    spec = find_spec("pixeltable_pgserver")
    if spec is None:
        raise RuntimeError("Не установлен pixeltable-pgserver: python -m pip install -r requirements.txt")
    source = Path(spec.origin).parent / "pginstall"
    staging = PG.with_name(PG.name + "_unpack")
    shutil.rmtree(staging, ignore_errors=True)
    for part in ("bin", "lib", "share"):
        shutil.copytree(source / part, staging / part)
    staging.rename(PG)


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def is_running() -> bool:
    return (PG / "bin").exists() and DATA.exists() and _run(_exe("pg_ctl"), "-D", str(DATA), "status", check=False) == 0


def start_local():
    VAR.mkdir(exist_ok=True)
    _unpack()
    admin = dotenv_values(ENV_ADMIN)
    if not (DATA / "PG_VERSION").exists():
        pwfile = VAR / "pw.tmp"
        pwfile.write_text(admin["DB_ADMIN_PASSWORD"], encoding="ascii")
        try:
            _run(_exe("initdb"), "-D", str(DATA), "-U", admin["DB_ADMIN_USER"], "-A", "scram-sha-256",
                 f"--pwfile={pwfile}", "-E", "UTF8", "--locale=C")
        finally:
            pwfile.unlink()
    if is_running():
        return
    # При переносе проекта архиватор или облако теряют пустые папки, без них сервер не стартует
    for name in EMPTY_DIRS:
        (DATA / name).mkdir(parents=True, exist_ok=True)
    port = int(dotenv_values(ENV)["DB_PORT"])
    while not _port_free(port):
        port += 1
    set_key(ENV, "DB_PORT", str(port), quote_mode="never")
    os.environ["DB_PORT"] = str(port)
    _run(_exe("pg_ctl"), "-D", str(DATA), "-l", str(VAR / "postgres.log"),
         "-o", f"-p {port} -c listen_addresses=127.0.0.1", "-w", "-t", "60", "start")


def stop_local():
    if is_running():
        _run(_exe("pg_ctl"), "-D", str(DATA), "-m", "fast", "-w", "-t", "150", "stop")


def ensure_started():
    if dotenv_values(ENV).get("USE_LOCAL_PG", "1") == "1":
        start_local()


# --- роли, база, права ---
def admin_connect(dbname: str):
    env, admin = dotenv_values(ENV), dotenv_values(ENV_ADMIN)
    conn = psycopg2.connect(
        host=env["DB_HOST"], port=env["DB_PORT"], dbname=dbname, connect_timeout=5,
        user=admin["DB_ADMIN_USER"], password=admin["DB_ADMIN_PASSWORD"],
    )
    conn.autocommit = True
    return conn


def admin_url(dbname: str):
    from sqlalchemy.engine import URL

    env, admin = dotenv_values(ENV), dotenv_values(ENV_ADMIN)
    return URL.create("postgresql+psycopg2", admin["DB_ADMIN_USER"], admin["DB_ADMIN_PASSWORD"],
                      env["DB_HOST"], int(env["DB_PORT"]), dbname)


def create_database(dbname: str):
    """Создаёт роль приложения и базу. Владелец таблиц - администратор СУБД, не приложение."""
    env = dotenv_values(ENV)
    role, db = sql.Identifier(env["DB_USER"]), sql.Identifier(dbname)
    conn = admin_connect("postgres")
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (env["DB_USER"],))
            if not cur.fetchone():
                cur.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}").format(
                    role, sql.Literal(env["DB_PASSWORD"])))
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (dbname,))
            if not cur.fetchone():
                cur.execute(sql.SQL("CREATE DATABASE {}").format(db))
                cur.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(db))
                cur.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(db, role))
    finally:
        conn.close()


def create_schema(dbname: str):
    from sqlalchemy import create_engine

    from app.models import db

    engine = create_engine(admin_url(dbname))
    db.metadata.create_all(engine)
    engine.dispose()

    role = sql.Identifier(dotenv_values(ENV)["DB_USER"])
    conn = admin_connect(dbname)
    try:
        with conn.cursor() as cur:
            cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
            cur.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(role))
            cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}").format(role))
            for table in db.metadata.tables:
                rights = "SELECT, INSERT" if table in INSERT_ONLY else "SELECT, INSERT, UPDATE"
                if table in DELETABLE:
                    rights += ", DELETE"
                cur.execute(sql.SQL("GRANT " + rights + " ON {} TO {}").format(sql.Identifier(table), role))
    finally:
        conn.close()
