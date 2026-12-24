"""Управление проектом.

    python manage.py setup         ключи, база, таблицы, тестовые данные (повторный запуск безопасен)
    python manage.py run           запустить сайт
    python manage.py stop          остановить портативный PostgreSQL
    python manage.py purge         стереть адреса с истёкшим сроком хранения
    python manage.py export        витрины CSV для Yandex DataLens в папку export
    python manage.py verify-audit  проверить целостность журнала безопасности
    python manage.py rotate-keys   выпустить новый ключ и перешифровать данные
"""
import base64
import os
import secrets
import sys
import threading
import webbrowser

from dotenv import dotenv_values, set_key

import dbtools

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def write_env():
    if not dbtools.ENV.exists():
        text = (dbtools.BASE / ".env.example").read_text(encoding="utf-8")
        for name, value in {
            "FLASK_SECRET_KEY": secrets.token_urlsafe(48), "ENCRYPTION_KEYS": f"k1:{_key()}",
            "HMAC_KEY": _key(), "DB_PASSWORD": secrets.token_urlsafe(24),
        }.items():
            text = text.replace(f"\n{name}=\n", f"\n{name}={value}\n")
        dbtools.ENV.write_text(text, encoding="utf-8")
        print("Создан .env со случайными ключами")
    if not dbtools.ENV_ADMIN.exists():
        dbtools.ENV_ADMIN.write_text(
            "# Администратор СУБД. Сайт этот файл не читает.\n"
            f"DB_ADMIN_USER=postgres\nDB_ADMIN_PASSWORD={secrets.token_urlsafe(24)}\n", encoding="utf-8")


def make_app():
    from app import create_app

    dbtools.ensure_started()
    return create_app()


def setup():
    write_env()
    print("Запускаю PostgreSQL...")
    dbtools.ensure_started()
    name = dotenv_values(dbtools.ENV)["DB_NAME"]
    dbtools.create_database(name)
    dbtools.create_schema(name)
    app = make_app()
    with app.app_context():
        from sqlalchemy import func, select

        import seed
        from app.models import Pest, db

        if db.session.scalar(select(func.count(Pest.id))):
            print("База уже заполнена")
        else:
            print("Заполняю базу тестовыми данными...")
            seed.run()
            print(f"Готово: {seed.ORDERS} заявок. Логины и пароли: {seed.DEMO_FILE.name}")


def run():
    from waitress import serve

    port = int(os.environ.get("APP_PORT") or dotenv_values(dbtools.ENV).get("APP_PORT") or 5000)
    # Windows молча пускает на один порт два сервера, поэтому занятость проверяется заранее
    if not dbtools._port_free(port):
        print(f"Порт {port} занят. Скорее всего, сайт уже запущен в другом окне: http://127.0.0.1:{port}\n"
              "Закройте то окно или укажите другой APP_PORT в файле .env")
        sys.exit(1)
    app = make_app()
    with app.app_context():
        from app.services import purge_expired

        purge_expired()
    url = f"http://127.0.0.1:{port}"
    print(f"Сайт работает: {url}\nДля остановки нажмите Ctrl+C")
    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    try:
        serve(app, host="127.0.0.1", port=port, threads=8, ident=None)
    finally:
        if dotenv_values(dbtools.ENV).get("USE_LOCAL_PG", "1") == "1":
            dbtools.stop_local()


def purge():
    with make_app().app_context():
        from app.services import purge_expired

        print(f"Стёрто адресов: {purge_expired()}")


def export():
    with make_app().app_context():
        from app.export import MARTS, to_csv

        folder = dbtools.BASE / "export"
        folder.mkdir(exist_ok=True)
        for name, mart in MARTS.items():
            rows = mart()
            (folder / f"mart_{name}.csv").write_text(to_csv(rows), encoding="utf-8", newline="")
            print(f"export/mart_{name}.csv: строк {len(rows)}")


def verify_audit():
    with make_app().app_context():
        from app.security import verify_audit_chain

        intact, checked, broken = verify_audit_chain()
        print(f"Журнал цел, записей: {checked}" if intact else f"Цепочка нарушена на записи #{broken}")
        sys.exit(0 if intact else 1)


def rotate_keys():
    """Новый ключ становится активным. Старый удаляется только после перешифрования всех полей."""
    dbtools.ensure_started()
    old = dotenv_values(dbtools.ENV)["ENCRYPTION_KEYS"]
    active = old.split(":", 1)[0]
    fresh = f"k{int(active[1:]) + 1}"
    combined = f"{fresh}:{_key()},{old}"
    set_key(dbtools.ENV, "ENCRYPTION_KEYS", combined, quote_mode="never")
    os.environ["ENCRYPTION_KEYS"] = combined
    with make_app().app_context():
        from sqlalchemy import select

        from app.models import Order, User, db

        count = 0
        for model, fields in ((User, ("email", "name", "phone")), (Order, ("_address", "contact", "comment"))):
            for row in db.session.scalars(select(model).with_for_update()):
                for field in fields:
                    value = getattr(row, field)
                    if value is not None:
                        setattr(row, field, value)
                        count += 1
        db.session.commit()
    set_key(dbtools.ENV, "ENCRYPTION_KEYS", combined.split(",")[0], quote_mode="never")
    print(f"Активен ключ {fresh}, перешифровано полей: {count}. Перезапустите сайт.")


COMMANDS = {
    "setup": setup, "run": run, "stop": dbtools.stop_local, "purge": purge, "export": export,
    "verify-audit": verify_audit, "rotate-keys": rotate_keys,
}

if __name__ == "__main__":
    command = COMMANDS.get(sys.argv[1]) if len(sys.argv) > 1 else None
    if command is None:
        print(__doc__)
        sys.exit(2)
    command()
