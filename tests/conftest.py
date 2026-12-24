"""Тесты идут на настоящем PostgreSQL в отдельной базе под той же урезанной ролью, что и сайт."""
import os
import re
import sys
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtools  # noqa: E402
from app import create_app, domain as d  # noqa: E402
from app.crypto import email_index, hash_password  # noqa: E402
from app.models import Order, User, db  # noqa: E402

PASSWORD = "Tikhiy-Dom-2026"
DB_NAME = os.environ.get("TEST_DB", "dez_test")  # run_tests.py даёт каждому файлу свою базу


@pytest.fixture(scope="session")
def database():
    dbtools.ensure_started()
    dbtools.create_database(DB_NAME)
    # Чистая схема на каждый запуск: это быстрее, чем пересоздавать базу целиком
    conn = dbtools.admin_connect(DB_NAME)
    with conn.cursor() as cur:
        cur.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    conn.close()
    dbtools.create_schema(DB_NAME)
    return DB_NAME

@pytest.fixture()
def sql(database):
    """Прямой доступ администратора СУБД: так на базу смотрел бы укравший её злоумышленник."""
    conn = dbtools.admin_connect(database)

    def run(query, *args):
        with conn.cursor() as cur:
            cur.execute(query, args or None)
            return cur.fetchall() if cur.description else None

    yield run
    conn.close()


@pytest.fixture()
def app(database, sql):
    from app.config import load_config

    tables = ", ".join(db.metadata.tables)
    sql(f"TRUNCATE {tables} RESTART IDENTITY CASCADE")
    application = create_app({
        "TESTING": True, "PROPAGATE_EXCEPTIONS": False, "BCRYPT_ROUNDS": 4,
        "SQLALCHEMY_DATABASE_URI": load_config()["SQLALCHEMY_DATABASE_URI"].set(database=database),
    })
    with application.app_context():
        import seed

        seed.seed_catalog()
        for role, name in (("admin", "admin"), ("employee", "master"), ("employee", "other"),
                           ("client", "anna"), ("client", "boris")):
            email = f"{name}@test.example"
            db.session.add(User(email=email, email_bidx=email_index(email), name=name.title(),
                                phone="+79001234567", role=role, password_hash=hash_password(PASSWORD)))
            db.session.flush()
        db.session.commit()
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


class Browser:
    """Клиент, который, как браузер, берёт CSRF-токен со страницы."""

    def __init__(self, app):
        self.http = app.test_client()
        self.token = None

    def get(self, url, **kw):
        response = self.http.get(url, **kw)
        found = re.search(r'name="csrf-token" content="([^"]+)"', response.get_data(as_text=True))
        self.token = found.group(1) if found else self.token
        return response

    def post(self, url, data=None, follow=True, **kw):
        if self.token is None:
            self.get("/")
        response = self.http.post(url, data={"csrf_token": self.token, **(data or {})},
                                  follow_redirects=follow, **kw)
        found = re.search(r'name="csrf-token" content="([^"]+)"', response.get_data(as_text=True))
        self.token = found.group(1) if found else self.token
        return response


@pytest.fixture()
def guest(app):
    return Browser(app)


@pytest.fixture()
def login(app):
    def enter(name, password=PASSWORD) -> Browser:
        browser = Browser(app)
        response = browser.post("/login", {"email": f"{name}@test.example", "password": password})
        assert response.status_code == 200
        return browser

    return enter


SECRET = {"street": "ул. Секретная", "house": "13к2", "flat": "77", "details": "вход со двора",
          "contact": "+79995554433", "comment": "кафе Ромашка"}


def order_data(**changes) -> dict:
    return {"pests": ["1", "5"], "object_type": "cafe", "district": "Центральный", "area": "120",
            "visit_date": (d.local_today() + timedelta(days=1)).isoformat(), "slot": "night",
            "discreet": "y", **SECRET, **changes}


def text(response) -> str:
    return response.get_data(as_text=True)


@pytest.fixture()
def anon_order(app, guest):
    """Анонимный вызов через сайт. Возвращает номер, код и uid."""
    page = text(guest.post("/call", order_data()))
    code = re.search(r"<dt>Код</dt><dd>([A-Z0-9-]+)</dd>", page).group(1)
    with app.app_context():
        order = db.session.scalar(db.select(Order).order_by(Order.id.desc()))
        return {"uid": order.uid, "number": order.number, "code": code, "id": order.id}


@pytest.fixture()
def finish(app, login, sql):
    """Проводит заявку через специалиста до выполнения."""
    def run(uid):
        master = login("master")
        master.post(f"/staff/orders/{uid}/take")
        sql("UPDATE orders SET visit_date = %s WHERE uid = %s", d.local_today(), uid)
        master.post(f"/staff/orders/{uid}/start")
        response = master.post(f"/staff/orders/{uid}/complete")
        assert "Заявка выполнена" in text(response)
        return master

    return run
