"""Аспект ИБ из темы: конфиденциальность адресов."""
from collections import Counter
from datetime import timedelta

import psycopg2
import pytest
from conftest import SECRET, order_data, text
from dotenv import dotenv_values

import dbtools
from app import domain as d, export, services
from app.models import Order, User, db

LEAKS = ["Секретная", "13к2", "+79995554433", "Ромашка", "вход со двора"]


def assert_no_leak(page: str):
    assert [x for x in LEAKS if x in page] == []


def take(browser, uid):
    browser.post(f"/staff/orders/{uid}/take")


# --- хранение ---
def test_database_dump_has_no_plaintext(anon_order, finish, sql, login):
    finish(anon_order["uid"])
    login("anna").post("/orders/new", order_data())
    dump = ""
    for (table,) in sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"):
        dump += "\n".join(str(row) for row in sql(f"SELECT t::text FROM {table} t"))
    assert "orders" and len(dump) > 1000
    assert_no_leak(dump)
    assert anon_order["code"].replace("-", "") not in dump and "anna@test.example" not in dump


def test_same_address_gives_different_ciphertext_and_fingerprint(app, guest, sql):
    guest.post("/call", order_data())
    guest.post("/call", order_data())
    a, b = sql("SELECT address_enc, address_fp FROM orders ORDER BY id")
    assert a[0] != b[0] and a[1] != b[1]


def test_ciphertext_cannot_be_moved_to_another_order(app, guest, sql, login):
    """Подмена шифртекста в базе между заявками обнаруживается, адрес не раскрывается."""
    anna = login("anna")
    anna.post("/orders/new", order_data())
    login("boris").post("/orders/new", order_data(street="Чужая"))
    sql("UPDATE orders SET address_enc = (SELECT address_enc FROM orders WHERE id = 2) WHERE id = 1")
    uid = sql("SELECT uid FROM orders WHERE id = 1")[0][0]
    response = anna.post(f"/orders/{uid}/address")
    assert response.status_code == 500 and "Чужая" not in text(response)
    assert sql("SELECT count(*) FROM audit_logs WHERE action = 'DECRYPT_FAILED'")[0][0] == 1


# --- анонимность ---
def test_anonymous_call_is_not_linked_to_account_or_ip(login, sql):
    anna = login("anna")
    anna.post("/call", order_data())
    assert sql("SELECT is_anonymous, client_id FROM orders") == [(True, None)]
    assert sql("SELECT user_id, ip_hash FROM audit_logs WHERE action = 'ORDER_CREATED'") == [(None, None)]
    assert "Заявок пока нет" in text(anna.get("/cabinet"))


def test_database_forbids_deanonymisation(anon_order, sql):
    with pytest.raises(psycopg2.errors.CheckViolation):
        sql("UPDATE orders SET client_id = 4")


def test_ip_is_never_stored(anon_order, login, sql):
    login("anna")
    stored = sql("SELECT ip_hash FROM audit_logs WHERE ip_hash IS NOT NULL UNION SELECT ip_hash FROM user_sessions")
    assert stored and all("127.0.0.1" not in row[0] for row in stored)


# --- кто видит адрес ---
def test_admin_never_sees_address(anon_order, finish, login):
    login("master").post(f"/staff/orders/{anon_order['uid']}/take")
    admin = login("admin")
    for url in ["/admin", "/admin/orders?status=assigned", "/admin/audit", "/admin/addresses",
                "/admin/export/orders.csv"]:
        assert_no_leak(text(admin.get(url)))
    for url in [f"/staff/orders/{anon_order['uid']}/address", f"/orders/{anon_order['uid']}/address"]:
        response = admin.post(url, {"reason": "visit"})
        assert response.status_code in (403, 404)
        assert_no_leak(text(response))


def test_specialist_sees_address_only_after_logged_request(anon_order, login, guest):
    uid, master = anon_order["uid"], login("master")
    assert_no_leak(text(master.get("/staff")))
    assert_no_leak(text(master.get(f"/staff/orders/{uid}")))
    denied = master.post(f"/staff/orders/{uid}/address", {"reason": "visit"})
    assert denied.status_code == 403
    assert_no_leak(text(denied))

    take(master, uid)
    assert_no_leak(text(master.get(f"/staff/orders/{uid}")))
    assert master.post(f"/staff/orders/{uid}/address", {"reason": "любопытство"}).status_code == 403
    page = text(master.post(f"/staff/orders/{uid}/address", {"reason": "route"}))
    assert all(x in page for x in LEAKS)

    # Клиент видит обращение, остальные специалисты заявку не видят
    assert "Планирование маршрута" in text(guest.get(f"/orders/{uid}"))
    other = login("other")
    assert other.get(f"/staff/orders/{uid}").status_code == 404
    assert other.post(f"/staff/orders/{uid}/address", {"reason": "visit"}).status_code == 404


def test_address_is_closed_until_day_before_visit(guest, login, sql):
    guest.post("/call", order_data(visit_date=(d.local_today() + timedelta(days=5)).isoformat()))
    uid = sql("SELECT uid FROM orders")[0][0]
    master = login("master")
    take(master, uid)
    response = master.post(f"/staff/orders/{uid}/address", {"reason": "visit"})
    assert response.status_code == 403 and "за сутки до визита" in text(response)
    assert_no_leak(text(response))


def test_access_ends_when_order_is_done(anon_order, finish):
    master = finish(anon_order["uid"])
    response = master.post(f"/staff/orders/{anon_order['uid']}/address", {"reason": "visit"})
    assert response.status_code == 403
    assert_no_leak(text(response))


def test_daily_reveal_limit(app, anon_order, login, sql):
    app.config["ADDRESS_REVEAL_DAILY_LIMIT"] = 0
    master = login("master")
    take(master, anon_order["uid"])
    response = master.post(f"/staff/orders/{anon_order['uid']}/address", {"reason": "visit"})
    assert response.status_code == 403 and "лимит" in text(response)
    assert sql("SELECT severity FROM audit_logs WHERE action = 'ADDRESS_LIMIT'") == [("critical",)]


def test_foreign_orders_are_invisible(anon_order, login, app, guest, sql):
    anna, boris = login("anna"), login("boris")
    anna.post("/orders/new", order_data())
    uid = sql("SELECT uid FROM orders WHERE NOT is_anonymous")[0][0]
    assert anna.get(f"/orders/{uid}").status_code == 200
    stranger = type(guest)(app)
    for who in (boris, guest, stranger):
        for method, path in (("get", ""), ("post", "/address"), ("post", "/cancel"), ("get", "/warranty")):
            assert getattr(who, method)(f"/orders/{uid}{path}").status_code == 404
    assert stranger.get(f"/orders/{anon_order['uid']}").status_code == 404
    assert sql("SELECT status FROM orders WHERE uid = %s", uid) == [("new",)]


def test_own_address_is_hidden_until_asked(anon_order, guest):
    assert_no_leak(text(guest.get(f"/orders/{anon_order['uid']}")))
    assert SECRET["street"] in text(guest.post(f"/orders/{anon_order['uid']}/address"))


def test_warranty_card_has_no_address(anon_order, finish, guest):
    finish(anon_order["uid"])
    assert_no_leak(text(guest.get(f"/orders/{anon_order['uid']}/warranty")))


# --- стирание ---
def test_client_erases_address_and_keeps_warranty(anon_order, finish, guest, sql):
    finish(anon_order["uid"])
    assert "Гарантия продолжает действовать" in text(guest.post(f"/orders/{anon_order['uid']}/erase"))
    assert sql("SELECT address_enc, contact_enc, comment_enc FROM orders") == [(None, None, None)]
    page = text(guest.post(f"/orders/{anon_order['uid']}/claim", order_data(pests=["1"])))
    assert "Сохраните номер и код" in page


def test_retention_purge(app, anon_order, finish, sql):
    finish(anon_order["uid"])
    with app.app_context():
        assert services.purge_expired() == 0
        sql("UPDATE orders SET completed_at = now() - interval '31 days'")
        assert services.purge_expired() == 1
        assert sql("SELECT address_enc, address_fp IS NOT NULL FROM orders") == [(None, True)]
        old = d.local_today() - timedelta(days=500)
        sql("UPDATE warranty_cards SET issued_on = %s, valid_until = %s", old, old)
        services.purge_expired()
        assert sql("SELECT address_fp FROM orders") == [(None,)]


# --- права СУБД ---
@pytest.mark.parametrize("query", [
    "UPDATE audit_logs SET details = ''", "DELETE FROM audit_logs", "DELETE FROM address_access_log",
    "UPDATE address_access_log SET reason = 'x'", "DELETE FROM orders", "DELETE FROM warranty_cards",
    "TRUNCATE audit_logs", "DROP TABLE orders", "CREATE TABLE x (id int)",
])
def test_application_role_is_restricted(app, database, query):
    env = dotenv_values(dbtools.ENV)
    conn = psycopg2.connect(host=env["DB_HOST"], port=env["DB_PORT"], dbname=database,
                            user=env["DB_USER"], password=env["DB_PASSWORD"])
    try:
        with conn.cursor() as cur, pytest.raises(psycopg2.errors.InsufficientPrivilege):
            cur.execute(query)
    finally:
        conn.close()


# --- выгрузка ---
def test_export_is_k_anonymous(app, sql):
    import random

    import seed
    with app.app_context():
        pests = db.session.scalars(db.select(seed.Pest)).all()
        masters = db.session.scalars(db.select(User).where(User.role == "employee")).all()
        clients = db.session.scalars(db.select(User).where(User.role == "client")).all()
        original, seed.ORDERS = seed.ORDERS, 900
        try:
            seed.seed_orders(random.Random(1), pests, masters, clients)
        finally:
            seed.ORDERS = original
        db.session.commit()
        rows = export.orders_mart()
        groups = Counter((r["month"], r["district"], r["object_type"], r["pest"]) for r in rows)
        assert rows and min(groups.values()) >= export.K
        header = export.to_csv(rows).splitlines()[0]
        assert not {"address", "number", "uid", "id", "client"} & set(header.strip("\ufeff").split(","))
        numbers = db.session.scalars(db.select(Order.number).limit(50)).all()
        assert not any(n in export.to_csv(rows) for n in numbers)
