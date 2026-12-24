"""Функции из темы: анонимный вызов, выбор вредителей, гарантийный талон."""
import re
from datetime import date, timedelta
from decimal import Decimal

import pytest
from conftest import PASSWORD, SECRET, order_data, text

from app import domain as d
from app.models import Order, db


# --- выбор вредителей ---
def test_catalog_filter_and_search(guest):
    assert "Тараканы" in text(guest.get("/pests"))
    rodents = text(guest.get("/pests?category=Грызуны"))
    assert "Крысы и мыши" in rodents and "Тараканы" not in rodents
    assert "Постельные клопы" in text(guest.get("/pests?q=клоп"))
    assert "никого не нашли" in text(guest.get("/pests?q=дракон"))


def test_estimate_matches_saved_price(app, guest):
    guest.get("/call")
    answer = guest.http.post("/api/estimate", headers={"X-CSRFToken": guest.token}, data={
        "pests": ["1", "5"], "object_type": "cafe", "area": "120", "slot": "night"}).get_json()
    # (2200 + 3500) * 1.5 * 2.5 * 1.25, каждая строка округлена до 10 ₽
    assert answer["total"] == 10310 + 16410
    guest.post("/call", order_data())
    with app.app_context():
        assert db.session.scalar(db.select(Order.price)) == answer["total"]


def test_price_from_browser_is_ignored(app, guest):
    guest.post("/call", order_data(price="1", total="1"))
    with app.app_context():
        assert db.session.scalar(db.select(Order.price)) == 26720


def test_area_factor_has_no_jump():
    assert d.area_factor(50) == 1 and d.area_factor(300) == Decimal("2.5")
    assert d.area_factor(301) == Decimal("2.505")


@pytest.mark.parametrize("field,value", [
    ("pests", []), ("pests", ["999"]), ("pests", ["abc"]), ("area", "0"), ("area", "много"),
    ("object_type", "castle"), ("district", "Неизвестный"), ("slot", "never"), ("street", ""),
    ("visit_date", "2020-01-01"), ("visit_date", "не дата"), ("visit_date", "2099-01-01"),
    ("comment", "x" * 501),
])
def test_bad_order_is_rejected(app, guest, field, value):
    assert guest.post("/call", order_data(**{field: value})).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Order.id))) == 0


# --- анонимный вызов ---
def test_anonymous_call_and_tracking(app, anon_order, guest):
    other = type(guest)(app)
    page = other.post("/track", {"number": anon_order["number"], "code": anon_order["code"]})
    assert page.status_code == 200 and anon_order["number"] in text(page)
    # Код принимается без дефисов и в нижнем регистре
    third = type(guest)(app)
    loose = {"number": anon_order["number"][3:].lower(), "code": anon_order["code"].replace("-", "").lower()}
    assert anon_order["number"] in text(third.post("/track", loose))


def test_code_is_shown_once(anon_order, guest):
    assert anon_order["code"] not in text(guest.get(f"/orders/{anon_order['uid']}"))


def test_guest_cancels_and_address_is_erased(anon_order, guest, sql):
    page = text(guest.post(f"/orders/{anon_order['uid']}/cancel"))
    assert "Заявка отменена" in page
    row = sql("SELECT status, address_enc, contact_enc, comment_enc, address_fp FROM orders")[0]
    assert row == ("cancelled", None, None, None, None)


# --- кабинет ---
def test_register_login_and_order(app, guest):
    page = guest.post("/register", {"name": "Вера", "email": "vera@test.example", "phone": "8 (900) 111-22-33",
                                    "password": PASSWORD, "confirm": PASSWORD, "consent": "y"})
    assert "аккаунт создан" in text(page)
    guest.post("/login", {"email": "VERA@test.example", "password": PASSWORD})
    assert "Мои заявки" in text(guest.get("/cabinet"))
    page = text(guest.post("/orders/new", order_data()))
    number = re.search(r"Заявка (DS-\w+) создана", page).group(1)
    assert number in text(guest.get("/cabinet"))


def test_profile_and_password_change(login):
    anna, phone = login("anna"), login("anna")
    assert "Профиль сохранён" in text(anna.post("/cabinet/profile", {"name": "Анна П.", "phone": ""}))
    fresh = "Novyi-Klyuch-77"
    assert "введён неверно" in text(anna.post("/cabinet/password", {
        "current": "wrong", "password": fresh, "confirm": fresh}))
    assert "Пароль изменён" in text(anna.post("/cabinet/password", {
        "current": PASSWORD, "password": fresh, "confirm": fresh}))
    assert anna.get("/cabinet").status_code == 200
    assert phone.get("/cabinet").status_code == 302  # другое устройство разлогинено
    login("anna", fresh)


# --- работа специалиста и гарантия ---
def test_full_cycle_issues_warranty(anon_order, finish, guest):
    finish(anon_order["uid"])
    page = text(guest.get(f"/orders/{anon_order['uid']}/warranty"))
    assert "Гарантийный талон" in page and "Крысы и мыши" in page
    number = re.search(r"GT-\w{8}", page).group()
    code = re.search(r"Проверочный код</span><b>([A-Z2-7-]+)<", page).group(1)
    check = text(guest.post("/warranty/check", {"number": number, "code": code}))
    assert "подлинный" in check and anon_order["number"] not in check
    assert "не найден" in text(guest.post("/warranty/check", {"number": number, "code": "AAAA-BBBB-CCCC"}))


def test_claim_is_free_and_needs_same_address(app, anon_order, finish, guest, sql):
    finish(anon_order["uid"])
    guest.get("/")
    url = f"/orders/{anon_order['uid']}/claim"
    # Другой дом не проходит, а тот же адрес в другой записи проходит
    assert "Адрес не совпадает" in text(guest.post(url, order_data(pests=["1"], house="14")))
    page = text(guest.post(url, order_data(pests=["1"], street="Секретная улица", house="13 К2", flat="кв. 77")))
    assert "Сохраните номер и код" in page and "Бесплатно, по гарантии" in page
    with app.app_context():
        repeat = db.session.scalar(db.select(Order).order_by(Order.id.desc()))
        assert repeat.price == 0 and repeat.warranty_source.order_id == anon_order["id"]
        uid = repeat.uid
    finish(uid)
    assert sql("SELECT count(*) FROM warranty_cards") == [(1,)]  # повторный выезд не продлевает гарантию


def test_second_open_claim_is_rejected(app, anon_order, finish, guest):
    finish(anon_order["uid"])
    url = f"/orders/{anon_order['uid']}/claim"
    code = re.search(r"<dt>Код</dt><dd>([A-Z0-9-]+)", text(guest.post(url, order_data(pests=["1"])))).group(1)
    assert code
    guest.post("/track", {"number": anon_order["number"], "code": anon_order["code"]})
    assert "уже открыта заявка" in text(guest.post(url, order_data(pests=["5"])))


def test_expired_warranty(anon_order, finish, guest, sql):
    finish(anon_order["uid"])
    old = d.local_today() - timedelta(days=500)
    sql("UPDATE warranty_cards SET issued_on = %s, valid_until = %s", old, d.add_months(old, 12))
    assert "Срок гарантии по этому талону закончился" in text(guest.get(f"/orders/{anon_order['uid']}/claim"))


def test_add_months_at_month_end():
    assert d.add_months(date(2026, 8, 31), 6) == date(2027, 2, 28)
    assert d.add_months(date(2026, 12, 24), 12) == date(2027, 12, 24)


def test_two_specialists_cannot_take_one_order(anon_order, login):
    first, second = login("master"), login("other")
    second.get(f"/staff/orders/{anon_order['uid']}")
    assert "Заявка ваша" in text(first.post(f"/staff/orders/{anon_order['uid']}/take"))
    assert second.post(f"/staff/orders/{anon_order['uid']}/take").status_code == 404


def test_release_returns_to_queue(anon_order, login):
    master = login("master")
    master.post(f"/staff/orders/{anon_order['uid']}/take")
    assert "возвращена в очередь" in text(master.post(f"/staff/orders/{anon_order['uid']}/release"))
    assert anon_order["number"] in text(login("other").get("/staff"))


# --- администратор ---
def test_admin_assigns_and_edits_catalog(anon_order, login, guest):
    admin = login("admin")
    assert "назначен специалист" in text(admin.post(f"/admin/orders/{anon_order['uid']}/assign", {"specialist": "2"}))
    assert anon_order["number"] in text(login("master").get("/staff?tab=mine"))
    pest = {"code": "кр", "name": "Кроты", "category": "Грызуны", "description": "Роют ходы", "hazard": "1",
            "method": "Ловушки", "preparation": "Скосить траву", "base_price": "1500", "warranty_months": "3",
            "is_active": "y"}
    assert "Карточка сохранена" in text(admin.post("/admin/pests/new", pest))
    assert "Кроты" in text(guest.get("/pests"))
    assert "должны быть уникальны" in text(admin.post("/admin/pests/new", pest))
    assert admin.post("/admin/pests/new", {**pest, "base_price": "-5"}).status_code == 400


def test_blocking_specialist_returns_his_orders(anon_order, login):
    login("master").post(f"/staff/orders/{anon_order['uid']}/take")
    login("admin").post("/admin/users/2/block")
    assert anon_order["number"] in text(login("other").get("/staff"))


def test_all_pages_open(anon_order, login, finish, guest):
    finish(anon_order["uid"])
    pages = {
        guest: ["/", "/pests", "/pests/1", "/call", "/track", "/warranty/check", "/login", "/register",
                f"/orders/{anon_order['uid']}/claim"],
        login("anna"): ["/cabinet", "/cabinet/profile", "/orders/new"],
        login("master"): ["/staff", "/staff?tab=mine", "/staff?tab=done", f"/staff/orders/{anon_order['uid']}"],
        login("admin"): ["/admin", "/admin/orders?status=done", "/admin/users", "/admin/users?role=client",
                         "/admin/pests", "/admin/pests/1", "/admin/pests/new", "/admin/audit",
                         "/admin/addresses", "/admin/export/orders.csv", "/admin/export/monthly.csv"],
    }
    for browser, urls in pages.items():
        for url in urls:
            assert browser.get(url).status_code == 200, url
    assert SECRET["street"] not in text(guest.get("/"))
