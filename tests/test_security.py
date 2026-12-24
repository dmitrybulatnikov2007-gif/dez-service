"""Аутентификация, сессии, роли, CSRF, XSS, SQL-инъекции, журнал аудита, криптография."""
import base64
import os
import re

import pytest
from conftest import PASSWORD, order_data, text

from app import create_app
from app.crypto import CryptoBox, DecryptionError, hash_password, verify_password
from app.security import safe_next, verify_audit_chain


def actions(sql) -> list[str]:
    return [row[0] for row in sql("SELECT action FROM audit_logs ORDER BY id")]


# --- криптография ---
def make_key():
    return base64.b64encode(os.urandom(32)).decode()


def test_aes_gcm_detects_tampering_and_wrong_context():
    crypto = CryptoBox(f"k1:{make_key()}", make_key())
    token = crypto.encrypt("ул. Тихая, 7", "orders:address:1")
    assert crypto.decrypt(token, "orders:address:1") == "ул. Тихая, 7"
    assert token != crypto.encrypt("ул. Тихая, 7", "orders:address:1")
    raw = bytearray(base64.b64decode(token[3:]))
    raw[-1] ^= 1
    for bad, aad in ((token, "orders:address:2"), ("k9" + token[2:], "orders:address:1"),
                     ("k1." + base64.b64encode(raw).decode(), "orders:address:1"), ("k1.???", "orders:address:1")):
        with pytest.raises(DecryptionError):
            crypto.decrypt(bad, aad)


def test_key_rotation_reads_old_data():
    old, new, mac = make_key(), make_key(), make_key()
    token = CryptoBox(f"k1:{old}", mac).encrypt("секрет", "x")
    both = CryptoBox(f"k2:{new},k1:{old}", mac)
    assert both.decrypt(token, "x") == "секрет" and both.encrypt("секрет", "x").startswith("k2.")


def test_passwords_are_salted_bcrypt(app, sql):
    hashes = [row[0] for row in sql("SELECT password_hash FROM users")]
    assert all(h.startswith("$2b$") for h in hashes) and len(set(hashes)) == len(hashes)
    with app.app_context():
        long = "д1" * 60
        assert verify_password(long, hash_password(long))
        assert not verify_password(long[:-1] + "2", hash_password(long))  # хвост длинного пароля учитывается
        assert not verify_password("!", "!") and not verify_password("x", None)


def test_production_settings():
    config = create_app().config
    assert config["BCRYPT_ROUNDS"] >= 12 and not config["DEBUG"]
    assert config["SESSION_COOKIE_HTTPONLY"] and config["SESSION_COOKIE_SAMESITE"] == "Lax"


# --- вход и сессии ---
def test_cookie_flags(app, guest):
    app.config["SESSION_COOKIE_SECURE"] = True
    cookie = guest.get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" in cookie


def test_lockout_after_five_failures(guest, sql):
    for _ in range(5):
        assert guest.post("/login", {"email": "anna@test.example", "password": "bad"}).status_code == 401
    assert guest.post("/login", {"email": "anna@test.example", "password": PASSWORD}).status_code == 401
    assert "ACCOUNT_LOCKED" in actions(sql) and "LOGIN_BLOCKED" in actions(sql)


def test_same_answer_for_unknown_email_and_wrong_password(guest):
    def message(email):
        return re.search(r'flash-error" role="status">([^<]+)',
                         text(guest.post("/login", {"email": email, "password": "bad"}))).group(1)
    assert message("anna@test.example") == message("nobody@test.example")


def test_register_does_not_reveal_existing_email(guest, sql):
    form = {"name": "Клон", "password": PASSWORD, "confirm": PASSWORD, "consent": "y"}
    a = text(guest.post("/register", {**form, "email": "anna@test.example"}))
    b = text(guest.post("/register", {**form, "email": "fresh@test.example"}))
    flash = r'flash-success" role="status">([^<]+)'
    assert re.search(flash, a).group(1) == re.search(flash, b).group(1)
    assert sql("SELECT count(*) FROM users")[0][0] == 6


@pytest.mark.parametrize("password", ["short1", "onlyletters", "1234567890123", "Password2026"])
def test_weak_passwords(guest, password):
    assert "Создать аккаунт" in text(guest.post("/register", {
        "name": "Вера", "email": "v@test.example", "password": password, "confirm": password, "consent": "y"}))


def test_ip_rate_limit(app, guest):
    app.config["LIMIT_LOGIN"] = (3, 600)
    codes = [guest.post("/login", {"email": f"u{i}@test.example", "password": "x"}).status_code for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]


def test_track_code_bruteforce_is_limited(app, anon_order, guest):
    stranger = type(guest)(app)
    codes = [stranger.post("/track", {"number": anon_order["number"], "code": f"AAAA-BBBB-CC{i:02d}"}).status_code
             for i in range(12)]
    assert codes[:10] == [404] * 10 and codes[10:] == [429, 429]


def test_stolen_cookie_dies_after_logout(app, login, sql):
    anna = login("anna")
    stolen = anna.http.get_cookie("ds_session").value
    thief = app.test_client()
    thief.set_cookie("ds_session", stolen)
    assert thief.get("/cabinet").status_code == 200
    anna.post("/logout")
    thief.set_cookie("ds_session", stolen)
    assert thief.get("/cabinet").status_code == 302
    token = sql("SELECT token_hash FROM user_sessions")[0][0]
    assert re.fullmatch(r"[0-9a-f]{64}", token) and token not in stolen


def test_new_session_on_login_and_idle_timeout(guest, sql):
    guest.get("/login")
    before = guest.http.get_cookie("ds_session").value
    guest.post("/login", {"email": "anna@test.example", "password": PASSWORD})
    assert guest.http.get_cookie("ds_session").value != before
    sql("UPDATE user_sessions SET last_seen_at = now() - interval '31 minutes'")
    assert guest.get("/cabinet").status_code == 302


def test_forged_cookie(guest):
    guest.http.set_cookie("ds_session", "eyJ0b2tlbiI6ImEifQ.aaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbb")
    assert guest.get("/cabinet").status_code == 302


# --- роли ---
MATRIX = [
    ("/cabinet", {"client"}), ("/orders/new", {"client"}), ("/staff", {"employee"}),
    ("/admin", {"admin"}), ("/admin/users", {"admin"}), ("/admin/orders", {"admin"}),
    ("/admin/audit", {"admin"}), ("/admin/addresses", {"admin"}), ("/admin/pests", {"admin"}),
    ("/admin/export/orders.csv", {"admin"}), ("/cabinet/profile", {"client", "employee", "admin"}),
]


def test_access_matrix(guest, login, sql):
    people = {"client": login("anna"), "employee": login("master"), "admin": login("admin")}
    for url, allowed in MATRIX:
        assert guest.get(url).status_code == 302, url
        for role, browser in people.items():
            assert browser.get(url).status_code == (200 if role in allowed else 403), (url, role)
    assert "ACCESS_DENIED" in actions(sql)


def test_every_private_route_is_protected(app, guest):
    """Новый маршрут без проверки роли сразу уронит этот тест."""
    guest.get("/")
    for rule in app.url_map.iter_rules():
        if not rule.endpoint.startswith(("admin.", "staff.", "cabinet.")):
            continue
        url = str(rule)
        for argument, value in (("<uid>", "x"), ("<int:user_id>", "1"), ("<int:pest_id>", "1")):
            url = url.replace(argument, value)
        url = re.sub(r"<any\((\w+)[^>]*>", r"\1", url)
        call = guest.http.get(url) if "GET" in rule.methods else guest.http.post(url, data={"csrf_token": guest.token})
        assert call.status_code == 302 and "/login" in call.headers["Location"], url


def test_role_change_applies_immediately(login):
    anna, admin = login("anna"), login("admin")
    admin.post("/admin/users/4/role", {"role": "employee"})
    assert anna.get("/cabinet").status_code == 302
    assert login("anna").get("/staff").status_code == 200
    assert "менять нельзя" in text(admin.post("/admin/users/1/block"))
    assert "Неизвестная роль" in text(admin.post("/admin/users/5/role", {"role": "root"}))


# --- веб-атаки ---
def test_csrf_is_required_for_every_post(app, login, sql):
    admin = login("admin")
    count = 0
    for rule in app.url_map.iter_rules():
        if "POST" not in rule.methods:
            continue
        url = str(rule)
        for argument, value in (("<uid>", "x"), ("<int:user_id>", "4"), ("<int:pest_id>", "1")):
            url = url.replace(argument, value)
        url = re.sub(r"<any\((\w+)[^>]*>", r"\1", url)
        assert admin.http.post(url, data={"role": "admin"}).status_code == 400, url
        count += 1
    assert count > 20 and actions(sql).count("CSRF_REJECTED") == count
    assert sql("SELECT role FROM users WHERE id = 4") == [("client",)]


XSS = "<script>alert(1)</script>"


def test_xss_is_escaped(guest, login, sql):
    guest.post("/call", order_data(street=XSS, comment=XSS, contact=XSS))
    uid = sql("SELECT uid FROM orders")[0][0]
    master = login("master")
    master.post(f"/staff/orders/{uid}/take")
    page = text(master.post(f"/staff/orders/{uid}/address", {"reason": "visit"}))
    assert XSS not in page and "&lt;script&gt;" in page
    assert XSS not in text(guest.get("/pests", query_string={"q": XSS}))
    anna = login("anna")
    anna.post("/cabinet/profile", {"name": XSS, "phone": ""})
    assert XSS not in text(login("admin").get("/admin/users"))


def test_sql_injection(guest, sql):
    for payload in ("' OR '1'='1", "anna@test.example'--", "'; DROP TABLE users;--"):
        assert guest.post("/login", {"email": payload, "password": payload}).status_code == 401
        assert guest.get("/pests", query_string={"q": payload}).status_code == 200
        assert guest.post("/track", {"number": payload[:20], "code": payload[:30]}).status_code == 404
    assert "никого не нашли" in text(guest.get("/pests?q=%25"))  # % ищется как символ, а не шаблон
    assert sql("SELECT count(*) FROM users")[0][0] == 5


@pytest.mark.parametrize("target", ["//evil.example", "https://evil.example", "/\\evil.example",
                                    "javascript:alert(1)", "/\t/evil.example", "", None])
def test_open_redirect_is_blocked(target):
    assert safe_next(target) is None


def test_next_redirect(guest):
    data = {"email": "anna@test.example", "password": PASSWORD}
    assert guest.post("/login?next=/cabinet/profile", data, follow=False).headers["Location"] == "/cabinet/profile"
    guest.post("/logout")
    assert guest.post("/login?next=//evil.example", data, follow=False).headers["Location"] == "/cabinet"


def test_security_headers(guest):
    page = guest.get("/call")
    h = page.headers
    assert "script-src 'self'" in h["Content-Security-Policy"] and "unsafe" not in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
    assert h["Cache-Control"] == "no-store" and h["Referrer-Policy"] == "same-origin"
    # Встроенный код CSP всё равно не выполнит, поэтому в шаблонах его быть не должно
    assert not re.search(r"<script(?![^>]*src=)|\sstyle=|\son\w+=", text(page))


def test_errors_hide_details(guest, app, monkeypatch):
    assert guest.get("/нет-такой").status_code == 404
    monkeypatch.setattr("app.views.public.render_template", lambda *a, **k: 1 / 0)
    page = guest.get("/")
    assert page.status_code == 500 and "Traceback" not in text(page) and "ZeroDivision" not in text(page)


# --- целостность ---
def test_audit_chain_detects_tampering(app, login, sql):
    login("anna")
    login("boris")
    with app.app_context():
        assert verify_audit_chain()[0]
        sql("UPDATE audit_logs SET user_id = 5 WHERE id = 1")
        assert verify_audit_chain() == (False, 0, 1)
        sql("UPDATE audit_logs SET user_id = 4 WHERE id = 1")
        assert verify_audit_chain()[0]
        sql("DELETE FROM audit_logs WHERE id = 1")
        assert not verify_audit_chain()[0]
    assert "Цепочка нарушена" in text(login("admin").post("/admin/audit/verify"))


def test_forged_warranty_is_detected(anon_order, finish, guest, sql):
    finish(anon_order["uid"])
    page = text(guest.get(f"/orders/{anon_order['uid']}/warranty"))
    code = re.search(r"Проверочный код</span><b>([A-Z2-7-]+)<", page).group(1)
    number = sql("SELECT number FROM warranty_cards")[0][0]
    sql("UPDATE warranty_cards SET valid_until = valid_until + 3650")
    assert "недействительна" in text(guest.post("/warranty/check", {"number": number, "code": code}))
    assert "недействительна" in text(guest.post(f"/orders/{anon_order['uid']}/claim", order_data(pests=["1"])))
