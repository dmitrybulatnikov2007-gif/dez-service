"""Фабрика приложения «Тихий дом»: защищённая ИС службы дезинфекции."""
import logging

from flask import Flask, g, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from . import domain as d
from .config import load_config
from .crypto import CryptoBox, DecryptionError, group_code, hash_password, mask_email, mask_phone
from .models import db
from .security import audit, load_session

csrf = CSRFProtect()

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(load_config())
    app.config.update(overrides or {})

    app.extensions["cryptobox"] = CryptoBox(app.config["ENCRYPTION_KEYS"], app.config["HMAC_KEY"])
    with app.app_context():
        app.extensions["dummy_hash"] = hash_password("несуществующий пользователь")
    db.init_app(app)

    # Порядок важен: пользователь должен быть известен до проверки CSRF, чтобы попасть в журнал
    app.before_request(load_session)
    csrf.init_app(app)

    from .views import admin, auth, cabinet, orders, public, staff

    for module in (public, auth, orders, cabinet, staff, admin):
        app.register_blueprint(module.bp)

    _register_templates(app)
    _register_errors(app)

    @app.after_request
    def security_headers(response):
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.is_secure:
            h["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            h["Cache-Control"] = "no-store"  # страницы с адресами не оседают в кэше браузера
        return response

    return app


def _register_templates(app: Flask):
    def local_dt(value, fmt="%d.%m.%Y %H:%M"):
        return value.astimezone(d.LOCAL_TZ).strftime(fmt) if value else "—"

    def rub(value):
        return f"{value:,.0f}".replace(",", "\u00a0") + "\u00a0₽"

    app.jinja_env.filters.update(
        dt=local_dt, rub=rub, day=lambda v: v.strftime("%d.%m.%Y") if v else "—",
        mask_email=mask_email, mask_phone=mask_phone, group_code=group_code,
    )
    app.jinja_env.globals.update(domain=d)
    app.context_processor(lambda: {"user": g.get("user")})


def _register_errors(app: Flask):
    pages = {
        400: ("Запрос отклонён", "Данные запроса некорректны. Вернитесь назад и попробуйте снова."),
        403: ("Нет доступа", "У вашей роли нет прав на это действие. Попытка записана в журнал безопасности."),
        404: ("Страница не найдена", "Такой страницы нет, либо она вам недоступна."),
        405: ("Действие недоступно", "Этот адрес не поддерживает такой запрос."),
        413: ("Слишком большой запрос", "Сократите текст и отправьте форму ещё раз."),
        429: ("Слишком много попыток", "Подождите 15 минут и попробуйте снова."),
        500: ("Ошибка сервера", "Мы уже записали сбой. Попробуйте повторить действие позже."),
    }

    def page(code):
        title, message = pages[code]
        return render_template("error.html", code=code, title=title, message=message), code

    for code in pages:
        if code != 500:
            app.register_error_handler(code, lambda _e, c=code: page(c))

    @app.errorhandler(CSRFError)
    def csrf_failed(_error):
        audit("CSRF_REJECTED", f"{request.method} {request.url_rule}", "warning")
        return page(400)

    @app.errorhandler(DecryptionError)
    def tampered(_error):
        db.session.rollback()
        audit("DECRYPT_FAILED", f"{request.url_rule}: шифртекст повреждён или подменён", "critical")
        return page(500)

    @app.errorhandler(500)
    def crashed(_error):
        db.session.rollback()
        return page(500)

    logging.getLogger("werkzeug").setLevel(logging.WARNING)
