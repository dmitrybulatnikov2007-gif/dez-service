"""Регистрация, вход, выход."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from .. import domain as d
from ..crypto import email_index, hash_password
from ..forms import LoginForm, RegisterForm
from ..models import User, db
from ..security import audit, authenticate, rate_limited, safe_next, start_session

bp = Blueprint("auth", __name__)

HOME = {d.ROLE_CLIENT: "cabinet.index", d.ROLE_EMPLOYEE: "staff.queue", d.ROLE_ADMIN: "admin.index"}


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for(HOME[g.user.role]))
    form = RegisterForm()
    if form.validate_on_submit():
        if rate_limited("register"):
            abort(429)
        user = User(
            email=form.email.data.lower(), email_bidx=email_index(form.email.data),
            name=form.name.data, phone=form.phone.data,
            password_hash=hash_password(form.password.data), role=d.ROLE_CLIENT,
        )
        db.session.add(user)
        try:
            db.session.commit()
            audit("REGISTER", "Новый клиент", user_id=user.id)
        except IntegrityError:
            db.session.rollback()
            audit("REGISTER_DUPLICATE", "Повторная регистрация email", "warning")
        # Одинаковый ответ не выдаёт, есть ли такой клиент у службы дезинфекции
        flash("Готово. Если этот email ещё не использовался, аккаунт создан: войдите.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for(HOME[g.user.role]))
    form = LoginForm()
    if form.validate_on_submit():
        if rate_limited("login"):
            abort(429)
        user = authenticate(form.email.data, form.password.data)
        if user:
            target = safe_next(request.args.get("next")) or url_for(HOME[user.role])
            start_session(user)
            return redirect(target)
        flash("Неверный email или пароль. После пяти ошибок вход закрывается на 15 минут.", "error")
        return render_template("login.html", form=form), 401
    return render_template("login.html", form=form)


@bp.post("/logout")
def logout():
    if g.user_session:
        g.user_session.revoked_at = d.utcnow()
        audit("LOGOUT", "Выход")
    session.clear()
    return redirect(url_for("public.index"))
