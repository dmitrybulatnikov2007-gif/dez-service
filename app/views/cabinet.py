"""Личный кабинет: заявки клиента, профиль, пароль, активные сессии."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, url_for
from sqlalchemy import select

from .. import domain as d
from ..crypto import hash_password, verify_password
from ..forms import PasswordForm, ProfileForm
from ..models import Order, UserSession, db
from ..security import audit, revoke_sessions, roles_required
from . import page_arg

bp = Blueprint("cabinet", __name__, url_prefix="/cabinet")
any_role = roles_required(*d.ROLES)


@bp.get("")
@roles_required(d.ROLE_CLIENT)
def index():
    query = select(Order).where(Order.client_id == g.user.id).order_by(Order.id.desc())
    orders = db.paginate(query, page=page_arg(), per_page=10, error_out=False)
    return render_template("cabinet.html", orders=orders)


def _profile(form=None, password_form=None, status=200):
    sessions = db.session.scalars(
        select(UserSession).where(
            UserSession.user_id == g.user.id, UserSession.revoked_at.is_(None),
            UserSession.expires_at > d.utcnow(),
            UserSession.last_seen_at > d.utcnow() - current_app.config["SESSION_IDLE"],
        ).order_by(UserSession.id.desc())
    ).all()
    return render_template(
        "profile.html", form=form or ProfileForm(formdata=None, name=g.user.name),
        password_form=password_form or PasswordForm(formdata=None), sessions=sessions,
    ), status


@bp.get("/profile")
@any_role
def profile():
    return _profile()


@bp.post("/profile")
@any_role
def save_profile():
    form = ProfileForm()
    if not form.validate_on_submit():
        return _profile(form=form, status=400)
    g.user.name = form.name.data
    if form.phone.data:
        g.user.phone = form.phone.data
    audit("PROFILE_CHANGED", "Обновлены данные профиля")
    flash("Профиль сохранён.", "success")
    return redirect(url_for("cabinet.profile"))


@bp.post("/password")
@any_role
def change_password():
    form = PasswordForm()
    if not form.validate_on_submit():
        return _profile(password_form=form, status=400)
    if not verify_password(form.current.data, g.user.password_hash):
        audit("PASSWORD_CHANGE_FAILED", "Неверный текущий пароль", "warning")
        form.current.errors = ["Текущий пароль введён неверно."]
        return _profile(password_form=form, status=400)
    g.user.password_hash = hash_password(form.password.data)
    revoke_sessions(g.user.id, keep_id=g.user_session.id)
    audit("PASSWORD_CHANGED", "Пароль изменён, остальные сессии закрыты")
    flash("Пароль изменён. На других устройствах выполнен выход.", "success")
    return redirect(url_for("cabinet.profile"))


@bp.post("/sessions/revoke")
@any_role
def revoke_others():
    revoke_sessions(g.user.id, keep_id=g.user_session.id)
    audit("SESSIONS_REVOKED", "Закрыты остальные сессии")
    flash("На других устройствах выполнен выход.", "success")
    return redirect(url_for("cabinet.profile"))
