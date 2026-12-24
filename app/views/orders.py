"""Вызов специалиста, отслеживание заявки, гарантийный талон.

Заявкой управляет либо её владелец-клиент, либо гость, который ввёл номер и код.
"""
import time

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, session, url_for
from sqlalchemy import select

from .. import domain as d, services
from ..forms import CodeForm, OrderForm, VisitForm
from ..models import Order, Pest, db
from ..security import audit, deny, rate_limited, roles_required

bp = Blueprint("orders", __name__)


# --- доступ к заявке ---
def grant_guest(order: Order):
    """Гость видит только заявку, код которой ввёл, и только ограниченное время."""
    session["guest"] = {"uid": order.uid, "until": time.time() + current_app.config["GUEST_ACCESS"].total_seconds()}


def is_guest_of(order: Order) -> bool:
    guest = session.get("guest") or {}
    return order.is_anonymous and guest.get("uid") == order.uid and guest.get("until", 0) > time.time()


def visible_order(uid: str) -> Order:
    order = db.session.scalar(select(Order).where(Order.uid == uid))
    if order is None:
        abort(404)
    if is_guest_of(order) or (g.user and order.client_id == g.user.id):
        return order
    # 404, а не 403: ответ не подтверждает, что такая заявка существует
    deny("Попытка открыть чужую заявку", 404)


def active_pests() -> list[Pest]:
    return db.session.scalars(select(Pest).where(Pest.is_active).order_by(Pest.id)).all()


# --- оформление ---
def _order_page(client):
    form, pests = OrderForm(), active_pests()
    form.pests.choices = [(p.id, p.name) for p in pests]
    if form.validate_on_submit():
        if rate_limited("order"):
            abort(429)
        try:
            order, code = services.create_order(form.data, client)
        except services.BusinessError as error:
            flash(str(error), "error")
        else:
            return _created(order, code)
    elif form.is_submitted():
        flash("Проверьте отмеченные поля.", "error")
    status = 400 if form.is_submitted() else 200
    return render_template("order_form.html", form=form, pests=pests, anonymous=client is None), status


def _created(order: Order, code: str | None):
    if code:
        grant_guest(order)
        session["new_code"] = {"uid": order.uid, "code": code}
    else:
        flash(f"Заявка {order.number} создана.", "success")
    return redirect(url_for("orders.view", uid=order.uid))


@bp.route("/call", methods=["GET", "POST"])
def anonymous_call():
    """Анонимный вызов: аккаунт не нужен, даже у вошедшего клиента связь не сохраняется."""
    return _order_page(None)


@bp.route("/orders/new", methods=["GET", "POST"])
@roles_required(d.ROLE_CLIENT)
def client_call():
    return _order_page(g.user)


@bp.route("/track", methods=["GET", "POST"])
def track():
    form = CodeForm()
    if form.validate_on_submit():
        if rate_limited("track"):
            abort(429)
        order = services.find_by_code(form.number.data, form.code.data)
        if order:
            grant_guest(order)
            return redirect(url_for("orders.view", uid=order.uid))
        audit("TRACK_FAILED", "Неверный номер или код заявки", "warning", anonymous=True)
        flash("Заявка с таким номером и кодом не найдена.", "error")
        return render_template("track.html", form=form), 404
    return render_template("track.html", form=form)


@bp.post("/track/close")
def track_close():
    session.pop("guest", None)
    flash("Заявка закрыта на этом устройстве. Открыть её снова можно по номеру и коду.", "success")
    return redirect(url_for("public.index"))


# --- карточка заявки ---
def _render_order(order: Order, revealed=None):
    code = None
    pending = session.get("new_code")
    if pending and pending["uid"] == order.uid:
        code = session.pop("new_code")["code"]
    return render_template("order.html", order=order, code=code, revealed=revealed,
                           guest=order.is_anonymous, retention=current_app.config["ADDRESS_RETENTION_DAYS"])


@bp.get("/orders/<uid>")
def view(uid):
    return _render_order(visible_order(uid))


@bp.post("/orders/<uid>/address")
def show_address(uid):
    """Владелец смотрит собственный адрес: по умолчанию он скрыт и на его экране."""
    order = visible_order(uid)
    if not order.has_address:
        abort(404)
    return _render_order(order, {"address": order.address, "contact": order.contact, "comment": order.comment})


@bp.post("/orders/<uid>/cancel")
def cancel(uid):
    order = visible_order(uid)
    return _act(order, lambda: services.cancel(order.id, order.is_anonymous), "Заявка отменена, адрес стёрт.")


@bp.post("/orders/<uid>/erase")
def erase(uid):
    order = visible_order(uid)
    return _act(order, lambda: services.erase_by_owner(order.id, order.is_anonymous),
                "Адрес, контакт и комментарий стёрты. Гарантия продолжает действовать.")


def _act(order: Order, action, message: str):
    uid = order.uid
    try:
        action()
        flash(message, "success")
    except services.BusinessError as error:
        db.session.rollback()
        flash(str(error), "error")
    return redirect(url_for("orders.view", uid=uid))


# --- гарантия ---
@bp.get("/orders/<uid>/warranty")
def warranty(uid):
    order = visible_order(uid)
    if order.warranty is None:
        abort(404)
    card = order.warranty
    return render_template("warranty.html", order=order, card=card, lines=services.warranty_lines(card),
                           code=services.warranty_code(card), intact=services.warranty_intact(card))


@bp.route("/orders/<uid>/claim", methods=["GET", "POST"])
def claim(uid):
    order = visible_order(uid)
    if order.warranty is None:
        abort(404)
    lines = [line for line in services.warranty_lines(order.warranty) if line["active"]]
    form = VisitForm()
    form.pests.choices = [(line["pest"].id, line["pest"].name) for line in lines]
    if form.validate_on_submit():
        if rate_limited("order"):
            abort(429)
        try:
            repeat, code = services.claim_warranty(order, form.data, None if order.is_anonymous else g.user)
        except services.BusinessError as error:
            db.session.rollback()
            flash(str(error), "error")
        else:
            return _created(repeat, code)
    elif form.is_submitted():
        flash("Проверьте отмеченные поля.", "error")
    status = 400 if form.is_submitted() else 200
    return render_template("claim.html", order=order, form=form, lines=lines), status
