"""Рабочее место специалиста: очередь, выполнение заявок, открытие адреса."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from sqlalchemy import or_, select

from .. import domain as d, services
from ..models import Order, db
from ..security import deny, roles_required
from . import page_arg

bp = Blueprint("staff", __name__, url_prefix="/staff")
employee = roles_required(d.ROLE_EMPLOYEE)


@bp.get("")
@employee
def queue():
    """Свободные заявки и свои. Адресов в списке нет: только район и тип объекта."""
    tab = request.args.get("tab", "free")
    query = select(Order)
    if tab == "mine":
        query = query.where(Order.specialist_id == g.user.id,
                            Order.status.in_([d.ASSIGNED, d.IN_PROGRESS]))
    elif tab == "done":
        query = query.where(Order.specialist_id == g.user.id, Order.status == d.DONE)
    else:
        tab, query = "free", query.where(Order.status == d.NEW)
    district = request.args.get("district", "")
    if district in d.DISTRICTS:
        query = query.where(Order.district == district)
    order_by = (Order.completed_at.desc(),) if tab == "done" else (Order.visit_date, Order.id)
    orders = db.paginate(query.order_by(*order_by), page=page_arg(), per_page=15, error_out=False)
    return render_template("staff_queue.html", orders=orders, tab=tab, district=district)


def work_order(uid: str) -> Order:
    order = db.session.scalar(
        select(Order).where(Order.uid == uid, or_(Order.status == d.NEW, Order.specialist_id == g.user.id))
    )
    if order is None:
        deny("Специалист открыл не назначенную ему заявку", 404)
    return order


def _page(order: Order, revealed=None):
    return render_template("staff_order.html", order=order, revealed=revealed,
                           blocked=services.reveal_block_reason(order, g.user))


@bp.get("/orders/<uid>")
@employee
def order(uid):
    return _page(work_order(uid))


@bp.post("/orders/<uid>/address")
@employee
def address(uid):
    item = work_order(uid)
    try:
        revealed = services.reveal_address(item, g.user, request.form.get("reason", ""))
    except services.BusinessError as error:
        flash(str(error), "error")
        return _page(work_order(uid)), 403
    return _page(item, revealed)


STEPS = {
    "take": (lambda o: services.assign(o.id, g.user), "Заявка ваша. Адрес откроется за сутки до визита."),
    "release": (lambda o: services.release(o.id, g.user), "Заявка возвращена в очередь."),
    "start": (lambda o: services.start_work(o.id, g.user), "Обработка начата."),
    "complete": (lambda o: services.complete(o.id, g.user), "Заявка выполнена, доступ к адресу закрыт."),
}


@bp.post("/orders/<uid>/<any(take, release, start, complete):step>")
@employee
def step(uid, step):
    item = work_order(uid)
    action, message = STEPS[step]
    try:
        action(item)
        flash(message, "success")
    except services.BusinessError as error:
        db.session.rollback()
        flash(str(error), "error")
        return redirect(url_for("staff.queue"))
    if step == "release":
        return redirect(url_for("staff.queue"))
    return redirect(url_for("staff.order", uid=uid))
