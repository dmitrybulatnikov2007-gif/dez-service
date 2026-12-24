"""Публичные страницы: каталог вредителей, расчёт цены, проверка талона."""
from flask import Blueprint, abort, current_app, jsonify, render_template, request
from sqlalchemy import select

from .. import services
from ..forms import CodeForm, EstimateForm
from ..models import Pest, db
from ..security import audit, rate_limited

bp = Blueprint("public", __name__)


@bp.get("/")
def index():
    pests = db.session.scalars(select(Pest).where(Pest.is_active).order_by(Pest.id)).all()
    return render_template("index.html", pests=pests, retention=current_app.config["ADDRESS_RETENTION_DAYS"])


@bp.get("/pests")
def pests():
    query = select(Pest).where(Pest.is_active).order_by(Pest.id)
    text = request.args.get("q", "").strip()[:60]
    category = request.args.get("category", "")[:40]
    if text:
        query = query.where(Pest.name.icontains(text, autoescape=True))
    if category:
        query = query.where(Pest.category == category)
    categories = db.session.scalars(
        select(Pest.category).where(Pest.is_active).distinct().order_by(Pest.category)
    ).all()
    return render_template("pests.html", pests=db.session.scalars(query).all(), categories=categories,
                           q=text, category=category)


@bp.get("/pests/<int:pest_id>")
def pest(pest_id):
    item = db.session.get(Pest, pest_id)
    if item is None or not item.is_active:
        abort(404)
    return render_template("pest.html", pest=item)


@bp.post("/api/estimate")
def estimate():
    """Предварительный расчёт. При создании заявки сервер считает цену заново."""
    form = EstimateForm()
    rows = db.session.scalars(select(Pest).where(Pest.is_active)).all()
    form.pests.choices = [(p.id, p.name) for p in rows]
    if not form.validate_on_submit():
        return jsonify(error="Проверьте вредителей и площадь."), 400
    lines = services.quote(
        services.load_pests(form.pests.data), form.object_type.data, form.area.data, form.slot.data
    )
    return jsonify(
        lines=[{"name": p.name, "price": int(price), "warranty": p.warranty_months} for p, price in lines],
        total=int(sum(price for _, price in lines)),
    )


@bp.route("/warranty/check", methods=["GET", "POST"])
def warranty_check():
    """Проверка подлинности талона. Адрес, клиент и заявка не раскрываются."""
    form, card, checked = CodeForm(), None, False
    if form.validate_on_submit():
        if rate_limited("warranty"):
            abort(429)
        checked = True
        card = services.check_warranty(form.number.data, form.code.data)
        if card is None:
            audit("WARRANTY_CHECK_FAILED", "Неверный номер или код талона", "warning")
    return render_template(
        "warranty_check.html", form=form, checked=checked, card=card,
        intact=card is not None and services.warranty_intact(card),
        lines=services.warranty_lines(card) if card else [],
    )
