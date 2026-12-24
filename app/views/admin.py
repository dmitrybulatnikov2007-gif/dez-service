"""Администрирование. Адреса, контакты и комментарии заявок администратору недоступны."""
from datetime import timedelta

from flask import Blueprint, Response, flash, g, redirect, render_template, request, url_for
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import domain as d, export, services
from ..crypto import email_index
from ..forms import PestForm
from ..models import AddressAccess, AuditLog, Order, Pest, User, db
from ..security import audit, revoke_sessions, roles_required, verify_audit_chain
from . import page_arg

bp = Blueprint("admin", __name__, url_prefix="/admin")
admin_only = roles_required(d.ROLE_ADMIN)


@bp.get("")
@admin_only
def index():
    by_status = dict(db.session.execute(select(Order.status, func.count()).group_by(Order.status)).all())
    stats = {
        "by_status": by_status,
        "total": sum(by_status.values()),
        "anonymous": db.session.scalar(select(func.count()).where(Order.is_anonymous)),
        "addresses": db.session.scalar(select(func.count()).where(Order.address_enc.is_not(None))),
        "alerts": db.session.scalar(select(func.count()).where(
            AuditLog.severity != "info", AuditLog.created_at > d.utcnow() - timedelta(days=1))),
    }
    return render_template("admin_index.html", stats=stats)


@bp.post("/purge")
@admin_only
def purge():
    flash(f"Стёрто адресов с истёкшим сроком хранения: {services.purge_expired()}.", "success")
    return redirect(url_for("admin.index"))


@bp.get("/export/<any(orders, monthly):name>.csv")
@admin_only
def download(name):
    audit("EXPORT", f"Витрина {name} для DataLens")
    return Response(
        export.to_csv(export.MARTS[name]()), mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=mart_{name}.csv"},
    )


# --- заявки ---
@bp.get("/orders")
@admin_only
def orders():
    status = request.args.get("status", d.NEW)
    query = select(Order).order_by(Order.id.desc())
    if status in d.STATUSES:
        query = query.where(Order.status == status)
    page = db.paginate(query, page=page_arg(), per_page=20, error_out=False)
    specialists = db.session.scalars(
        select(User).where(User.role == d.ROLE_EMPLOYEE, User.is_active).order_by(User.id)
    ).all()
    return render_template("admin_orders.html", orders=page, status=status, specialists=specialists)


@bp.post("/orders/<uid>/assign")
@admin_only
def assign(uid):
    order = db.first_or_404(select(Order).where(Order.uid == uid))
    specialist = db.get_or_404(User, request.form.get("specialist", 0, type=int))
    try:
        services.assign(order.id, specialist)
        flash(f"Заявка {order.number}: назначен специалист #{specialist.id}.", "success")
    except services.BusinessError as error:
        db.session.rollback()
        flash(str(error), "error")
    return redirect(url_for("admin.orders"))


# --- пользователи ---
@bp.get("/users")
@admin_only
def users():
    role = request.args.get("role", "")
    query = select(User).order_by(User.id)
    if role in d.ROLES:
        query = query.where(User.role == role)
    return render_template("admin_users.html", role=role, found=None,
                           users=db.paginate(query, page=page_arg(), per_page=20, error_out=False))


@bp.post("/users/find")
@admin_only
def find_user():
    """Поиск по слепому индексу. POST, чтобы email не попал в URL и историю."""
    email = request.form.get("email", "").strip()
    query = select(User).where(User.email_bidx == email_index(email))
    return render_template("admin_users.html", role="", found=email,
                           users=db.paginate(query, page=1, per_page=20, error_out=False))


@bp.post("/users/<int:user_id>/<any(role, block, unblock, logout):action>")
@admin_only
def manage_user(user_id, action):
    target = db.get_or_404(User, user_id)
    if target.id == g.user.id:
        flash("Собственную учётную запись здесь менять нельзя.", "error")
        return redirect(url_for("admin.users"))
    if action == "role":
        role = request.form.get("role")
        if role not in d.ROLES:
            flash("Неизвестная роль.", "error")
            return redirect(url_for("admin.users"))
        details = f"Пользователь #{target.id}: {target.role} → {role}"
        if role != target.role:
            services.release_all(target)
        target.role = role
    elif action == "block":
        services.release_all(target)
        target.is_active, details = False, f"Пользователь #{target.id} заблокирован"
    elif action == "unblock":
        target.is_active, target.locked_until, target.failed_attempts = True, None, 0
        details = f"Пользователь #{target.id} разблокирован"
    else:
        details = f"Пользователь #{target.id}: сессии закрыты"
    if action != "unblock":
        revoke_sessions(target.id)  # новые права действуют сразу, старые сессии недействительны
    audit(f"USER_{action.upper()}", details, "warning")
    flash(details + ".", "success")
    return redirect(url_for("admin.users"))


# --- каталог ---
@bp.get("/pests")
@admin_only
def pests():
    return render_template("admin_pests.html", pests=db.session.scalars(select(Pest).order_by(Pest.id)).all())


@bp.route("/pests/new", methods=["GET", "POST"])
@bp.route("/pests/<int:pest_id>", methods=["GET", "POST"])
@admin_only
def edit_pest(pest_id=None):
    pest = db.get_or_404(Pest, pest_id) if pest_id else None
    form = PestForm(obj=pest)
    if form.validate_on_submit():
        target = pest or Pest()
        form.populate_obj(target)
        target.code = target.code.upper()
        db.session.add(target)
        try:
            db.session.flush()
        except IntegrityError:
            db.session.rollback()
            flash("Код и название должны быть уникальны.", "error")
        else:
            audit("PEST_SAVED", f"Каталог: {target.code}")
            flash("Карточка сохранена.", "success")
            return redirect(url_for("admin.pests"))
    return render_template("admin_pest_form.html", form=form, pest_id=pest_id), \
        400 if form.is_submitted() else 200


# --- журналы ---
@bp.get("/audit")
@admin_only
def audit_log():
    severity, action = request.args.get("severity", ""), request.args.get("action", "")[:40]
    query = select(AuditLog).order_by(AuditLog.id.desc())
    if severity in ("info", "warning", "critical"):
        query = query.where(AuditLog.severity == severity)
    if action:
        query = query.where(AuditLog.action == action)
    actions = db.session.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    return render_template("admin_audit.html", severity=severity, action=action, actions=actions,
                           logs=db.paginate(query, page=page_arg(), per_page=30, error_out=False))


@bp.post("/audit/verify")
@admin_only
def verify_audit():
    intact, checked, broken = verify_audit_chain()
    if intact:
        flash(f"Журнал цел: проверено записей {checked}.", "success")
    else:
        flash(f"Цепочка нарушена на записи #{broken}. Журнал меняли в обход приложения.", "error")
    return redirect(url_for("admin.audit_log"))


@bp.get("/addresses")
@admin_only
def address_log():
    """Кто и зачем открывал адреса. Самих адресов здесь нет."""
    query = select(AddressAccess).order_by(AddressAccess.id.desc())
    return render_template("admin_addresses.html",
                           logs=db.paginate(query, page=page_arg(), per_page=30, error_out=False))
