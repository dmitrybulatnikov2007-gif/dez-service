"""Бизнес-логика: заявки, гарантия, жизненный цикл адреса."""
import base64
from datetime import timedelta
from decimal import Decimal

from flask import current_app
from sqlalchemy import func, or_, select, update

from . import domain as d
from .crypto import (
    access_code_hash, address_fingerprint, box, clean_code, equal, group_code, random_code,
)
from .models import AddressAccess, Order, OrderPest, Pest, User, WarrantyCard, db
from .security import audit


class BusinessError(Exception):
    """Нарушение бизнес-правила; текст показывается пользователю."""


# --- расчёт и создание заявки ---
def load_pests(ids) -> list[Pest]:
    ids = set(ids)
    pests = db.session.scalars(
        select(Pest).where(Pest.id.in_(ids), Pest.is_active).order_by(Pest.id)
    ).all()
    if not ids or len(pests) != len(ids):
        raise BusinessError("Выберите вредителей из каталога.")
    return pests


def quote(pests, object_type: str, area: int, slot: str) -> list[tuple[Pest, Decimal]]:
    return [(p, d.price_for(p.base_price, object_type, area, slot)) for p in pests]


def _set_confidential(order: Order, data: dict):
    address = {k: (data.get(k) or "").strip() for k in ("street", "house", "flat", "details")}
    order.address = address
    order.address_fp = address_fingerprint(order.uid, address["street"], address["house"], address["flat"])
    order.contact = (data.get("contact") or "").strip()
    order.comment = (data.get("comment") or "").strip()


def _new_order(data: dict, client: User | None, code: str | None, **fields) -> Order:
    number = f"DS-{random_code(8)}"  # случайный: не выдаёт ни дату, ни число заявок
    order = Order(
        number=number,
        client_id=client.id if client else None,
        is_anonymous=client is None,
        access_code_hash=access_code_hash(number, code) if code else None,
        visit_date=data["visit_date"], slot=data["slot"], discreet=bool(data.get("discreet")),
        **fields,
    )
    _set_confidential(order, data)
    db.session.add(order)
    return order


def create_order(data: dict, client: User | None) -> tuple[Order, str | None]:
    """client=None означает анонимный вызов. Возвращает заявку и одноразово показываемый код."""
    lines = quote(load_pests(data["pests"]), data["object_type"], data["area"], data["slot"])
    code = None if client else random_code(12)
    order = _new_order(
        data, client, code,
        object_type=data["object_type"], district=data["district"], area=data["area"],
        price=sum(price for _, price in lines),
    )
    order.items = [
        OrderPest(pest=p, price=price, warranty_months=p.warranty_months) for p, price in lines
    ]
    audit("ORDER_CREATED", f"Заявка {order.number}", anonymous=client is None, commit=False)
    db.session.commit()
    return order, group_code(code) if code else None


def find_by_code(number: str, code: str) -> Order | None:
    number = f"DS-{clean_code(number)[-8:]}"
    order = db.session.scalar(select(Order).where(Order.number == number, Order.is_anonymous))
    expected = order.access_code_hash if order else "0" * 64
    return order if equal(expected, access_code_hash(number, code)) else None


# --- жизненный цикл ---
def _locked(order_id: int) -> Order:
    return db.session.scalar(
        select(Order).where(Order.id == order_id).with_for_update()
        .execution_options(populate_existing=True)
    )


def assign(order_id: int, specialist: User) -> Order:
    if specialist.role != d.ROLE_EMPLOYEE or not specialist.is_active:
        raise BusinessError("Назначить можно только действующего специалиста.")
    order = _locked(order_id)
    if order.status != d.NEW:
        raise BusinessError("Заявку уже взяли или отменили.")
    order.specialist_id, order.status = specialist.id, d.ASSIGNED
    audit("ORDER_ASSIGNED", f"Заявка {order.number}, специалист #{specialist.id}", commit=False)
    db.session.commit()
    return order


def _own_step(order_id: int, specialist: User, *allowed) -> Order:
    order = _locked(order_id)
    if order.specialist_id != specialist.id or order.status not in allowed:
        raise BusinessError("Действие недоступно для этой заявки.")
    return order


def release(order_id: int, specialist: User):
    order = _own_step(order_id, specialist, d.ASSIGNED)
    order.specialist_id, order.status = None, d.NEW
    audit("ORDER_RELEASED", f"Заявка {order.number}", commit=False)
    db.session.commit()


def release_all(specialist: User):
    """Возвращает в очередь заявки специалиста, которого отключили или перевели на другую роль."""
    db.session.execute(
        update(Order).where(Order.specialist_id == specialist.id, Order.status.in_([d.ASSIGNED, d.IN_PROGRESS]))
        .values(specialist_id=None, status=d.NEW)
    )


def start_work(order_id: int, specialist: User):
    order = _own_step(order_id, specialist, d.ASSIGNED)
    if order.visit_date > d.local_today():
        raise BusinessError("Начать обработку можно только в день визита.")
    order.status = d.IN_PROGRESS
    audit("ORDER_STARTED", f"Заявка {order.number}", commit=False)
    db.session.commit()


def complete(order_id: int, specialist: User) -> Order:
    order = _own_step(order_id, specialist, d.IN_PROGRESS)
    order.status, order.completed_at = d.DONE, d.utcnow()
    # Повторный выезд идёт по старому талону, новый не выдаётся
    if order.warranty_source_id is None and any(i.warranty_months for i in order.items):
        issue_warranty(order, d.local_today())
    audit("ORDER_DONE", f"Заявка {order.number}", commit=False)
    db.session.commit()
    return order


def cancel(order_id: int, anonymous: bool):
    order = _locked(order_id)
    if order.status not in (d.NEW, d.ASSIGNED):
        raise BusinessError("Отменить можно только заявку, работа по которой не началась.")
    order.status = d.CANCELLED
    _erase(order)
    order.address_fp = None
    audit("ORDER_CANCELLED", f"Заявка {order.number}, адрес стёрт", anonymous=anonymous, commit=False)
    db.session.commit()


# --- конфиденциальность адреса ---
def reveal_block_reason(order: Order, user: User) -> str | None:
    """None: адрес можно открыть. Иначе причина отказа."""
    if user.role != d.ROLE_EMPLOYEE or order.specialist_id != user.id:
        return "Адрес доступен только специалисту, назначенному на заявку."
    if order.status not in (d.ASSIGNED, d.IN_PROGRESS):
        return "Заявка закрыта, доступ к адресу прекращён."
    if not order.has_address:
        return "Адрес уже стёрт."
    opens = order.visit_date - timedelta(days=current_app.config["ADDRESS_OPEN_DAYS_BEFORE"])
    if d.local_today() < opens:
        return f"Адрес откроется {opens:%d.%m.%Y}, за сутки до визита."
    return None


def reveal_address(order: Order, user: User, reason: str) -> dict:
    """Расшифровывает адрес, только если обращение разрешено и записано в журнал."""
    if reason not in d.REVEAL_REASONS:
        raise BusinessError("Укажите причину просмотра.")
    # Блокировка строки пользователя: параллельные запросы не обойдут суточный лимит
    db.session.scalar(select(User.id).where(User.id == user.id).with_for_update())
    order = _locked(order.id)
    blocked = reveal_block_reason(order, user)
    if blocked:
        audit("ADDRESS_DENIED", f"Заявка {order.number}", "warning")
        raise BusinessError(blocked)
    day_ago = d.utcnow() - timedelta(days=1)
    used = db.session.scalar(
        select(func.count(func.distinct(AddressAccess.order_id))).where(
            AddressAccess.user_id == user.id, AddressAccess.created_at > day_ago,
            AddressAccess.order_id != order.id,
        )
    )
    if used >= current_app.config["ADDRESS_REVEAL_DAILY_LIMIT"]:
        audit("ADDRESS_LIMIT", f"Массовый просмотр адресов: {used} за сутки", "critical")
        raise BusinessError("Суточный лимит просмотра адресов исчерпан. Обратитесь к администратору.")
    result = {"address": order.address, "contact": order.contact, "comment": order.comment}
    db.session.add(AddressAccess(order_id=order.id, user_id=user.id, reason=reason))
    audit("ADDRESS_VIEWED", f"Заявка {order.number}: {d.REVEAL_REASONS[reason]}", commit=False)
    db.session.commit()
    return result


def _erase(order: Order):
    order.address_enc = order.contact_enc = order.comment_enc = None
    order.address_purged_at = d.utcnow()


def erase_by_owner(order_id: int, anonymous: bool):
    order = _locked(order_id)
    if order.status != d.DONE or not order.has_address:
        raise BusinessError("Стереть адрес можно после выполнения заявки.")
    _erase(order)
    audit("ADDRESS_ERASED", f"Заявка {order.number}, по запросу клиента", anonymous=anonymous, commit=False)
    db.session.commit()


def purge_expired() -> int:
    """Стирает адреса выполненных заявок по истечении срока хранения."""
    border = d.utcnow() - timedelta(days=current_app.config["ADDRESS_RETENTION_DAYS"])
    orders = db.session.scalars(
        select(Order).where(
            Order.status == d.DONE, Order.completed_at < border, Order.address_enc.is_not(None)
        ).with_for_update(skip_locked=True)
    ).all()
    for order in orders:
        _erase(order)
    # Когда гарантия закончилась, не нужен и отпечаток адреса
    stale = db.session.scalars(
        select(Order).outerjoin(WarrantyCard, WarrantyCard.order_id == Order.id).where(
            Order.status == d.DONE, Order.address_enc.is_(None), Order.address_fp.is_not(None),
            or_(WarrantyCard.id.is_(None), WarrantyCard.valid_until < d.local_today()),
        ).with_for_update(skip_locked=True, of=Order)
    ).all()
    for order in stale:
        order.address_fp = None
    if orders or stale:
        audit("ADDRESS_PURGE", f"Стёрто адресов: {len(orders)}, отпечатков: {len(stale)}", commit=False)
    db.session.commit()
    return len(orders)


# --- гарантийный талон ---
def warranty_signature(card: WarrantyCard, order: Order) -> str:
    items = ";".join(sorted(f"{i.pest.id}:{i.warranty_months}" for i in order.items))
    return box().mac("warranty", card.number, order.uid, card.issued_on, card.valid_until, items)


def warranty_code(card: WarrantyCard) -> str:
    """Проверочный код талона: начало подписи в base32."""
    return group_code(base64.b32encode(bytes.fromhex(card.signature)).decode()[:12])


def warranty_intact(card: WarrantyCard) -> bool:
    return equal(card.signature, warranty_signature(card, card.order))


def warranty_lines(card: WarrantyCard) -> list[dict]:
    today = d.local_today()
    lines = []
    for item in card.order.items:
        until = d.add_months(card.issued_on, item.warranty_months)
        active = item.warranty_months > 0 and until >= today
        lines.append({"pest": item.pest, "until": until, "active": active, "months": item.warranty_months})
    return lines


def issue_warranty(order: Order, issued_on) -> WarrantyCard:
    card = WarrantyCard(
        number=f"GT-{random_code(8)}", issued_on=issued_on,
        valid_until=max(d.add_months(issued_on, i.warranty_months) for i in order.items),
    )
    card.signature = warranty_signature(card, order)
    order.warranty = card
    return card


def check_warranty(number: str, code: str) -> WarrantyCard | None:
    number = f"GT-{clean_code(number)[-8:]}"
    card = db.session.scalar(select(WarrantyCard).where(WarrantyCard.number == number))
    expected = clean_code(warranty_code(card)) if card else "-" * 12
    return card if equal(expected, clean_code(code)) else None


def claim_warranty(source: Order, data: dict, client: User | None) -> tuple[Order, str | None]:
    """Бесплатный повторный выезд. Адрес вводится заново и сверяется с отпечатком."""
    source = _locked(source.id)
    card = source.warranty
    if card is None or not warranty_intact(card):
        raise BusinessError("Гарантийный талон не найден или его подпись недействительна.")
    active = {line["pest"].id: line for line in warranty_lines(card) if line["active"]}
    chosen = set(data["pests"])
    if not chosen or not chosen <= active.keys():
        raise BusinessError("Выберите вредителей, на которых гарантия ещё действует.")
    typed = address_fingerprint(source.uid, data["street"], data["house"], data["flat"])
    if not equal(source.address_fp, typed):
        audit("WARRANTY_MISMATCH", f"Талон {card.number}: адрес не совпал", "warning",
              anonymous=client is None)
        raise BusinessError("Адрес не совпадает с тем, где проводилась обработка.")
    already = db.session.scalar(
        select(Order.id).where(
            Order.warranty_source_id == card.id, Order.status.in_([d.NEW, d.ASSIGNED, d.IN_PROGRESS])
        )
    )
    if already:
        raise BusinessError("По этому талону уже открыта заявка на повторный выезд.")
    code = None if client else random_code(12)
    order = _new_order(
        data, client, code,
        object_type=source.object_type, district=source.district, area=source.area,
        price=Decimal("0"), warranty_source_id=card.id,
    )
    order.items = [OrderPest(pest_id=pid, price=Decimal("0"), warranty_months=0) for pid in sorted(chosen)]
    audit("WARRANTY_CLAIM", f"Талон {card.number}, заявка {order.number}", anonymous=client is None,
          commit=False)
    db.session.commit()
    return order, group_code(code) if code else None
