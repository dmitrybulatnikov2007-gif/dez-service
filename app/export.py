"""Витрины для Yandex DataLens без адресов, номеров заявок и персональных данных.

Сочетание «район + тип объекта + вредитель + день» способно выдать конкретное кафе,
поэтому дата округлена до месяца, а редкие сочетания обобщаются (k-анонимность).
"""
import csv
import io
from collections import Counter

from sqlalchemy import select

from . import domain as d
from .models import Order, OrderPest, Pest, User, db

K = 5
HIDDEN = "Обобщено"


def orders_mart() -> list[dict]:
    """Одна строка на пару «заявка + вредитель», k-анонимна по квазиидентификаторам."""
    rows = db.session.execute(
        select(
            Order.id, Order.created_at, Order.district, Order.object_type, Order.is_anonymous,
            Order.status, Order.slot, OrderPest.price, OrderPest.warranty_months, Pest.name,
            Order.warranty_source_id,
        )
        .join(OrderPest, OrderPest.order_id == Order.id).join(Pest, Pest.id == OrderPest.pest_id)
        .order_by(Order.id)
    ).all()
    data = [
        {
            "month": r.created_at.astimezone(d.LOCAL_TZ).strftime("%Y-%m-01"),
            "district": r.district,
            "object_type": d.OBJECT_TYPES[r.object_type][0],
            "pest": r.name,
            "status": d.STATUSES[r.status],
            "slot": d.SLOTS[r.slot][0],
            "anonymous": "Анонимно" if r.is_anonymous else "С аккаунтом",
            "visit_kind": "По гарантии" if r.warranty_source_id else "Первичный",
            "warranty_months": r.warranty_months,
            "price": float(r.price),
        }
        for r in rows
    ]
    # Обобщаем по шагам: район, затем тип объекта; оставшиеся редкие строки не выгружаем
    keys = ("month", "district", "object_type", "pest")
    for column in ("district", "object_type"):
        groups = Counter(tuple(row[k] for k in keys) for row in data)
        for row in data:
            if groups[tuple(row[k] for k in keys)] < K:
                row[column] = HIDDEN
    groups = Counter(tuple(row[k] for k in keys) for row in data)
    return [row for row in data if groups[tuple(row[k] for k in keys)] >= K]


def monthly_mart() -> list[dict]:
    """Сводка по месяцам и специалистам: загрузка и выручка."""
    rows = db.session.execute(
        select(Order.created_at, Order.specialist_id, Order.price, User.id)
        .join(User, User.id == Order.specialist_id).where(Order.status == d.DONE)
    ).all()
    totals: dict[tuple, list] = {}
    for r in rows:
        key = (r.created_at.astimezone(d.LOCAL_TZ).strftime("%Y-%m-01"), f"Специалист #{r.specialist_id}")
        bucket = totals.setdefault(key, [0, 0.0])
        bucket[0] += 1
        bucket[1] += float(r.price)
    return [
        {"month": m, "specialist": s, "orders_done": n, "revenue": round(total, 2)}
        for (m, s), (n, total) in sorted(totals.items()) if n >= K
    ]


MARTS = {"orders": orders_mart, "monthly": monthly_mart}


def to_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return "\ufeff" + out.getvalue()
