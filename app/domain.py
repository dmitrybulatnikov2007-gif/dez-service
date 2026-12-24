"""Справочники предметной области и расчёт стоимости."""
import calendar
from datetime import date, datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal

LOCAL_TZ = timezone(timedelta(hours=3), "МСК")

ROLE_CLIENT, ROLE_EMPLOYEE, ROLE_ADMIN = "client", "employee", "admin"
ROLES = {ROLE_CLIENT: "Клиент", ROLE_EMPLOYEE: "Специалист", ROLE_ADMIN: "Администратор"}

NEW, ASSIGNED, IN_PROGRESS, DONE, CANCELLED = (
    "new", "assigned", "in_progress", "done", "cancelled",
)
STATUSES = {
    NEW: "Новая",
    ASSIGNED: "Назначен специалист",
    IN_PROGRESS: "Идёт обработка",
    DONE: "Выполнена",
    CANCELLED: "Отменена",
}

# Код -> (название, коэффициент цены)
OBJECT_TYPES = {
    "flat": ("Квартира", Decimal("1.0")),
    "house": ("Частный дом", Decimal("1.2")),
    "cafe": ("Кафе или ресторан", Decimal("1.5")),
    "hotel": ("Гостиница или хостел", Decimal("1.6")),
    "shop": ("Магазин", Decimal("1.3")),
    "office": ("Офис", Decimal("1.2")),
    "warehouse": ("Склад или производство", Decimal("1.4")),
    "social": ("Детское или медучреждение", Decimal("1.3")),
}
DISTRICTS = ["Центральный", "Северный", "Южный", "Заречный", "Промышленный"]

SLOTS = {
    "morning": ("08:00–12:00", Decimal("1.0")),
    "day": ("12:00–16:00", Decimal("1.0")),
    "evening": ("16:00–20:00", Decimal("1.0")),
    "night": ("22:00–06:00, после закрытия", Decimal("1.25")),
}
REVEAL_REASONS = {
    "visit": "Выезд на объект",
    "route": "Планирование маршрута",
    "contact": "Связь с клиентом перед визитом",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def local_today() -> date:
    return datetime.now(LOCAL_TZ).date()


def area_factor(area: int) -> Decimal:
    if area <= 50:
        return Decimal("1.0")
    if area <= 100:
        return Decimal("1.5")
    if area <= 300:
        return Decimal("2.5")
    return Decimal("2.5") + Decimal("0.005") * (area - 300)


def price_for(base_price, object_type: str, area: int, slot: str) -> Decimal:
    """Цена обработки от одного вредителя, округлённая до 10 рублей."""
    raw = Decimal(base_price) * OBJECT_TYPES[object_type][1] * area_factor(area) * SLOTS[slot][1]
    return (raw / 10).quantize(Decimal("1"), rounding=ROUND_HALF_UP) * 10


def add_months(day: date, months: int) -> date:
    index = day.month - 1 + months
    year, month = day.year + index // 12, index % 12 + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))
