"""Модель данных PostgreSQL. Колонки *_enc содержат только шифртекст."""
import json
import uuid

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, Index, UniqueConstraint

from . import domain as d
from .crypto import Encrypted

db = SQLAlchemy()


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class UidMixin:
    """Случайный uid: внешний идентификатор записи и привязка шифртекста к ней."""

    uid = db.Column(db.String(36), unique=True, nullable=False)

    def __init__(self, **kwargs):
        self.uid = kwargs.pop("uid", None) or str(uuid.uuid4())
        super().__init__(**kwargs)


class User(UidMixin, db.Model):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint(_in("role", d.ROLES), name="ck_users_role"),)

    id = db.Column(db.Integer, primary_key=True)
    email_enc = db.Column(db.Text, nullable=False)
    email_bidx = db.Column(db.String(64), unique=True, nullable=False)
    name_enc = db.Column(db.Text, nullable=False)
    phone_enc = db.Column(db.Text)
    password_hash = db.Column(db.String(72), nullable=False)
    role = db.Column(db.String(16), nullable=False, default=d.ROLE_CLIENT)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=d.utcnow)

    email = Encrypted("email_enc")
    name = Encrypted("name_enc")
    phone = Encrypted("phone_enc")


class UserSession(db.Model):
    __tablename__ = "user_sessions"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    ip_hash = db.Column(db.String(16))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=d.utcnow)
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=d.utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked_at = db.Column(db.DateTime(timezone=True))

    user = db.relationship(User)


class Pest(db.Model):
    __tablename__ = "pests"
    __table_args__ = (
        CheckConstraint("base_price > 0", name="ck_pests_price"),
        CheckConstraint("hazard BETWEEN 1 AND 3", name="ck_pests_hazard"),
        CheckConstraint("warranty_months BETWEEN 0 AND 36", name="ck_pests_warranty"),
    )

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(4), unique=True, nullable=False)
    name = db.Column(db.String(80), unique=True, nullable=False)
    category = db.Column(db.String(40), nullable=False)
    description = db.Column(db.Text, nullable=False)
    method = db.Column(db.Text, nullable=False)
    preparation = db.Column(db.Text, nullable=False)
    hazard = db.Column(db.SmallInteger, nullable=False)
    base_price = db.Column(db.Numeric(10, 2), nullable=False)
    warranty_months = db.Column(db.SmallInteger, nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)


class Order(UidMixin, db.Model):
    __tablename__ = "orders"
    __table_args__ = (
        CheckConstraint(_in("status", d.STATUSES), name="ck_orders_status"),
        CheckConstraint(_in("object_type", d.OBJECT_TYPES), name="ck_orders_object"),
        CheckConstraint(_in("slot", d.SLOTS), name="ck_orders_slot"),
        CheckConstraint("area BETWEEN 5 AND 5000", name="ck_orders_area"),
        # Анонимная заявка не может ссылаться на аккаунт и обязана иметь код доступа
        CheckConstraint(
            "(is_anonymous AND client_id IS NULL AND access_code_hash IS NOT NULL) OR "
            "(NOT is_anonymous AND client_id IS NOT NULL)",
            name="ck_orders_anonymity",
        ),
        Index("ix_orders_status_visit", "status", "visit_date"),
    )

    id = db.Column(db.Integer, primary_key=True)
    number = db.Column(db.String(12), unique=True, nullable=False)
    client_id = db.Column(db.ForeignKey("users.id"), index=True)
    is_anonymous = db.Column(db.Boolean, nullable=False)
    access_code_hash = db.Column(db.String(64))

    object_type = db.Column(db.String(16), nullable=False)
    district = db.Column(db.String(32), nullable=False)
    area = db.Column(db.Integer, nullable=False)
    visit_date = db.Column(db.Date, nullable=False)
    slot = db.Column(db.String(16), nullable=False)
    discreet = db.Column(db.Boolean, nullable=False, default=True)

    # Конфиденциальные поля
    address_enc = db.Column(db.Text)
    contact_enc = db.Column(db.Text)
    comment_enc = db.Column(db.Text)
    address_fp = db.Column(db.String(64))
    address_purged_at = db.Column(db.DateTime(timezone=True))

    status = db.Column(db.String(16), nullable=False, default=d.NEW)
    price = db.Column(db.Numeric(12, 2), nullable=False)
    specialist_id = db.Column(db.ForeignKey("users.id"), index=True)
    warranty_source_id = db.Column(
        db.ForeignKey("warranty_cards.id", use_alter=True, name="fk_orders_warranty_source")
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=d.utcnow, index=True)
    completed_at = db.Column(db.DateTime(timezone=True))

    client = db.relationship(User, foreign_keys=[client_id])
    specialist = db.relationship(User, foreign_keys=[specialist_id])
    items = db.relationship("OrderPest", back_populates="order", order_by="OrderPest.id")
    warranty = db.relationship(
        "WarrantyCard", back_populates="order", uselist=False, foreign_keys="WarrantyCard.order_id"
    )
    warranty_source = db.relationship("WarrantyCard", foreign_keys=[warranty_source_id])
    accesses = db.relationship(
        "AddressAccess", order_by="AddressAccess.id.desc()", back_populates="order"
    )

    _address = Encrypted("address_enc")
    contact = Encrypted("contact_enc")
    comment = Encrypted("comment_enc")

    @property
    def address(self) -> dict | None:
        raw = self._address
        return json.loads(raw) if raw else None

    @address.setter
    def address(self, value: dict | None):
        self._address = json.dumps(value, ensure_ascii=False) if value else None

    @property
    def has_address(self) -> bool:
        return self.address_enc is not None

    @property
    def status_name(self) -> str:
        return d.STATUSES[self.status]

    @property
    def object_name(self) -> str:
        return d.OBJECT_TYPES[self.object_type][0]

    @property
    def slot_name(self) -> str:
        return d.SLOTS[self.slot][0]

    @property
    def pest_names(self) -> str:
        return ", ".join(item.pest.name for item in self.items)


class OrderPest(db.Model):
    __tablename__ = "order_pests"
    __table_args__ = (UniqueConstraint("order_id", "pest_id", name="uq_order_pest"),)

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.ForeignKey("orders.id"), nullable=False)
    pest_id = db.Column(db.ForeignKey("pests.id"), nullable=False, index=True)
    # Снимок условий на момент заказа
    price = db.Column(db.Numeric(12, 2), nullable=False)
    warranty_months = db.Column(db.SmallInteger, nullable=False)

    order = db.relationship(Order, back_populates="items")
    pest = db.relationship(Pest, lazy="joined", innerjoin=True)


class WarrantyCard(UidMixin, db.Model):
    """Гарантийный талон. Адреса здесь нет: только HMAC-отпечаток в заявке."""

    __tablename__ = "warranty_cards"
    __table_args__ = (CheckConstraint("valid_until >= issued_on", name="ck_warranty_dates"),)

    id = db.Column(db.Integer, primary_key=True)
    number = db.Column(db.String(12), unique=True, nullable=False)
    order_id = db.Column(db.ForeignKey("orders.id"), unique=True, nullable=False)
    issued_on = db.Column(db.Date, nullable=False)
    valid_until = db.Column(db.Date, nullable=False)
    signature = db.Column(db.String(64), nullable=False)

    order = db.relationship(Order, back_populates="warranty", foreign_keys=[order_id])


class AddressAccess(db.Model):
    """Журнал обращений к адресам: виден клиенту, изменить его приложение не может."""

    __tablename__ = "address_access_log"

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.ForeignKey("orders.id"), nullable=False, index=True)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    reason = db.Column(db.String(16), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=d.utcnow, index=True)

    order = db.relationship(Order, back_populates="accesses")

    @property
    def reason_name(self) -> str:
        return d.REVEAL_REASONS.get(self.reason, self.reason)


class AuditLog(db.Model):
    """Журнал безопасности. Записи связаны HMAC-цепочкой."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    action = db.Column(db.String(40), nullable=False, index=True)
    severity = db.Column(db.String(10), nullable=False)
    user_id = db.Column(db.ForeignKey("users.id"))
    ip_hash = db.Column(db.String(16))
    details = db.Column(db.String(300), nullable=False, default="")
    prev_hash = db.Column(db.String(64), nullable=False)
    hash = db.Column(db.String(64), nullable=False)


class RateLimit(db.Model):
    __tablename__ = "rate_limits"

    key = db.Column(db.String(64), primary_key=True)
    window_start = db.Column(db.DateTime(timezone=True), nullable=False)
    count = db.Column(db.Integer, nullable=False)
