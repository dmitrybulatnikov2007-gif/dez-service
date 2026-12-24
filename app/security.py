"""Сессии, проверка ролей, ограничение частоты запросов, журнал аудита."""
import functools
import hashlib
import secrets
from datetime import timedelta, timezone

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from sqlalchemy import case, select, text, update
from sqlalchemy.dialects.postgresql import insert

from . import domain as d
from .crypto import box, email_index, equal, verify_password
from .models import AuditLog, RateLimit, User, UserSession, db

GENESIS = "0" * 64
AUDIT_LOCK = 420_101


# --- псевдонимизация IP ---
def ip_pseudonym() -> str | None:
    """HMAC от IP с суточной сменой: связать события разных дней нельзя."""
    if not request or not request.remote_addr:
        return None
    return box().mac("ip", d.utcnow().date().isoformat(), request.remote_addr)[:16]


# --- журнал аудита ---
def _entry_hash(e: AuditLog) -> str:
    stamp = e.created_at.astimezone(timezone.utc).isoformat()
    return box().mac(
        "audit", e.prev_hash, stamp, e.action, e.severity, e.user_id or "", e.ip_hash or "", e.details
    )


def audit(action, details="", severity="info", user_id=None, anonymous=False, commit=True):
    """anonymous=True: ни пользователь, ни IP в журнал не попадают."""
    # Блокировка до конца транзакции не даёт двум записям сослаться на одну предыдущую
    db.session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK})
    previous = db.session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    if user_id is None and not anonymous and g.get("user"):
        user_id = g.user.id
    entry = AuditLog(
        created_at=d.utcnow(),
        action=action,
        severity=severity,
        user_id=user_id,
        ip_hash=None if anonymous else ip_pseudonym(),
        details=details[:300],
        prev_hash=previous or GENESIS,
    )
    entry.hash = _entry_hash(entry)
    db.session.add(entry)
    db.session.flush()
    if commit:
        db.session.commit()


def verify_audit_chain() -> tuple[bool, int, int | None]:
    """Возвращает (цепочка цела, проверено записей, id первой повреждённой записи)."""
    previous, checked = GENESIS, 0
    for e in db.session.scalars(select(AuditLog).order_by(AuditLog.id).execution_options(yield_per=500)):
        if not equal(e.prev_hash, previous) or not equal(e.hash, _entry_hash(e)):
            return False, checked, e.id
        previous, checked = e.hash, checked + 1
    return True, checked, None


# --- ограничение частоты ---
def rate_limited(scope: str) -> bool:
    limit, window = current_app.config[f"LIMIT_{scope.upper()}"]
    now = d.utcnow()
    expired = RateLimit.window_start < now - timedelta(seconds=window)
    stmt = insert(RateLimit).values(
        key=box().mac("rate", scope, ip_pseudonym() or ""), window_start=now, count=1
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[RateLimit.key],
        set_={
            "count": case((expired, 1), else_=RateLimit.count + 1),
            "window_start": case((expired, now), else_=RateLimit.window_start),
        },
    ).returning(RateLimit.count)
    count = db.session.scalar(stmt)
    db.session.commit()
    if count == limit + 1:
        audit("RATE_LIMIT", f"Превышен лимит: {scope}", "warning", anonymous=scope in ("order", "track"))
    return count > limit


# --- вход и сессии ---
def authenticate(email: str, password: str) -> User | None:
    user = db.session.scalar(
        select(User).where(User.email_bidx == email_index(email)).with_for_update()
    )
    valid = verify_password(password, user.password_hash if user else None)
    now = d.utcnow()
    if user is None:
        audit("LOGIN_FAILED", "Неизвестная учётная запись", "warning")
        return None
    if user.locked_until and user.locked_until > now:
        audit("LOGIN_BLOCKED", "Попытка входа в заблокированную запись", "warning", user_id=user.id)
        return None
    if not valid or not user.is_active:
        user.failed_attempts += 1
        if user.failed_attempts >= current_app.config["LOGIN_MAX_FAILURES"]:
            user.locked_until = now + current_app.config["LOGIN_LOCK"]
            user.failed_attempts = 0
            audit("ACCOUNT_LOCKED", "Подбор пароля: вход закрыт", "critical", user_id=user.id)
        else:
            audit("LOGIN_FAILED", "Неверный пароль или запись отключена", "warning", user_id=user.id)
        return None
    user.failed_attempts, user.locked_until = 0, None
    return user


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(user: User):
    """Новый токен при каждом входе исключает фиксацию сессии."""
    session.clear()
    token = secrets.token_urlsafe(32)
    now = d.utcnow()
    db.session.add(
        UserSession(
            token_hash=_token_hash(token), user_id=user.id, ip_hash=ip_pseudonym(),
            created_at=now, last_seen_at=now, expires_at=now + current_app.config["SESSION_ABSOLUTE"],
        )
    )
    session["token"] = token
    session.permanent = True
    audit("LOGIN", "Успешный вход", user_id=user.id)


def load_session():
    """before_request: токен из cookie сверяется с серверной таблицей сессий."""
    g.user = g.user_session = None
    token = session.get("token")
    if request.endpoint == "static" or not token:
        return
    row = db.session.scalar(select(UserSession).where(UserSession.token_hash == _token_hash(token)))
    now = d.utcnow()
    if (
        row is None or row.revoked_at or row.expires_at < now
        or row.last_seen_at < now - current_app.config["SESSION_IDLE"]
        or not row.user.is_active
    ):
        session.clear()
        return
    if row.last_seen_at < now - timedelta(minutes=1):
        row.last_seen_at = now
        db.session.commit()
    g.user, g.user_session = row.user, row


def revoke_sessions(user_id: int, keep_id: int | None = None):
    stmt = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if keep_id:
        stmt = stmt.where(UserSession.id != keep_id)
    db.session.execute(stmt.values(revoked_at=d.utcnow()))


# --- разграничение доступа ---
def deny(details: str, status: int = 403):
    db.session.rollback()
    audit("ACCESS_DENIED", details, "warning")
    abort(status)


def roles_required(*roles):
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash("Войдите, чтобы открыть эту страницу.", "info")
                target = request.path if request.method == "GET" else None
                return redirect(url_for("auth.login", next=target))
            if g.user.role not in roles:
                # В журнал идёт шаблон маршрута, а не адрес страницы с идентификатором
                deny(f"{request.method} {request.url_rule}: роль {g.user.role}")
            return view(*args, **kwargs)

        return wrapper

    return decorator


def safe_next(target: str | None) -> str | None:
    """Только внутренние пути: защита от перенаправления на чужой сайт."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target \
            and not any(ord(ch) < 32 for ch in target):
        return target
    return None
