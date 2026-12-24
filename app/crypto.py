"""Криптографическая подсистема.

* AES-256-GCM: шифрование конфиденциальных полей «на лету».
* HMAC-SHA256: слепой индекс email, отпечаток адреса, коды доступа, подписи.
* bcrypt: хеширование паролей.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets

import bcrypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

# Без похожих символов (0/O, 1/I/L, U/V)
ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"


class DecryptionError(Exception):
    """Шифртекст повреждён, подменён или зашифрован неизвестным ключом."""


class CryptoBox:
    def __init__(self, keys: str, hmac_key: str):
        self._keys: dict[str, AESGCM] = {}
        self.active = ""
        for item in keys.split(","):
            kid, _, raw = item.strip().partition(":")
            key = base64.b64decode(raw, validate=True)
            if not kid or len(key) != 32:
                raise ValueError("Ключ шифрования должен иметь вид id:base64(32 байта)")
            self._keys[kid] = AESGCM(key)
            self.active = self.active or kid
        self._hmac_key = base64.b64decode(hmac_key, validate=True)
        if len(self._hmac_key) < 32:
            raise ValueError("HMAC_KEY должен быть не короче 32 байт")

    # --- шифрование полей ---
    def encrypt(self, plaintext: str, aad: str) -> str:
        """aad привязывает шифртекст к таблице, колонке и записи."""
        nonce = os.urandom(12)
        sealed = self._keys[self.active].encrypt(nonce, plaintext.encode(), aad.encode())
        return f"{self.active}.{base64.b64encode(nonce + sealed).decode()}"

    def decrypt(self, token: str, aad: str) -> str:
        kid, _, body = token.partition(".")
        try:
            raw = base64.b64decode(body, validate=True)
            return self._keys[kid].decrypt(raw[:12], raw[12:], aad.encode()).decode()
        except (KeyError, ValueError, InvalidTag) as exc:
            raise DecryptionError("Не удалось расшифровать поле") from exc

    # --- HMAC ---
    def mac(self, purpose: str, *parts) -> str:
        """HMAC с отдельным подключом на каждое назначение."""
        subkey = hmac.new(self._hmac_key, purpose.encode(), hashlib.sha256).digest()
        # Длина перед каждой частью исключает склейку «аб|в» и «а|бв»
        message = b"".join(
            len(p).to_bytes(4, "big") + p for p in (str(x).encode() for x in parts)
        )
        return hmac.new(subkey, message, hashlib.sha256).hexdigest()


def box() -> CryptoBox:
    return current_app.extensions["cryptobox"]


class Encrypted:
    """Дескриптор: запись шифрует значение в колонку, чтение расшифровывает."""

    def __init__(self, column: str):
        self.column = column

    def __get__(self, obj, owner=None):
        if obj is None:
            return self
        token = getattr(obj, self.column)
        return None if token is None else box().decrypt(token, self._aad(obj))

    def __set__(self, obj, value):
        setattr(obj, self.column, box().encrypt(value, self._aad(obj)) if value else None)

    def _aad(self, obj) -> str:
        return f"{obj.__tablename__}:{self.column}:{obj.uid}"


# --- пароли ---
def _prehash(password: str) -> bytes:
    # bcrypt учитывает только 72 байта, поэтому сначала HMAC с «перцем» из .env
    return base64.b64encode(bytes.fromhex(box().mac("password-pepper", password)))


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(current_app.config["BCRYPT_ROUNDS"])
    return bcrypt.hashpw(_prehash(password), salt).decode()


def verify_password(password: str, stored: str | None) -> bool:
    """Если пользователя нет, всё равно считаем bcrypt, чтобы время ответа не отличалось."""
    usable = bool(stored) and stored.startswith("$2")
    target = stored if usable else current_app.extensions["dummy_hash"]
    return bcrypt.checkpw(_prehash(password), target.encode()) and usable


# --- индексы, отпечатки, коды ---
def email_index(email: str) -> str:
    return box().mac("email-index", email.strip().lower())


_STREET_WORDS = re.compile(
    r"\b(улица|ул|проспект|просп|пр-т|пр-кт|переулок|пер|бульвар|б-р|шоссе|ш|площадь|пл|"
    r"набережная|наб|дом|д|корпус|корп|квартира|кв|офис|оф)\b\.?"
)


def _normalize(part: str) -> str:
    part = _STREET_WORDS.sub(" ", (part or "").lower().replace("ё", "е"))
    return re.sub(r"[^0-9a-zа-я]", "", part)


def address_fingerprint(order_uid: str, street: str, house: str, flat: str) -> str:
    """Отпечаток адреса, «посоленный» uid заявки: одинаковые адреса дают разные значения."""
    return box().mac("address-fp", order_uid, *(_normalize(p) for p in (street, house, flat)))


def random_code(length: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def clean_code(value: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (value or "").upper())


def group_code(value: str, size: int = 4) -> str:
    return "-".join(value[i : i + size] for i in range(0, len(value), size))


def access_code_hash(number: str, code: str) -> str:
    return box().mac("access-code", number, clean_code(code))


def equal(a: str | None, b: str | None) -> bool:
    return hmac.compare_digest((a or "").encode(), (b or "").encode())


# --- маскирование ---
def mask_email(email: str) -> str:
    name, _, domain = email.partition("@")
    return f"{name[:1]}***@{domain}"


def mask_phone(phone: str | None) -> str:
    return f"{phone[:2]} *** **-{phone[-2:]}" if phone and len(phone) > 6 else "не указан"
