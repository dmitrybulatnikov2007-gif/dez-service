"""Формы Flask-WTF: проверка типов и длин, белые списки, CSRF-токен."""
import re
from datetime import timedelta

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField, DateField, DecimalField, IntegerField, PasswordField, SelectField,
    SelectMultipleField, StringField, TextAreaField,
)
from wtforms.validators import (
    DataRequired, EqualTo, InputRequired, Length, NumberRange, Optional, ValidationError,
)

from . import domain as d

COMMON_PASSWORDS = {
    "password", "qwerty", "йцукен", "admin", "пароль", "12345", "11111", "abc123", "zxcvbn",
}


def strip(value):
    return value.strip() if isinstance(value, str) else value


def required(message="Заполните это поле."):
    return DataRequired(message)


def limit(high, low=-1):
    text = f"Не больше {high} символов." if low < 0 else f"От {low} до {high} символов."
    return Length(min=low, max=high, message=text)


def valid_email(form, field):
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", field.data or ""):
        raise ValidationError("Введите email в виде name@example.ru.")


def valid_phone(form, field):
    digits = re.sub(r"[\s()\-]", "", field.data or "")
    if not re.fullmatch(r"(\+7|8)\d{10}", digits):
        raise ValidationError("Введите телефон в виде +7 900 000-00-00.")
    field.data = "+7" + digits[-10:]


def strong_password(form, field):
    value = field.data or ""
    if not (re.search(r"[A-Za-zА-Яа-яЁё]", value) and re.search(r"\d", value)):
        raise ValidationError("Нужны и буквы, и цифры.")
    if any(word in value.lower() for word in COMMON_PASSWORDS):
        raise ValidationError("Пароль содержит слишком распространённое сочетание.")


class RegisterForm(FlaskForm):
    name = StringField("Имя", filters=[strip], validators=[required(), limit(80, 2)])
    email = StringField("Email", filters=[strip], validators=[required(), limit(120), valid_email])
    phone = StringField("Телефон (необязательно)", filters=[strip], validators=[Optional(), valid_phone])
    password = PasswordField("Пароль", validators=[required(), limit(64, 10), strong_password])
    confirm = PasswordField("Пароль ещё раз", validators=[
        required(), EqualTo("password", "Пароли не совпадают.")])
    consent = BooleanField("Согласен на обработку персональных данных", validators=[
        InputRequired("Без согласия создать аккаунт нельзя.")])


class LoginForm(FlaskForm):
    email = StringField("Email", filters=[strip], validators=[required(), limit(120)])
    password = PasswordField("Пароль", validators=[required(), limit(64)])


class ProfileForm(FlaskForm):
    name = StringField("Имя", filters=[strip], validators=[required(), limit(80, 2)])
    phone = StringField("Новый телефон", filters=[strip], validators=[Optional(), valid_phone])


class PasswordForm(FlaskForm):
    current = PasswordField("Текущий пароль", validators=[required(), limit(64)])
    password = PasswordField("Новый пароль", validators=[required(), limit(64, 10), strong_password])
    confirm = PasswordField("Новый пароль ещё раз", validators=[
        required(), EqualTo("password", "Пароли не совпадают.")])


class VisitForm(FlaskForm):
    """Поля, общие для вызова и для выезда по гарантии."""

    pests = SelectMultipleField("Вредители", coerce=int, validators=[
        InputRequired("Выберите хотя бы одного вредителя.")])
    street = StringField("Улица", filters=[strip], validators=[required(), limit(120, 2)])
    house = StringField("Дом", filters=[strip], validators=[required(), limit(20)])
    flat = StringField("Квартира или помещение", filters=[strip], validators=[Optional(), limit(20)])
    details = StringField("Как пройти", filters=[strip], validators=[Optional(), limit(200)])
    contact = StringField("Контакт для связи", filters=[strip], validators=[Optional(), limit(80)])
    comment = TextAreaField("Комментарий", filters=[strip], validators=[Optional(), limit(500)])
    visit_date = DateField("Дата визита", validators=[InputRequired("Укажите дату.")])
    slot = SelectField("Время", choices=[(k, v[0]) for k, v in d.SLOTS.items()])
    discreet = BooleanField("Незаметный визит", default=True)

    def validate_visit_date(self, field):
        today = d.local_today()
        if not field.data or not today + timedelta(days=1) <= field.data <= today + timedelta(days=60):
            raise ValidationError("Выберите дату с завтрашнего дня и не дальше 60 дней.")


class OrderForm(VisitForm):
    object_type = SelectField("Тип объекта", choices=[(k, v[0]) for k, v in d.OBJECT_TYPES.items()])
    district = SelectField("Район", choices=[(x, x) for x in d.DISTRICTS])
    area = IntegerField("Площадь, м²", default=50, validators=[
        InputRequired("Укажите площадь."), NumberRange(5, 5000, "От 5 до 5000 м².")])


class EstimateForm(FlaskForm):
    pests = SelectMultipleField(coerce=int, validators=[InputRequired()])
    object_type = SelectField(choices=OrderForm.object_type.kwargs["choices"])
    slot = SelectField(choices=VisitForm.slot.kwargs["choices"])
    area = IntegerField(validators=[InputRequired(), NumberRange(5, 5000)])


class CodeForm(FlaskForm):
    """Номер и секретный код: для отслеживания заявки и проверки талона."""

    number = StringField("Номер", filters=[strip], validators=[required(), limit(20)])
    code = StringField("Код", filters=[strip], validators=[required(), limit(30)])


class PestForm(FlaskForm):
    code = StringField("Код (2–4 буквы)", filters=[strip], validators=[required(), limit(4, 2)])
    name = StringField("Название", filters=[strip], validators=[required(), limit(80, 2)])
    category = StringField("Группа", filters=[strip], validators=[required(), limit(40, 2)])
    description = TextAreaField("Описание", filters=[strip], validators=[required(), limit(600)])
    method = TextAreaField("Способ обработки", filters=[strip], validators=[required(), limit(600)])
    preparation = TextAreaField("Подготовка помещения", filters=[strip], validators=[required(), limit(600)])
    hazard = IntegerField("Опасность, 1–3", validators=[
        InputRequired("Укажите уровень."), NumberRange(1, 3, "От 1 до 3.")])
    base_price = DecimalField("Базовая цена, ₽", places=2, validators=[
        InputRequired("Укажите цену."), NumberRange(1, 1_000_000, "От 1 до 1 000 000 ₽.")])
    warranty_months = IntegerField("Гарантия, мес.", validators=[
        InputRequired("Укажите срок."), NumberRange(0, 36, "От 0 до 36.")])
    is_active = BooleanField("Показывать в каталоге", default=True)
