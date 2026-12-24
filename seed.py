"""Синтетические данные: 5200 заявок, каталог, клиенты, специалисты, талоны.

Город, улицы и люди вымышлены. Реальные адреса в учебной базе не используются.
"""
import random
import secrets
from datetime import datetime, time, timedelta
from decimal import Decimal
from pathlib import Path

from flask import current_app

from app import domain as d
from app.crypto import access_code_hash, email_index, group_code, hash_password, random_code
from app.models import AddressAccess, Order, OrderPest, Pest, User, db
from app.security import audit
from app.services import _erase, _set_confidential, issue_warranty

ORDERS = 5200
DEMO_FILE = Path(__file__).resolve().parent / "demo_accounts.txt"

# код, название, группа, опасность, цена, гарантия, описание, способ, подготовка
PESTS = [
    ("ТР", "Тараканы", "Насекомые", 2, 2200, 12,
     "Рыжие и чёрные тараканы. Живут у тепла и воды, переносят кишечные инфекции, быстро расселяются по вентиляции.",
     "Гелевые приманки и мелкодисперсное распыление по стыкам, плинтусам и коммуникациям.",
     "Уберите продукты и посуду в закрытые шкафы, освободите доступ к плинтусам и под мойку."),
    ("КЛ", "Постельные клопы", "Насекомые", 2, 3200, 12,
     "Прячутся в швах матрасов и мебели, питаются кровью ночью. Без обработки всего помещения возвращаются.",
     "Прогрев горячим туманом и барьерная обработка мебели, повтор через 14 дней при необходимости.",
     "Постирайте бельё при 60 °C, отодвиньте кровати от стен, разберите ящики."),
    ("МР", "Муравьи", "Насекомые", 1, 1900, 6,
     "Домашние муравьи идут от гнезда по постоянным тропам, поэтому важно уничтожить матку.",
     "Отравленные приманки на тропах: рабочие муравьи сами доставляют состав в гнездо.",
     "Не смывайте тропы за сутки до визита, иначе специалист не найдёт гнездо."),
    ("БЛ", "Блохи", "Насекомые", 2, 2100, 6,
     "Приходят из подвалов и с животными. Личинки месяцами выживают в щелях пола.",
     "Обработка пола и мягкой мебели инсектицидом с регулятором роста личинок.",
     "Пропылесосьте ковры, вынесите мешок с пылью, обработайте животных у ветеринара."),
    ("ГР", "Крысы и мыши", "Грызуны", 3, 3500, 12,
     "Портят продукты и проводку, переносят лептоспироз и геморрагическую лихорадку.",
     "Опечатанные приманочные станции, ловушки и заделка входов металлической сеткой.",
     "Уберите корм животных и отходы, покажите специалисту, где видели следы."),
    ("ОС", "Осы и шершни", "Насекомые", 3, 2800, 3,
     "Гнёзда под крышей и на балконе опасны для аллергиков, рой защищает их при любом шуме.",
     "Обработка гнезда в защитном костюме в сумерках, затем снятие и вывоз.",
     "Закройте окна, не подходите к гнезду и не пытайтесь его сбить."),
    ("КЩ", "Клещи на участке", "Клещи", 3, 2600, 3,
     "Иксодовые клещи в траве переносят энцефалит и боррелиоз. Обработка нужна до сезона и в его середине.",
     "Акарицидная обработка травы и кустарника по периметру и вдоль дорожек.",
     "Скосите траву за два дня, уберите игрушки и посуду с участка."),
    ("МЛ", "Моль", "Насекомые", 1, 1800, 6,
     "Пищевая моль портит крупы, платяная портит шерсть и мех. Вредят личинки, а не бабочки.",
     "Феромонные ловушки и обработка шкафов малотоксичным составом.",
     "Выбросьте заражённые крупы, освободите шкафы от одежды и продуктов."),
    ("ПЛ", "Плесень и грибок", "Микроорганизмы", 2, 3000, 6,
     "Споры вызывают аллергию и болезни дыхания. Появляется там, где сыро и плохо проветривается.",
     "Фунгицидная обработка, удаление налёта и озонирование помещения.",
     "Освободите поражённые стены, по возможности устраните протечку."),
    ("ДЗ", "Бактерии и вирусы", "Микроорганизмы", 2, 2400, 0,
     "Дезинфекция после болезни, затопления или по предписанию. Гарантия на неё не выдаётся.",
     "Холодный туман с дезинфектантом широкого спектра и протирка контактных поверхностей.",
     "Уберите продукты и личные вещи, на время обработки выведите людей и животных."),
]

STREETS = ["Кленовая", "Мельничная", "Тихая", "Озёрная", "Каштановая", "Ткацкая", "Гончарная",
           "Маячная", "Рябиновая", "Вишнёвая", "Кузнечная", "Полевая", "Яблоневая", "Речная"]
NAMES = ["Анна", "Игорь", "Мария", "Олег", "Елена", "Павел", "Ирина", "Денис", "Ольга", "Сергей",
         "Татьяна", "Роман", "Юлия", "Антон", "Вера", "Кирилл"]
DETAILS = ["Второй подъезд, третий этаж", "Служебный вход со двора", "Код на двери у консьержа", "", ""]
COMMENTS = ["Прошу приехать после закрытия зала", "Есть кошка, закроем в комнате",
            "Видели несколько раз за неделю", "", "", ""]

# Сезонность: месяц -> во сколько раз чаще обращаются
SEASON = {
    "ОС": {5: 2, 6: 4, 7: 6, 8: 6, 9: 3}, "КЩ": {4: 5, 5: 7, 6: 5, 7: 3, 8: 2},
    "МР": {4: 2, 5: 3, 6: 3, 7: 2}, "ГР": {9: 2, 10: 3, 11: 3, 12: 2}, "БЛ": {7: 2, 8: 3, 9: 2},
}
WEIGHT = {"ТР": 26, "КЛ": 22, "МР": 9, "БЛ": 7, "ГР": 16, "ОС": 2, "КЩ": 2, "МЛ": 6, "ПЛ": 7, "ДЗ": 6}
OUTDOOR = {"КЩ"}
OBJECT_WEIGHTS = {"flat": 38, "house": 14, "cafe": 16, "hotel": 8, "shop": 8, "office": 7,
                  "warehouse": 5, "social": 4}
AREAS = {"flat": (28, 110), "house": (70, 260), "cafe": (60, 320), "hotel": (150, 900),
         "shop": (40, 400), "office": (30, 350), "warehouse": (200, 1800), "social": (150, 900)}


def seed_catalog() -> list[Pest]:
    fields = ("code", "name", "category", "hazard", "base_price", "warranty_months",
              "description", "method", "preparation")
    pests = [Pest(**dict(zip(fields, row))) for row in PESTS]
    db.session.add_all(pests)
    db.session.flush()
    return pests


def _user(rnd, email, role, password_hash="!", age=420) -> User:
    return User(
        email=email, email_bidx=email_index(email), name=rnd.choice(NAMES),
        phone=f"+7900{rnd.randrange(10**7):07d}", password_hash=password_hash, role=role,
        created_at=d.utcnow() - timedelta(days=age),
    )


def seed_users(rnd) -> tuple[list[User], list[User], list[str]]:
    lines = ["Демонстрационные учётные записи (пароли случайные, созданы на этом компьютере)", ""]
    demo = {}
    for role, email in ((d.ROLE_ADMIN, "admin@dez.example"), (d.ROLE_EMPLOYEE, "master@dez.example"),
                        (d.ROLE_EMPLOYEE, "master2@dez.example"), (d.ROLE_CLIENT, "client@dez.example")):
        password = f"{secrets.choice('ABCDEFGH')}{random_code(9).lower()}{secrets.randbelow(90) + 10}"
        demo[email] = _user(rnd, email, role, hash_password(password))
        lines.append(f"{d.ROLES[role]:<15} {email:<22} {password}")
    # У остальных «!» вместо хеша: войти под синтетическими людьми нельзя
    masters = [demo["master@dez.example"], demo["master2@dez.example"]] + [
        _user(rnd, f"worker{i}@dez.example", d.ROLE_EMPLOYEE) for i in range(3, 13)]
    clients = [demo["client@dez.example"]] + [
        _user(rnd, f"user{i}@mail.example", d.ROLE_CLIENT, age=rnd.randrange(5, 420)) for i in range(1, 400)]
    db.session.add_all([demo["admin@dez.example"], *masters, *clients])
    db.session.flush()
    return masters, clients, lines


def _pick_pests(rnd, pests, month, object_type) -> list[Pest]:
    pool = [p for p in pests if p.code not in OUTDOOR or object_type == "house"]
    weights = [WEIGHT[p.code] * SEASON.get(p.code, {}).get(month, 1) for p in pool]
    chosen = {p.id: p for p in rnd.choices(pool, weights, k=rnd.choices([1, 2, 3], [74, 21, 5])[0])}
    return list(chosen.values())


def seed_orders(rnd, pests, masters, clients) -> list[str]:
    now, today = d.utcnow(), d.local_today()
    retention = current_app.config["ADDRESS_RETENTION_DAYS"]
    guest_lines, batch = [], []
    for i in range(ORDERS):
        progress = i / ORDERS
        created = now - timedelta(days=425 * (1 - progress) ** 1.15, minutes=rnd.randrange(600))
        object_type = rnd.choices(list(OBJECT_WEIGHTS), OBJECT_WEIGHTS.values())[0]
        # Заведения чаще вызывают анонимно
        anonymous = rnd.random() < (0.72 if object_type in ("cafe", "hotel", "shop") else 0.38)
        visit = created.astimezone(d.LOCAL_TZ).date() + timedelta(days=rnd.randrange(1, 8))
        chosen = _pick_pests(rnd, pests, created.month, object_type)
        area = rnd.randint(*AREAS[object_type])
        slot = rnd.choices(list(d.SLOTS), [3, 3, 3, 5 if object_type in ("cafe", "hotel", "shop") else 0.3])[0]
        number, code = f"DS-{random_code(8)}", random_code(12)
        order = Order(
            number=number, is_anonymous=anonymous,
            client_id=None if anonymous else rnd.choice(clients[:1] * 4 + clients).id,
            access_code_hash=access_code_hash(number, code) if anonymous else None,
            object_type=object_type, district=rnd.choices(d.DISTRICTS, [30, 22, 20, 15, 13])[0],
            area=area, visit_date=visit, slot=slot, discreet=anonymous or rnd.random() < 0.5,
            created_at=created, status=d.NEW, price=Decimal(0),
        )
        _set_confidential(order, {
            "street": f"ул. {rnd.choice(STREETS)}", "house": str(rnd.randrange(1, 140)),
            "flat": str(rnd.randrange(1, 180)) if object_type in ("flat", "office") else "",
            "details": rnd.choice(DETAILS), "comment": rnd.choice(COMMENTS),
            "contact": f"+7900{rnd.randrange(10**7):07d}" if rnd.random() < 0.7 else "",
        })
        order.items = [
            OrderPest(pest=p, price=d.price_for(p.base_price, object_type, area, slot),
                      warranty_months=p.warranty_months) for p in chosen]
        order.price = sum(item.price for item in order.items)

        if visit < today:
            if rnd.random() < 0.13:
                order.status, order.specialist_id = d.CANCELLED, None
                _erase(order)
                order.address_purged_at, order.address_fp = created + timedelta(hours=5), None
            else:
                master = rnd.choice(masters)
                done = datetime.combine(visit, time(rnd.randrange(9, 20), rnd.randrange(60)), d.LOCAL_TZ)
                order.status, order.specialist_id, order.completed_at = d.DONE, master.id, done
                if any(item.warranty_months for item in order.items):
                    issue_warranty(order, visit)
                order.accesses = [AddressAccess(user_id=master.id, reason=rnd.choice(["visit", "route"]),
                                                created_at=done - timedelta(hours=2))]
                if done < now - timedelta(days=retention):
                    _erase(order)
                    order.address_purged_at = done + timedelta(days=retention)
        elif rnd.random() < 0.45:
            # Первые назначенные заявки достаются демо-специалисту: их видно сразу после входа
            order.status, order.specialist_id = d.ASSIGNED, rnd.choice(masters[:1] * 4 + masters).id
        if anonymous and order.status == d.DONE and order.has_address and len(guest_lines) < 3:
            guest_lines.append(f"Выполненная анонимная заявка: номер {number}, код {group_code(code)}")
        batch.append(order)
        if len(batch) == 1000:
            db.session.add_all(batch)
            db.session.flush()
            batch = []
    db.session.add_all(batch)
    db.session.flush()
    return guest_lines


def run():
    rnd = random.Random(20261224)
    pests = seed_catalog()
    masters, clients, lines = seed_users(rnd)
    guests = seed_orders(rnd, pests, masters, clients)
    audit("SEED", f"Загружены синтетические данные: заявок {ORDERS}", commit=False)
    # Файл пишется до фиксации: если запись не удалась, база останется пустой
    DEMO_FILE.write_text("\n".join([*lines, "", *guests, ""]), encoding="utf-8-sig")
    db.session.commit()
