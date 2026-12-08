"""Собирает три входных примера через тот же опрос и конструктор, что и интерфейс.

Запуск: python3 tools/build_examples.py  (перезаписывает data/examples/*.json)
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from archlab import service as S  # noqa: E402
from archlab.storage import EXAMPLES_DIR  # noqa: E402


def A(name, category, owner, props, storage, readers, retention, impact, value=""):
    return {"name": name, "category": category, "owner": owner, "properties": props, "storage": storage,
            "readers": readers, "retention": retention, "impact": impact, "value": value}


def build(pid, name, form, answers, draft_ops=()):
    p = S.create(name, pid)
    S.start(p, form)
    for qid, val in answers:
        if val == "?":
            S.answer(p, qid, unknown=True)
        else:
            S.answer(p, qid, val)
    for op in draft_ops:
        S.edit(p, "draft", op)
    p["answer_log"] = p["answer_log"]
    p.pop("meta", None)
    (EXAMPLES_DIR / f"{pid.lower()}.json").write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


shop = build("SHOP-ORBITA", "Интернет-магазин «Орбита»", {
    "purpose": "Интернет-магазин «Орбита»: каталог, корзина, оформление и оплата заказа, личный кабинет покупателя",
    "owner": "Руководитель интернет-магазина",
    "users": ["customers", "employees", "admins", "contractors"], "placement": "iaas", "public_web": True,
    "data_categories": ["public", "pd", "payment", "secrets", "logs"],
    "assets": [
        A("Каталог товаров", "public", "Отдел продаж", ["I", "A"], "БД (db)", "все посетители", "пока товар в продаже", "подмена цен, недоступность витрины", "основа продаж"),
        A("Заказы и адреса покупателей", "pd", "Отдел заказов", ["C", "I"], "БД (db)", "покупатель - свои; менеджеры заказов", "3 года", "раскрытие адресов, подмена заказа", "выполнение заказов"),
        A("Платёжный токен и статус оплаты", "payment", "Финансовый отдел", ["C", "I"], "БД (db)", "сервис заказов", "по договору с провайдером", "ложный статус оплаты", "расчёты"),
        A("Ключ платёжного API", "secrets", "Ведущий разработчик", ["C"], "хранилище секретов", "svc_app", "до ротации, 90 дней", "платежи от имени магазина", "работа оплаты"),
        A("Учётные данные покупателей (хеш Argon2id)", "credentials", "Ведущий разработчик", ["C", "I"], "БД (db)", "сервис входа", "пока активна учётная запись", "вход под чужим именем", "личный кабинет"),
        A("Журналы событий", "logs", "Отдел ИБ", ["I", "A"], "SIEM", "отдел ИБ", "1 год", "невозможно расследование", "расследование"),
        A("Резервная копия БД", "backup", "Ответственный за копии", ["C", "A"], "хранилище копий", "ответственный за копии", "30 дней", "потеря заказов или раскрытие всей базы", "восстановление"),
    ]}, [
    ("tls_termination", "waf"), ("public_ops", ["browse", "register", "order", "own_records"]),
    ("availability_critical", True), ("inline_blocking", False),
    ("sensitive_readers", "покупатель - только свои заказы; менеджеры заказов - заказы в работе"),
    ("retention", "3 года для заказов"), ("has_db", True), ("staff_direct_db", False),
    ("admin_remote", True), ("admin_source", "home_internet"), ("admin_method", "vpn_bastion"), ("admin_mfa", True),
    ("admin_targets", ["app", "db", "backup"]), ("contractor", True), ("contractor_term", "до 31.03.2027"),
    ("contractor_revocation", True), ("cloud_owner", "Руководитель интернет-магазина"), ("payment", True),
    ("payment_boundary", "redirect"), ("payment_secret_storage", "vault"), ("file_upload", False),
    ("remote_workers", False), ("updates_owner", "Администратор (ОС и приложение), провайдер IaaS (оборудование)"),
    ("central_logging", True), ("logs_readers", "отдел ИБ"), ("backup", True), ("backup_delete_role", "separate"),
    ("restore_tested", True), ("rpo_hours", 24), ("rto_hours", 4)],
    draft_ops=[
        {"op": "add_node", "type": "users", "zone": "internet", "label": "Покупатели"},
        {"op": "add_node", "type": "firewall", "zone": "perimeter1", "label": "Внешний firewall"},
        {"op": "add_node", "type": "reverse_proxy", "zone": "dmz", "label": "Веб-вход (reverse proxy)"},
        {"op": "add_node", "type": "app", "zone": "internal", "subzone": "app", "label": "Приложение / API"},
        {"op": "add_node", "type": "db", "zone": "dmz", "label": "База данных"},
        {"op": "add_link", "src": "users", "dst": "fw_ext", "protocol": "HTTPS", "port": 443, "tls": True, "tls_termination": "proxy", "purpose": "пользовательский веб-запрос", "basis": "черновик: публичный вход"},
        {"op": "add_link", "src": "fw_ext", "dst": "proxy", "protocol": "HTTPS", "port": 443, "tls": True, "tls_termination": "proxy", "purpose": "пользовательский веб-запрос", "basis": "черновик: публичный вход"},
        {"op": "add_link", "src": "proxy", "dst": "app", "protocol": "HTTPS", "port": 8443, "tls": True, "purpose": "передача операции приложению", "basis": "черновик"},
        {"op": "add_link", "src": "app", "dst": "db", "protocol": "PostgreSQL", "port": 5432, "tls": None, "purpose": "чтение и запись заказов", "data": ["A02"], "basis": "черновик"},
    ])

video = build("VIDEO-PROC", "Сервис видеообработки", {
    "purpose": "Сервис видеообработки: пользователи загружают ролики, сервис перекодирует их и публикует результат",
    "owner": "Продуктовая команда видеосервиса",
    "users": ["customers", "admins"], "placement": "paas", "public_web": True,
    "data_categories": ["public", "pd", "secrets", "logs"],
    "assets": [
        A("Загруженные ролики (до проверки)", "pd", "Продуктовая команда", ["C", "I"], "файловое хранилище, карантин", "обработчик", "7 дней", "раскрытие личных видео", "сырьё для обработки"),
        A("Опубликованные ролики", "public", "Продуктовая команда", ["I", "A"], "файловое хранилище", "все посетители", "пока опубликован", "подмена контента", "основной продукт"),
        A("Аккаунты пользователей", "credentials", "Продуктовая команда", ["C", "I"], "БД платформы", "сервис входа", "пока активна учётная запись", "вход под чужим именем"),
        A("Ключ API платформы", "secrets", "Ведущий разработчик", ["C"], "хранилище секретов", "svc_app", "до ротации", "управление ресурсами от имени сервиса"),
        A("Журналы", "logs", "Ответственный за эксплуатацию", ["I"], "SIEM", "эксплуатация", "6 месяцев", "невозможно расследование"),
        A("Резервная копия метаданных", "backup", "Ответственный за эксплуатацию", ["C", "A"], "хранилище копий", "ответственный за копии", "14 дней", "потеря каталога роликов"),
    ]}, [
    ("tls_termination", "provider"), ("public_ops", ["browse", "register", "upload", "own_records"]),
    ("availability_critical", False), ("inline_blocking", False), ("sensitive_readers", "владелец ролика и обработчик"),
    ("retention", "7 дней до публикации"), ("has_db", True), ("staff_direct_db", False),
    ("admin_remote", True), ("admin_source", "home_internet"), ("admin_method", "bastion"), ("admin_mfa", "?"),
    ("admin_targets", ["app", "db"]), ("cloud_owner", "?"), ("payment", False), ("file_upload", True),
    ("upload_processor", "isolated"), ("updates_owner", "провайдер PaaS (платформа), команда (код и зависимости)"),
    ("central_logging", True), ("logs_readers", "эксплуатация"), ("backup", True), ("backup_delete_role", "separate"),
    ("restore_tested", "?"), ("rpo_hours", 24), ("rto_hours", 8)])

med = build("MED-PORTAL", "Медицинский портал", {
    "purpose": "Медицинский портал: запись на приём и просмотр пациентом своих медицинских записей",
    "owner": "Заместитель главного врача по ИТ",
    "users": ["patients", "employees", "admins", "contractors"], "placement": "onprem", "public_web": True,
    "data_categories": ["pd", "medical", "logs"],
    "assets": [
        A("Записи на приём", "pd", "Регистратура", ["C", "I", "A"], "БД (db)", "пациент - свои; регистратура", "1 год", "срыв приёма, раскрытие ФИО", "запись к врачу"),
        A("Медицинские записи пациентов", "medical", "Главный врач", ["C", "I"], "БД (db)", "пациент - свои; лечащий врач", "25 лет", "раскрытие диагнозов", "лечение"),
        A("Учётные данные пациентов", "credentials", "Отдел ИТ", ["C", "I"], "БД (db)", "сервис входа", "пока активна учётная запись", "вход под чужим именем"),
        A("Журналы", "logs", "Отдел ИТ", ["I", "A"], "SIEM", "отдел ИТ", "1 год", "невозможно расследование"),
        A("Резервная копия БД", "backup", "Отдел ИТ", ["C", "A"], "хранилище копий", "администратор", "30 дней", "потеря медицинских записей"),
    ]}, [
    ("tls_termination", "reverse_proxy"), ("public_ops", ["register", "order", "own_records"]),
    ("availability_critical", True), ("inline_blocking", True), ("sensitive_readers", "пациент и лечащий врач"),
    ("retention", "25 лет для медицинских записей"), ("has_db", True), ("staff_direct_db", True),
    ("admin_remote", True), ("admin_source", "contractor_net"), ("admin_method", "public_panel"), ("admin_mfa", False),
    ("admin_targets", ["app", "db"]), ("contractor", True), ("contractor_term", "до 30.06.2027"),
    ("contractor_revocation", False), ("payment", False), ("file_upload", False), ("remote_workers", False),
    ("updates_owner", "подрядчик сопровождения"), ("central_logging", True), ("logs_readers", "отдел ИТ"),
    ("backup", True), ("backup_delete_role", "same_admin"), ("restore_tested", False), ("rpo_hours", 4), ("rto_hours", 2)])

for p in (shop, video, med):
    print(p["id"], len(p["answers"]), "draft nodes:", len(p["versions"]["draft"]["nodes"]))
