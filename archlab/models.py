"""Единая модель проекта: используется опросом, конструктором, генератором, анализом и карточкой."""

import copy
import hashlib
import json
import re

SCHEMA = "archlab-project/1"
ZONES = ["internet", "perimeter1", "dmz", "perimeter2", "internal"]
ZONE_LABELS = {"internet": "Internet", "perimeter1": "Периметр № 1", "dmz": "DMZ",
               "perimeter2": "Периметр № 2", "internal": "Internal"}
SUBZONES = ["app", "data", "mgmt"]
# Геометрия холста конструктора (только для рисования; логика использует zone/subzone)
ZONE_X = {"internet": 0, "perimeter1": 190, "dmz": 380, "perimeter2": 580, "internal": 760}
ZONE_W = {"internet": 190, "perimeter1": 190, "dmz": 200, "perimeter2": 180, "internal": 350}
CANVAS_W, CANVAS_H = 1110, 700
SUBZONE_Y = {"app": (50, 260), "data": (260, 470), "mgmt": (470, 690)}
SUBZONE_LABELS = {"app": "приложения", "data": "данные", "mgmt": "управление"}
LAYERS = ["network", "admin", "logs", "backup"]
LAYER_LABELS = {"network": "сетевые связи", "admin": "административный путь", "logs": "журналы", "backup": "копии"}
TRANSPORTS = ["tcp", "udp"]
PROTOCOLS = ["HTTPS", "HTTP", "PostgreSQL", "SSH", "WireGuard", "Syslog-TLS", "SPAN", "SMB", "RDP", "DNS", "SMTP", "Modbus", "WireGuard/SSH"]
CATEGORIES = ["public", "pd", "medical", "payment", "secrets", "credentials", "logs", "config", "backup", "process"]
CATEGORY_LABELS = {"public": "публичный контент", "pd": "персональные данные", "medical": "медицинские данные",
                   "payment": "платёжные данные/токен", "secrets": "секрет/ключ API", "credentials": "учётные данные",
                   "logs": "журналы", "config": "конфигурация", "backup": "резервная копия", "process": "параметры процесса"}
SENSITIVE = {"pd", "medical", "payment", "secrets", "credentials", "backup"}
PROPERTIES = ["C", "I", "A"]
SCOPES = ["own", "all"]
OPERATIONS = ["read", "write", "delete", "admin"]
VERSION_NAMES = ["draft", "proposed", "final"]
STANDARD_IDENTITIES = [
    {"id": "role_customer", "name": "Пользователь (своя учётная запись)", "kind": "user"},
    {"id": "role_admin", "name": "Администратор системы", "kind": "admin"},
    {"id": "role_backup", "name": "Ответственный за копии", "kind": "admin"},
    {"id": "role_contractor", "name": "Подрядчик (срочный доступ)", "kind": "admin"},
    {"id": "svc_app", "name": "Сервисная учётная запись приложения", "kind": "service"},
    {"id": "svc_worker", "name": "Сервисная учётная запись обработчика", "kind": "service"},
    {"id": "svc_backup", "name": "Агент резервного копирования", "kind": "service"},
]
NODE_IDENTITY = {"app": "svc_app", "worker": "svc_worker", "backup": "svc_backup"}


def empty_arch():
    return {"nodes": [], "links": [], "permissions": [], "notes": []}


def new_project(name, pid=None):
    pid = pid or "PRJ-" + re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").upper()[:24] or "PRJ-NEW"
    return {
        "schema": SCHEMA, "id": pid, "name": name, "version": 1,
        "purpose": "", "constraints": [], "owner": "",
        "assets": [], "users": [], "identities": copy.deepcopy(STANDARD_IDENTITIES),
        "answers": {}, "answer_log": [],
        "versions": {"draft": empty_arch(), "proposed": None, "final": None},
        "decisions": [], "excluded": [], "conflicts": [], "review": {},
        "stale": {"proposed": False, "final": False},
        "meta": {},
    }


def link_id(src, dst, port, layer="network"):
    return f"{src}->{dst}:{port}" + ("" if layer == "network" else f"/{layer}")


def node_index(arch):
    return {n["id"]: n for n in arch["nodes"]}


def zone_idx(zone):
    return ZONES.index(zone) if zone in ZONES else -1


def canonical(obj):
    """Канонический JSON для хешей и сравнения."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def analytic_part(project):
    """Воспроизводимая часть проекта (без времени запуска)."""
    p = copy.deepcopy(project)
    p.pop("meta", None)
    return p


def assets_by_category(project, categories):
    cats = set(categories)
    return [a["id"] for a in project.get("assets", []) if a.get("category") in cats]


def free_slot(arch, zone, subzone=None, ignore=None):
    """Свободная позиция в зоне для нового или перенесённого узла (только для рисования)."""
    taken = [(n["x"], n["y"]) for n in arch["nodes"] if n.get("id") != ignore and "x" in n]
    if zone == "internal":
        y1, _ = SUBZONE_Y.get(subzone or "app", SUBZONE_Y["app"])
        cands = [(ZONE_X["internal"] + 15 + c * 165, y1 + 30 + r * 70) for r in range(3) for c in range(2)]
    else:
        cands = [(ZONE_X[zone] + (ZONE_W[zone] - 150) // 2, 90 + k * 86) for k in range(7)]
    for x, y in cands:
        if all(abs(x - tx) > 60 or abs(y - ty) > 40 for tx, ty in taken):
            return x, y
    return cands[-1]
