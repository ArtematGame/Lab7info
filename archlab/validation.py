"""Проверка входа: структура, типы, уникальность id, ссылки, порты.

Уровни: error - ошибочный вход (проект не принимается как проверенный),
unknown - сведений нет, warning - архитектурные замечания выдаёт analysis.py.
"""

from archlab.catalog import catalog_types
from archlab.models import (ZONES, SUBZONES, LAYERS, TRANSPORTS, PROTOCOLS, CATEGORIES, PROPERTIES,
                            SCOPES, OPERATIONS, VERSION_NAMES, SCHEMA)
from archlab.questionnaire import load_questions, check_value


def _e(out, level, where, field, code, message):
    out.append({"level": level, "where": where, "field": field, "code": code, "message": message})


def _str(v):
    return type(v) is str and v.strip() != ""


def _required(out, where, obj, fields):
    ok = True
    if type(obj) is not dict:
        _e(out, "error", where, "-", "wrong_type", "ожидался объект JSON")
        return False
    for f in fields:
        if f not in obj:
            _e(out, "error", where, f, "missing_field", "обязательное поле отсутствует")
            ok = False
    return ok


def _unique(out, where, items, key="id"):
    seen = set()
    for it in items:
        if type(it) is dict and key in it:
            if it[key] in seen:
                _e(out, "error", f"{where}/{it[key]}", key, "duplicate_id", "идентификатор повторяется")
            seen.add(it[key])
    return seen


def validate_arch(arch, project_assets, identities, where, out):
    if not _required(out, where, arch, ["nodes", "links", "permissions"]):
        return
    types = catalog_types()
    nodes = arch["nodes"] if type(arch["nodes"]) is list else []
    ids = _unique(out, where + "/nodes", nodes)
    for n in nodes:
        w = f"{where}/nodes/{n.get('id', '?') if type(n) is dict else '?'}"
        if not _required(out, w, n, ["id", "type", "zone", "label"]):
            continue
        if not _str(n["id"]):
            _e(out, "error", w, "id", "wrong_type", "id должен быть непустой строкой")
        if n["type"] not in types:
            _e(out, "error", w, "type", "bad_type", f"тип {n['type']!r} отсутствует в каталоге")
        if n["zone"] not in ZONES:
            _e(out, "error", w, "zone", "bad_zone", f"зона {n['zone']!r} не из {ZONES}")
        if n.get("subzone") not in (None, *SUBZONES):
            _e(out, "error", w, "subzone", "bad_zone", f"подзона {n['subzone']!r} не из {SUBZONES}")
        for c in ("x", "y"):
            if c in n and type(n[c]) not in (int, float):
                _e(out, "error", w, c, "wrong_type", "координата должна быть числом")
    links = arch["links"] if type(arch["links"]) is list else []
    _unique(out, where + "/links", links)
    for l in links:
        w = f"{where}/links/{l.get('id', '?') if type(l) is dict else '?'}"
        if not _required(out, w, l, ["id", "src", "dst", "protocol", "transport", "port", "purpose", "data", "tls", "layer"]):
            continue
        for end in ("src", "dst"):
            if l[end] not in ids:
                _e(out, "error", w, end, "bad_reference", f"узел {l[end]!r} не существует")
        if l["transport"] not in TRANSPORTS:
            _e(out, "error", w, "transport", "bad_transport", f"транспорт {l['transport']!r} не из {TRANSPORTS}")
        if l["protocol"] not in PROTOCOLS:
            _e(out, "error", w, "protocol", "bad_protocol", f"протокол {l['protocol']!r} не из каталога протоколов")
        if type(l["port"]) is not int or not 1 <= l["port"] <= 65535:
            _e(out, "error", w, "port", "bad_port", f"порт должен быть целым 1-65535, получено {l['port']!r}")
        if l["tls"] is not None and type(l["tls"]) is not bool:
            _e(out, "error", w, "tls", "wrong_type", f"tls должно быть true/false/null, получено {l['tls']!r}")
        if l["tls"] is None:
            _e(out, "unknown", w, "tls", "unknown_value", "неизвестно, защищён ли канал")
        if l["layer"] not in LAYERS:
            _e(out, "error", w, "layer", "bad_layer", f"слой {l['layer']!r} не из {LAYERS}")
        if l.get("tls_termination") not in (None, *ids):
            _e(out, "error", w, "tls_termination", "bad_reference", f"узел завершения TLS {l['tls_termination']!r} не существует")
        if type(l["data"]) is not list:
            _e(out, "error", w, "data", "wrong_type", "data - список id активов")
        else:
            for a in l["data"]:
                if a not in project_assets:
                    _e(out, "error", w, "data", "bad_reference", f"актив {a!r} не существует")
    perms = arch["permissions"] if type(arch["permissions"]) is list else []
    _unique(out, where + "/permissions", perms)
    for p in perms:
        w = f"{where}/permissions/{p.get('id', '?') if type(p) is dict else '?'}"
        if not _required(out, w, p, ["id", "subject", "operation", "object", "scope"]):
            continue
        if p["subject"] not in identities:
            _e(out, "error", w, "subject", "bad_reference", f"идентичность {p['subject']!r} не существует")
        if p["object"] not in project_assets:
            _e(out, "error", w, "object", "bad_reference", f"актив {p['object']!r} не существует")
        if p["operation"] not in OPERATIONS:
            _e(out, "error", w, "operation", "bad_enum", f"операция {p['operation']!r} не из {OPERATIONS}")
        if p["scope"] not in SCOPES:
            _e(out, "error", w, "scope", "bad_enum", f"scope {p['scope']!r} не из {SCOPES}")


def validate_project(project):
    """Полная проверка проекта. Возвращает список замечаний уровня error/unknown."""
    out = []
    if not _required(out, "project", project, ["schema", "id", "name", "version", "assets", "answers", "versions"]):
        return out
    if project["schema"] != SCHEMA:
        _e(out, "error", "project", "schema", "bad_schema", f"ожидалась схема {SCHEMA}")
    if not _str(project["id"]):
        _e(out, "error", "project", "id", "wrong_type", "id проекта - непустая строка")
    if type(project["version"]) is not int or project["version"] < 1:
        _e(out, "error", "project", "version", "wrong_type", "версия - целое число от 1")
    assets = project["assets"] if type(project["assets"]) is list else []
    asset_ids = _unique(out, "assets", assets)
    for a in assets:
        w = f"assets/{a.get('id', '?') if type(a) is dict else '?'}"
        if not _required(out, w, a, ["id", "name", "owner", "category", "properties", "storage", "readers", "retention", "impact"]):
            continue
        if a["category"] not in CATEGORIES:
            _e(out, "error", w, "category", "bad_enum", f"категория {a['category']!r} не из {CATEGORIES}")
        if type(a["properties"]) is not list or any(x not in PROPERTIES for x in a["properties"]):
            _e(out, "error", w, "properties", "bad_enum", "свойства - список из C, I, A")
        for f in ("owner", "storage", "readers", "retention"):
            if a[f] is None:
                _e(out, "unknown", w, f, "unknown_value", "сведения не указаны")
    identities = {i["id"] for i in project.get("identities", []) if type(i) is dict and "id" in i}
    qs = {q["id"]: q for q in load_questions()}
    if type(project["answers"]) is not dict:
        _e(out, "error", "answers", "-", "wrong_type", "answers - объект {id вопроса: ответ}")
    else:
        for qid, a in project["answers"].items():
            w = f"answers/{qid}"
            if qid not in qs:
                _e(out, "error", w, "qid", "bad_reference", "вопрос не существует")
                continue
            if not _required(out, w, a, ["value", "unknown", "active"]):
                continue
            for f in ("unknown", "active"):
                if type(a[f]) is not bool:
                    _e(out, "error", w, f, "wrong_type", f"нужно true/false, получено {a[f]!r}")
            if a.get("unknown") is True:
                continue
            err = check_value(qs[qid], a["value"])
            if err:
                _e(out, "error", w, "value", "wrong_type", err)
    versions = project["versions"]
    if type(versions) is not dict:
        _e(out, "error", "versions", "-", "wrong_type", "versions - объект draft/proposed/final")
    else:
        for name in VERSION_NAMES:
            if versions.get(name) is not None:
                validate_arch(versions[name], asset_ids, identities, f"versions/{name}", out)
    return out


def errors_only(issues):
    return [i for i in issues if i["level"] == "error"]
