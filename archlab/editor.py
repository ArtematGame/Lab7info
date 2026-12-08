"""Ручной конструктор: операции над версией архитектуры (не зависят от экрана)."""

from archlab.catalog import items as catalog_items
from archlab.models import ZONES, SUBZONES, LAYERS, TRANSPORTS, PROTOCOLS, link_id, node_index, free_slot


class EditError(ValueError):
    pass


def _free_id(arch, base):
    ids = {n["id"] for n in arch["nodes"]}
    if base not in ids:
        return base
    k = 2
    while f"{base}-{k}" in ids:
        k += 1
    return f"{base}-{k}"


DEFAULT_IDS = {"users": "users", "admin_ws": "admin_ws", "firewall": "fw_ext", "reverse_proxy": "proxy", "waf": "waf",
               "app": "app", "db": "db", "vpn": "vpn", "bastion": "bastion", "ids": "ids", "ips": "ips", "siem": "siem",
               "anti_ddos": "anti_ddos", "secrets": "secrets", "backup": "backup", "router": "router", "idp": "idp",
               "file_storage": "file_storage", "worker": "worker", "payment_provider": "payment_provider", "saas_provider": "saas_provider"}


def placement_notes(node):
    """Подсказки о возможной ошибке размещения: черновик сохраняется, замечание видно."""
    cat = catalog_items()[node["type"]]
    notes = []
    if node["zone"] not in cat["zones"]:
        notes.append(f"{cat['name']} обычно размещают в зонах {', '.join(cat['zones'])}, а не в {node['zone']}")
    if cat["role"] == "data_store" and node["zone"] in ("internet", "perimeter1", "dmz"):
        notes.append("хранилище данных в публичной зоне: данные окажутся рядом с узлами, принимающими запросы из интернета")
    if node["type"] == "firewall" and node["zone"] == "perimeter2":
        node.setdefault("label", "Внутренний firewall")
    return notes


def apply_op(arch, op):
    """Изменяет arch на месте. Возвращает текст результата и замечания."""
    kind = op.get("op")
    cat = catalog_items()
    nodes = node_index(arch)
    if kind == "add_node":
        t = op.get("type")
        if t not in cat:
            raise EditError(f"тип {t!r} отсутствует в каталоге")
        zone = op.get("zone")
        if zone not in ZONES:
            raise EditError(f"зона {zone!r} не из {ZONES}")
        if t == "firewall" and zone == "perimeter2":
            base = "fw_int"
        else:
            base = DEFAULT_IDS.get(t, t)
        nid = op.get("id") or _free_id(arch, base)
        if nid in nodes:
            raise EditError(f"узел {nid} уже существует")
        sub = (op.get("subzone") if op.get("subzone") in SUBZONES else "app") if zone == "internal" else None
        x, y = free_slot(arch, zone, sub)
        n = {"id": nid, "type": t, "zone": zone, "label": op.get("label") or cat[t]["name"], "props": {}, "basis": "manual",
             "x": op.get("x", x), "y": op.get("y", y)}
        if sub:
            n["subzone"] = sub
        arch["nodes"].append(n)
        return {"result": f"добавлен {nid}", "notes": placement_notes(n), "id": nid}
    if kind == "move_node":
        n = nodes.get(op.get("id"))
        if not n:
            raise EditError(f"узел {op.get('id')!r} не найден")
        if op.get("zone") not in ZONES:
            raise EditError(f"зона {op.get('zone')!r} не из {ZONES}")
        n["zone"] = op["zone"]
        if n["zone"] == "internal":
            n["subzone"] = op.get("subzone") if op.get("subzone") in SUBZONES else n.get("subzone", "app")
        else:
            n.pop("subzone", None)
        if "x" in op and "y" in op:
            n["x"], n["y"] = op["x"], op["y"]
        else:
            n["x"], n["y"] = free_slot(arch, n["zone"], n.get("subzone"), ignore=n["id"])
        return {"result": f"{n['id']} -> {n['zone']}", "notes": placement_notes(n)}
    if kind == "remove_node":
        nid = op.get("id")
        if nid not in nodes:
            raise EditError(f"узел {nid!r} не найден")
        before = len(arch["links"])
        arch["nodes"] = [n for n in arch["nodes"] if n["id"] != nid]
        arch["links"] = [l for l in arch["links"] if nid not in (l["src"], l["dst"])]
        fixed = 0
        for l in arch["links"]:
            if l.get("tls_termination") == nid:
                # точка завершения TLS удалена: канал считается защищённым до получателя, нужно перепроверить
                l["tls_termination"] = l["dst"]
                fixed += 1
        notes = [f"у {fixed} связей точка завершения TLS перенесена на получателя - перепроверьте"] if fixed else []
        return {"result": f"удалён {nid} и связанных связей: {before - len(arch['links'])}", "notes": notes}
    if kind == "update_node":
        n = nodes.get(op.get("id"))
        if not n:
            raise EditError(f"узел {op.get('id')!r} не найден")
        if "label" in op:
            if not str(op["label"]).strip():
                raise EditError("подпись не может быть пустой")
            n["label"] = op["label"]
        if "props" in op and isinstance(op["props"], dict):
            n.setdefault("props", {}).update(op["props"])
        return {"result": f"обновлён {n['id']}", "notes": placement_notes(n)}
    if kind == "add_link":
        src, dst = op.get("src"), op.get("dst")
        for end in (src, dst):
            if end not in nodes:
                raise EditError(f"узел {end!r} не найден")
        if src == dst:
            raise EditError("связь узла с самим собой")
        port = op.get("port")
        if type(port) is not int or not 1 <= port <= 65535:
            raise EditError(f"порт должен быть целым 1-65535, получено {port!r}")
        transport = op.get("transport", "tcp")
        if transport not in TRANSPORTS:
            raise EditError(f"транспорт {transport!r} не из {TRANSPORTS}")
        protocol = op.get("protocol", "HTTPS")
        if protocol not in PROTOCOLS:
            raise EditError(f"протокол {protocol!r} не поддерживается")
        layer = op.get("layer", "network")
        if layer not in LAYERS:
            raise EditError(f"слой {layer!r} не из {LAYERS}")
        tls = op.get("tls", None)
        if tls is not None and type(tls) is not bool:
            raise EditError(f"tls должно быть true/false/null, получено {tls!r}")
        lid = link_id(src, dst, port, layer)
        if any(l["id"] == lid for l in arch["links"]):
            raise EditError(f"связь {lid} уже есть")
        arch["links"].append({"id": lid, "src": src, "dst": dst, "initiator": src, "protocol": protocol, "transport": transport,
                              "port": port, "purpose": op.get("purpose") or "не указано", "data": list(op.get("data", [])),
                              "tls": tls, "tls_termination": op.get("tls_termination") or (dst if tls else None),
                              "layer": layer, "basis": op.get("basis", "")})
        return {"result": f"добавлена связь {lid}", "notes": [] if op.get("basis") else ["у связи нет основания (CHK04)"], "id": lid}
    if kind == "remove_link":
        lid = op.get("id")
        if not any(l["id"] == lid for l in arch["links"]):
            raise EditError(f"связь {lid!r} не найдена")
        arch["links"] = [l for l in arch["links"] if l["id"] != lid]
        return {"result": f"удалена связь {lid}", "notes": []}
    if kind == "update_link":
        l = next((l for l in arch["links"] if l["id"] == op.get("id")), None)
        if not l:
            raise EditError(f"связь {op.get('id')!r} не найдена")
        for f in ("purpose", "basis", "data", "tls", "tls_termination"):
            if f in op:
                if f == "tls" and op[f] is not None and type(op[f]) is not bool:
                    raise EditError("tls должно быть true/false/null")
                l[f] = op[f]
        return {"result": f"обновлена связь {l['id']}", "notes": []}
    if kind == "set_permission":
        for f in ("subject", "operation", "object", "scope"):
            if not op.get(f):
                raise EditError(f"не указано поле {f}")
        pid = f"{op['subject']}:{op['operation']}:{op['object']}"
        arch["permissions"] = [p for p in arch["permissions"] if p["id"] != pid]
        arch["permissions"].append({"id": pid, "subject": op["subject"], "operation": op["operation"], "object": op["object"],
                                    "scope": op["scope"], "basis": op.get("basis", "manual"), "note": op.get("note", "")})
        arch["permissions"].sort(key=lambda p: p["id"])
        return {"result": f"право {pid}", "notes": []}
    if kind == "remove_permission":
        arch["permissions"] = [p for p in arch["permissions"] if p["id"] != op.get("id")]
        return {"result": f"удалено право {op.get('id')}", "notes": []}
    raise EditError(f"неизвестная операция {kind!r}")
