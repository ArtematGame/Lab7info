"""Генератор архитектуры по явным правилам data/rules.json и сравнение версий."""

import copy
import json

from archlab import DATA
from archlab.catalog import items as catalog_items, SECURITY_TOOLS
from archlab.conditions import evaluate, describe, qids, NA, UNANSWERED, UNKNOWN
from archlab.models import (empty_arch, link_id, assets_by_category, ZONES, SUBZONES, node_index, free_slot)
from archlab.questionnaire import getter, labels, visibility

_RULES = None
COL_W, ROW_H, TOP = 200, 86, 70
SUB_TOP = {"app": 60, "data": 270, "mgmt": 480}


def load_rules():
    global _RULES
    if _RULES is None:
        _RULES = json.loads((DATA / "rules.json").read_text(encoding="utf-8"))
    return _RULES


def _val_text(v):
    if v == NA:
        return "неприменимо"
    if v == UNANSWERED:
        return "нет ответа"
    if v == UNKNOWN:
        return "не знаю"
    if v is True:
        return "да"
    if v is False:
        return "нет"
    return v


def _resolve(value, get):
    """Значение может зависеть от ответа: {"by": qid, "map": {...}, "default": ...}."""
    if isinstance(value, dict) and "by" in value:
        a = get(value["by"])
        key = str(a).lower() if isinstance(a, bool) else a
        return value["map"].get(key, value.get("default"))
    return value


def _tls_points(chain_nodes, termination):
    """Узлы, на которых завершается TLS в цепочке веб-входа."""
    points = []
    if termination in chain_nodes:
        points.append(termination)
    if "waf" in chain_nodes and termination in chain_nodes and chain_nodes.index("waf") > chain_nodes.index(termination):
        points.append("waf")
    points.append(chain_nodes[-1])
    return points


def _ordered(order, nodes):
    """Узлы цепочки от Internet к Internal; внутри зоны - по порядку из rules.json."""
    seq = [n for n in order if n in nodes]
    return sorted(seq, key=lambda n: (ZONES.index(nodes[n]["zone"]), order.index(n)))


def generate(project):
    """Строит версию proposed. Возвращает (arch, decisions, excluded, conflicts)."""
    rules = load_rules()
    vis = visibility(project)
    get = getter(project, vis)
    lab = labels()
    arch = empty_arch()
    nodes, node_rules = {}, {}
    decisions, conflicts, applied = [], [], {}

    # 1. Узлы по правилам
    for r in rules["rules"]:
        res = evaluate(r["when"], get)
        if res is False:
            continue
        applied[r["id"]] = res
        for spec in r["nodes"]:
            if "when" in spec and evaluate(spec["when"], get) is False:
                continue
            nid = spec["id"]
            if nid not in nodes:
                n = {"id": nid, "type": spec["type"], "zone": _resolve(spec["zone"], get), "label": spec["label"],
                     "props": copy.deepcopy(spec.get("props", {})), "basis": r["id"]}
                if spec.get("subzone"):
                    n["subzone"] = spec["subzone"]
                if res is None:
                    n["assumption"] = True
                nodes[nid] = n
            node_rules.setdefault(nid, []).append(r["id"])
        if "marks" in r:
            for nid in r["marks"]["nodes"]:
                if nid in nodes:
                    nodes[nid]["props"]["mfa_required"] = True
        if "fail_mode" in r and "ips" in nodes:
            nodes["ips"]["props"]["fail_mode"] = _resolve(r["fail_mode"], get) or "не задан"
        if "conflict" in r:
            conflicts.append({**r["conflict"], "rule": r["id"]})
    if get("staff_direct_db") is True:
        conflicts.append({"id": "CF-DB", "rule": "R03", "text": "Прямой доступ всех сотрудников к БД противоречит ограничению полномочий: БД доступна только приложению",
                          "options": ["сотрудники работают через функции приложения", "отдельная роль только для чтения через bastion с журналом", "отказаться от ограничения (остаточный риск утечки всей таблицы)"]})
    arch["nodes"] = list(nodes.values())

    links = {}
    def add_link(src, dst, protocol, transport, port, purpose, cats, layer, tls, term, basis, egress=False):
        if src not in nodes or dst not in nodes:
            return None
        lid = link_id(src, dst, port, layer)
        if lid in links:
            return lid
        links[lid] = {"id": lid, "src": src, "dst": dst, "initiator": src, "protocol": protocol, "transport": transport,
                      "port": port, "purpose": purpose, "data": assets_by_category(project, cats), "tls": tls,
                      "tls_termination": term if tls else None, "layer": layer, "basis": basis}
        if egress:
            links[lid]["egress"] = True
        if nodes[src].get("assumption") or nodes[dst].get("assumption"):
            links[lid]["assumption"] = True
        return lid

    chains = rules["chains"]
    # 2. Цепочка пользовательского входа
    if "R01" in applied:
        ch = chains["web_entry"]
        seq = _ordered(ch["order"], nodes)
        term = {"waf": "waf", "provider": "waf", "reverse_proxy": "proxy", "app": "app"}.get(get("tls_termination"), "proxy")
        if term not in seq:
            term = "proxy" if "proxy" in seq else seq[-1]
        points = _tls_points(seq, term)
        for a, b in zip(seq, seq[1:]):
            i = seq.index(b)
            t = next(p for p in points if seq.index(p) >= i)
            port = ch["last_port"] if b == seq[-1] else ch["port"]
            add_link(a, b, ch["protocol"], "tcp", port, ch["purpose"], ch["data_categories"], ch["layer"], True, t, "R01")
    # 3. Административный путь
    if "R05" in applied or "R06" in applied:
        ch = chains["admin_path"]
        seq = _ordered(ch["order"], nodes)
        basis = "R05" if "R05" in applied else "R06"
        for a, b in zip(seq, seq[1:]):
            # до VPN-шлюза идёт туннель, после него - SSH к bastion и целям
            if "vpn" in seq and seq.index(b) <= seq.index("vpn"):
                proto, tr, port = ch["tunnel_hop"]
            else:
                proto, tr, port = ch["default_hop"]
            add_link(a, b, proto, tr, port, ch["purpose"], ch["data_categories"], ch["layer"], True, b, basis)
        gate = next((n for n in reversed(seq) if nodes[n]["type"] in ("bastion", "vpn")), None)
        if gate and seq[-1] != gate and nodes[seq[-1]]["type"] == "firewall":
            gate = seq[-1]  # bastion в DMZ: к целям через внутренний firewall
        tgt = get("admin_targets")
        for t in (tgt if isinstance(tgt, list) else []):
            dst = ch["target_map"].get(t)
            if dst and gate:
                add_link(gate, dst, "SSH", "tcp", ch["target_port"], "администрирование: " + t, ch["data_categories"], "admin", True, dst, basis)
    # 4. Связи правил
    for r in rules["rules"]:
        if r["id"] not in applied:
            continue
        for l in r["links"]:
            egress = l["dst"] in nodes and catalog_items()[nodes[l["dst"]]["type"]]["role"] == "external" and l["src"] not in ("users", "staff", "admin_ws")
            add_link(l["src"], l["dst"], l["protocol"], l["transport"], l["port"], l["purpose"], l["data_categories"],
                     l["layer"], l["tls"], l["tls_termination"], r["id"], egress)
    # 5. Журналы
    if "R11" in applied:
        ch = chains["logs"]
        for s in ch["sources"]:
            add_link(s, ch["target"], ch["protocol"], "tcp", ch["port"], ch["purpose"], ch["data_categories"], ch["layer"], True, ch["target"], "R11")
    # 6. Защита канала для чувствительных данных
    if "R10" in applied:
        sens = set(assets_by_category(project, load_rules_r("R10")["tls_categories"]))
        for l in links.values():
            if sens & set(l["data"]) and l["tls"] is not True and l["protocol"] != "SPAN":
                l["tls"], l["tls_termination"] = True, l["dst"]
                l["basis"] += ",R10"
    arch["links"] = sorted(links.values(), key=lambda x: x["id"])

    # 7. Права
    perms = {}
    for r in rules["rules"]:
        if r["id"] not in applied:
            continue
        for p in r["permissions"]:
            for aid in assets_by_category(project, p["categories"]):
                pid = f"{p['subject']}:{p['operation']}:{aid}"
                if pid not in perms:
                    perms[pid] = {"id": pid, "subject": p["subject"], "operation": p["operation"], "object": aid,
                                  "scope": p["scope"], "basis": r["id"], "note": p["note"]}
    if get("backup_delete_role") == "same_admin":
        for aid in assets_by_category(project, ["backup"]):
            pid = f"role_admin:delete:{aid}"
            perms[pid] = {"id": pid, "subject": "role_admin", "operation": "delete", "object": aid, "scope": "all",
                          "basis": "ответ backup_delete_role", "note": "по ответу пользователя копии удаляет тот же администратор"}
    arch["permissions"] = sorted(perms.values(), key=lambda x: x["id"])

    # 8. Реестр решений
    for r in rules["rules"]:
        if r["id"] not in applied:
            continue
        used = []
        for q in dict.fromkeys(qids(r["when"])):
            used.append({"question": q, "text": lab.get(q, q), "value": _val_text(get(q))})
        elems = [n["id"] for n in arch["nodes"] if r["id"] in node_rules.get(n["id"], [])]
        elems += [l["id"] for l in arch["links"] if r["id"] in l["basis"].split(",")]
        elems += [p["id"] for p in arch["permissions"] if p["basis"] == r["id"]]
        decisions.append({"id": "D-" + r["id"], "rule": r["id"], "title": r["title"],
                          "status": "допущение" if applied[r["id"]] is None else "принято",
                          "answers": used, "condition": describe(r["when"], lab), "requirement": r["requirement"],
                          "decision": r["decision"], "elements": elems, "effect": r["explanation"],
                          "check": r["check"], "limitation": r["limitation"], "source": r["source"]})
    excluded = excluded_tools(arch, get, lab)
    layout(arch)
    return arch, decisions, excluded, conflicts


def load_rules_r(rid):
    return next(r for r in load_rules()["rules"] if r["id"] == rid)


def excluded_tools(arch, get, lab):
    """Почему средство защиты не включено: правило и ответы, из-за которых условие ложно."""
    present = {n["type"] for n in arch["nodes"]}
    out = []
    cat = catalog_items()
    for t in SECURITY_TOOLS:
        if t in present:
            continue
        r = next((r for r in load_rules()["rules"] if any(n["type"] == t for n in r["nodes"])), None)
        if not r:
            continue
        ans = "; ".join(f"{lab.get(q, q)}: {_val_text(get(q))}" for q in dict.fromkeys(qids(r["when"])))
        out.append({"type": t, "name": cat[t]["name"], "rule": r["id"], "reason": r.get("exclude_reason", "условие правила не выполнено"),
                    "answers": ans})
    return out


def layout(arch):
    """Координаты по зонам. Логика не зависит от координат: они нужны только для рисования."""
    from archlab.models import ZONE_X, ZONE_W
    order = ["users", "staff", "admin_ws", "payment_provider", "saas_provider", "anti_ddos", "fw_ext", "router", "waf",
             "proxy", "vpn", "bastion", "ips", "ids", "fw_int", "app", "worker", "db", "file_storage", "backup", "secrets", "siem"]
    rank = {n: i for i, n in enumerate(order)}
    counters = {}
    for n in sorted(arch["nodes"], key=lambda n: (rank.get(n["id"], 99), n["id"])):
        key = (n["zone"], n.get("subzone") if n["zone"] == "internal" else None)
        k = counters.get(key, 0)
        counters[key] = k + 1
        if n["zone"] == "internal":
            top = SUB_TOP.get(n.get("subzone"), TOP)
            n["x"], n["y"] = ZONE_X["internal"] + 15 + (k % 2) * 165, top + 30 + (k // 2) * 70
        else:
            n["x"], n["y"] = ZONE_X[n["zone"]] + (ZONE_W[n["zone"]] - 150) // 2, TOP + 20 + k * ROW_H


# ---------- Сравнение версий ----------

def _perm_key(p):
    return f"{p['subject']}:{p['operation']}:{p['object']}"


def diff(draft, proposed):
    """Изменения proposed относительно draft. id изменения стабилен."""
    changes = []
    dn, pn = node_index(draft), node_index(proposed)
    for nid, n in pn.items():
        if nid not in dn:
            changes.append({"id": f"node+:{nid}", "kind": "добавлен узел", "target": nid, "basis": n.get("basis"),
                            "text": f"{n['label']} ({n['type']}) в зону {n['zone']}"})
        elif (dn[nid]["zone"], dn[nid].get("subzone")) != (n["zone"], n.get("subzone")):
            changes.append({"id": f"node~:{nid}", "kind": "перемещён узел", "target": nid, "basis": n.get("basis"),
                            "text": f"{nid}: {dn[nid]['zone']} -> {n['zone']}"})
    for nid, n in dn.items():
        if nid not in pn:
            changes.append({"id": f"node-:{nid}", "kind": "удалён узел", "target": nid, "basis": None,
                            "text": f"{n['label']} ({n['type']}) нет в предложении"})
    dl = {l["id"]: l for l in draft["links"]}
    pl = {l["id"]: l for l in proposed["links"]}
    fields = ("protocol", "transport", "port", "tls", "tls_termination", "layer")
    for lid, l in pl.items():
        if lid not in dl:
            changes.append({"id": f"link+:{lid}", "kind": "добавлена связь", "target": lid, "basis": l["basis"],
                            "text": f"{l['src']} -> {l['dst']} {l['protocol']}/{l['port']}: {l['purpose']}"})
        elif any(dl[lid].get(f) != l.get(f) for f in fields):
            changes.append({"id": f"link~:{lid}", "kind": "изменена связь", "target": lid, "basis": l["basis"],
                            "text": ", ".join(f"{f}: {dl[lid].get(f)} -> {l.get(f)}" for f in fields if dl[lid].get(f) != l.get(f))})
    for lid, l in dl.items():
        if lid not in pl:
            changes.append({"id": f"link-:{lid}", "kind": "удалена связь", "target": lid, "basis": None,
                            "text": f"{l['src']} -> {l['dst']} {l['protocol']}/{l['port']} не предусмотрена правилами"})
    dp = {_perm_key(p): p for p in draft["permissions"]}
    pp = {_perm_key(p): p for p in proposed["permissions"]}
    for k, p in pp.items():
        if k not in dp:
            changes.append({"id": f"perm+:{k}", "kind": "добавлено право", "target": k, "basis": p["basis"],
                            "text": f"{p['subject']} {p['operation']} {p['object']} scope={p['scope']}"})
        elif dp[k]["scope"] != p["scope"]:
            changes.append({"id": f"perm~:{k}", "kind": "изменено право", "target": k, "basis": p["basis"],
                            "text": f"{k}: scope {dp[k]['scope']} -> {p['scope']}"})
    for k, p in dp.items():
        if k not in pp:
            changes.append({"id": f"perm-:{k}", "kind": "удалено право", "target": k, "basis": None,
                            "text": f"{p['subject']} {p['operation']} {p['object']} не требуется"})
    return changes


def apply_changes(draft, proposed, change_ids):
    """Применяет выбранные изменения к копии draft. Возвращает (arch, ошибки)."""
    arch = copy.deepcopy(draft)
    errors = []
    pn = node_index(proposed)
    pl = {l["id"]: l for l in proposed["links"]}
    pp = {_perm_key(p): p for p in proposed["permissions"]}
    ids = set(change_ids)
    # узлы раньше связей
    for cid in sorted(ids, key=lambda c: (0 if c.startswith("node") else 1 if c.startswith("link") else 2, c)):
        kind, target = cid.split(":", 1)
        if kind == "node+":
            n = copy.deepcopy(pn[target])
            if any(abs(n["x"] - o["x"]) < 60 and abs(n["y"] - o["y"]) < 40 for o in arch["nodes"]):
                n["x"], n["y"] = free_slot(arch, n["zone"], n.get("subzone"))
            arch["nodes"].append(n)
        elif kind == "node~":
            for n in arch["nodes"]:
                if n["id"] == target:
                    n["zone"] = pn[target]["zone"]
                    n["subzone"] = pn[target].get("subzone")
                    n["x"], n["y"] = free_slot(arch, n["zone"], n.get("subzone"), ignore=n["id"])
        elif kind == "node-":
            arch["nodes"] = [n for n in arch["nodes"] if n["id"] != target]
            arch["links"] = [l for l in arch["links"] if target not in (l["src"], l["dst"])]
        elif kind in ("link+", "link~"):
            l = pl[target]
            have = {n["id"] for n in arch["nodes"]}
            if l["src"] not in have or l["dst"] not in have:
                errors.append(f"{cid}: сначала нужно принять узлы {l['src']} и {l['dst']}")
                continue
            arch["links"] = [x for x in arch["links"] if x["id"] != target] + [copy.deepcopy(l)]
        elif kind == "link-":
            arch["links"] = [x for x in arch["links"] if x["id"] != target]
        elif kind in ("perm+", "perm~"):
            arch["permissions"] = [p for p in arch["permissions"] if _perm_key(p) != target] + [copy.deepcopy(pp[target])]
        elif kind == "perm-":
            arch["permissions"] = [p for p in arch["permissions"] if _perm_key(p) != target]
    arch["links"].sort(key=lambda x: x["id"])
    arch["permissions"].sort(key=lambda x: x["id"])
    return arch, errors
