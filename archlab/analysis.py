"""Проверки архитектуры по свойствам и анализ путей с запретом по умолчанию."""

from archlab.catalog import items as catalog_items
from archlab.models import ZONES, SENSITIVE, zone_idx, node_index, NODE_IDENTITY
from archlab.questionnaire import effective_answers, tasks as clarification_tasks

USER_ROLES = {"role_customer"}
ADMIN_GATEWAYS = {"admin_gateway"}

CHECKS = {
    "CHK01": "Публичная доступность хранилища данных",
    "CHK02": "Прямой публичный административный путь",
    "CHK03": "Избыточная связь между зонами (в обход рубежа контроля)",
    "CHK04": "Связь без основания разрешения",
    "CHK05": "Чувствительные данные на незащищённом участке",
    "CHK06": "WAF без доступа к содержимому HTTP",
    "CHK07": "Лишние права сервисной роли",
    "CHK08": "Нет объектной авторизации (scope=own)",
    "CHK09": "Данные и копии удаляет одна роль",
    "CHK10": "Нет журнала значимой административной операции",
    "CHK11": "Inline-контроль вне фактического пути",
    "CHK12": "IDS стоит на пути вместо наблюдения",
    "CHK13": "Опасная настройка по ответам опроса",
    "CHK14": "Неизвестные критичные сведения",
    "CHK15": "Отклонённая рекомендация и конфликт требований",
}


def _f(out, check, level, element, message, consequence, fix):
    out.append({"check": check, "title": CHECKS[check], "level": level, "element": element,
                "message": message, "consequence": consequence, "fix": fix})


def _role(n):
    return catalog_items().get(n["type"], {}).get("role")


def check_arch(project, arch):
    """Возвращает список замечаний. Проверяются свойства узлов и связей, а не имена."""
    out = []
    nodes = node_index(arch)
    assets = {a["id"]: a for a in project.get("assets", [])}
    sens_assets = {a for a, x in assets.items() if x["category"] in SENSITIVE}
    net = [l for l in arch["links"] if l["layer"] in ("network", "admin")]
    incoming = {}
    outgoing = {}
    for l in net:
        incoming.setdefault(l["dst"], []).append(l)
        outgoing.setdefault(l["src"], []).append(l)

    for n in arch["nodes"]:
        r = _role(n)
        if r == "data_store":
            for l in incoming.get(n["id"], []):
                src = nodes.get(l["src"])
                if src and (src["zone"] == "internet" or _role(src) == "external"):
                    _f(out, "CHK01", "error", n["id"], f"к {n['label']} разрешено соединение из Internet ({l['id']})",
                       "любой посетитель обращается к данным напрямую, минуя приложение и проверку прав",
                       "удалить связь; данные доступны только через приложение")
            if n["zone"] in ("internet", "perimeter1", "dmz"):
                _f(out, "CHK01", "warning", n["id"], f"хранилище {n['label']} размещено в зоне {n['zone']}",
                   "при захвате соседнего публичного узла данные оказываются рядом", "перенести в Internal (подзона данных)")
        if n.get("props", {}).get("public_admin"):
            _f(out, "CHK02", "error", n["id"], f"{n['label']} отмечен как публичная административная панель",
               "подбор пароля и эксплуатация уязвимостей из интернета ведут сразу к правам администратора",
               "вход через VPN/bastion с MFA")
        if r == "inline" and n["type"] != "anti_ddos":
            if not incoming.get(n["id"]) or not outgoing.get(n["id"]):
                _f(out, "CHK11", "warning", n["id"], f"{n['label']} не стоит на пути трафика (нет входящей или исходящей связи)",
                   "контроль нарисован, но через него не проходит ни один запрос", "включить узел в цепочку соединений")
        if n["type"] == "ids":
            for l in outgoing.get(n["id"], []):
                _f(out, "CHK12", "warning", n["id"], f"IDS передаёт трафик дальше ({l['id']})",
                   "обнаружение превратилось в точку отказа на пути", "IDS получает копию трафика и отправляет только оповещения")
        if n["type"] == "waf":
            inc = [l for l in incoming.get(n["id"], []) if l["layer"] == "network"]
            for l in inc:
                if l["tls"] is True and l.get("tls_termination") not in (n["id"], None):
                    _f(out, "CHK06", "warning", n["id"], f"на входе в WAF канал TLS завершается дальше, на {l['tls_termination']} ({l['id']})",
                       "WAF видит только зашифрованный поток и не анализирует HTTP", "завершать TLS на WAF или ставить WAF после точки завершения")

    for l in arch["links"]:
        a, b = nodes.get(l["src"]), nodes.get(l["dst"])
        if not a or not b:
            continue
        if l["layer"] == "admin" and a["zone"] == "internet" and _role(b) not in ADMIN_GATEWAYS and b["type"] != "firewall":
            _f(out, "CHK02", "error", l["id"], f"административная связь из Internet сразу на {b['label']}",
               "администрирование доступно из интернета без управляемой точки входа", "вход через VPN/bastion с MFA")
        if l["layer"] in ("network", "admin") and not l.get("egress") and _role(b) != "external" and _role(a) != "external" \
                and abs(zone_idx(a["zone"]) - zone_idx(b["zone"])) >= 2:
            _f(out, "CHK03", "warning", l["id"], f"связь {a['zone']} -> {b['zone']} минует рубеж контроля",
               "разрешение шире, чем нужно: обход периметра", "провести связь через firewall соответствующего периметра")
        if l["layer"] in ("network", "admin") and _role(b) == "external" and a["zone"] == "internal" and not l.get("egress"):
            _f(out, "CHK03", "warning", l["id"], "исходящая связь во внешнюю среду без отметки egress",
               "неописанный выход в интернет может стать каналом выгрузки", "описать исходящую связь и её назначение")
        if not str(l.get("basis", "")).strip():
            _f(out, "CHK04", "warning", l["id"], "у связи нет основания (правила или ручного обоснования)",
               "непонятно, зачем открыт доступ; связь нельзя проверить", "указать основание или удалить связь")
        carries = sens_assets & set(l["data"])
        if carries and l["tls"] is False:
            _f(out, "CHK05", "error", l["id"], f"чувствительные данные {sorted(carries)} без TLS",
               "перехват на участке раскрывает данные", "включить TLS на участке")
        if carries and l["tls"] is None:
            _f(out, "CHK05", "unknown", l["id"], f"неизвестно, защищён ли канал с данными {sorted(carries)}",
               "вывод о конфиденциальности в канале невозможен", "уточнить настройку TLS")

    perms = arch["permissions"]
    for p in perms:
        if p["subject"].startswith("svc_") and p["operation"] in ("delete", "admin"):
            _f(out, "CHK07", "warning", p["id"], f"сервисная роль {p['subject']} имеет право {p['operation']} на {p['object']}",
               "захват сервиса позволяет удалить или переделать данные", "убрать лишнее право")
        if p["subject"] in USER_ROLES and p["scope"] == "all" and p["object"] in sens_assets:
            _f(out, "CHK08", "error", p["id"], f"пользовательская роль получает {p['operation']} ко всем записям {p['object']}",
               "пользователь читает чужие записи через разрешённый API", "scope=own и проверка владельца в приложении")
    ans = effective_answers(project)
    if isinstance(ans.get("public_ops"), list) and "own_records" in ans["public_ops"]:
        if not any(p["subject"] in USER_ROLES and p["scope"] == "own" for p in perms):
            _f(out, "CHK08", "warning", "permissions", "есть личный кабинет, но нет прав со scope=own",
               "неизвестно, проверяет ли приложение владельца записи", "добавить права пользователя на свои записи")
    backup_assets = {a for a, x in assets.items() if x["category"] == "backup"}
    by_subject = {}
    for p in perms:
        if p["operation"] == "delete":
            by_subject.setdefault(p["subject"], set()).add(p["object"])
    for subj, objs in by_subject.items():
        if objs & backup_assets and objs & (sens_assets - backup_assets):
            _f(out, "CHK09", "error", subj, f"роль {subj} удаляет и рабочие данные, и копии",
               "одна захваченная учётная запись уничтожает возможность восстановления", "отдельная роль для копий, неизменяемое хранение")

    admin_links = [l for l in arch["links"] if l["layer"] == "admin"]
    if admin_links:
        log_sources = {l["src"] for l in arch["links"] if l["layer"] == "logs" and nodes.get(l["dst"], {}).get("type") == "siem"}
        gateways = {l["dst"] for l in admin_links if _role(nodes[l["dst"]]) in ADMIN_GATEWAYS} | \
                   {l["src"] for l in admin_links if l["src"] in nodes and _role(nodes[l["src"]]) in ADMIN_GATEWAYS}
        if not gateways & log_sources:
            _f(out, "CHK10", "warning", "admin", "административные сессии не передаются в журнал (SIEM)",
               "значимую административную операцию нельзя расследовать", "журналировать сессии bastion/VPN в SIEM")

    if ans.get("payment_secret_storage") == "code":
        _f(out, "CHK13", "error", "payment_secret_storage", "секрет платёжной интеграции хранится в коде",
           "секрет остаётся в истории репозитория и копиях", "отозвать ключ, перенести в хранилище секретов")
    if ans.get("upload_processor") == "app":
        _f(out, "CHK13", "warning", "upload_processor", "загруженные файлы обрабатывает основное приложение",
           "вредоносный файл получает права приложения: БД и секреты", "изолированный обработчик без исходящих связей")
    if ans.get("contractor_revocation") is False:
        _f(out, "CHK13", "warning", "contractor_revocation", "нет процедуры отзыва доступа подрядчика",
           "доступ остаётся после окончания работ", "срок действия учётной записи и проверка отзыва")
    if ans.get("saas_public_links") is True:
        _f(out, "CHK13", "warning", "saas_public_links", "в SaaS разрешены публичные ссылки на данные",
           "данные открываются без входа", "запретить или ограничить сроком")
    for t in clarification_tasks(project):
        _f(out, "CHK14", "unknown", t["question"], f"нет сведений: {t['what']}",
           "решения " + ", ".join(t["blocked_decisions"]) + " приняты как допущение", f"уточнить у: {t['whom']}")
    for cid, rv in sorted(project.get("review", {}).items()):
        if rv.get("status") == "rejected":
            _f(out, "CHK15", "warning", cid, f"рекомендация отклонена: {rv.get('reason', '')}",
               rv.get("residual", "остаточное ограничение не указано"), "пересмотреть при изменении требований")
    for c in project.get("conflicts", []):
        if not project.get("conflict_resolution", {}).get(c["id"]):
            _f(out, "CHK15", "warning", c["id"], c["text"], "требования несовместимы, решение не выбрано",
               "выбрать вариант: " + "; ".join(c["options"]))
    order = {"error": 0, "unknown": 1, "warning": 2}
    out.sort(key=lambda x: (order[x["level"]], x["check"], str(x["element"])))
    return out


# ---------- Пути: соединения с запретом по умолчанию и отдельная авторизация ----------

def connection_allowed(arch, src, dst, transport, port):
    """Точное разрешение по src, dst, transport, destination_port. Всё остальное запрещено."""
    for l in arch["links"]:
        if (l["src"], l["dst"], l["transport"], l["port"]) == (src, dst, transport, port):
            return l
    return None


def authorize(arch, subject, operation, obj, owner=None, requester=None):
    """Авторизация операции отдельно от сети. Возвращает (True/False/None, основание)."""
    cands = [p for p in arch["permissions"] if p["subject"] == subject and p["operation"] == operation and p["object"] == obj]
    if not cands:
        return False, f"нет права {subject}:{operation}:{obj} (запрет по умолчанию)"
    p = cands[0]
    if p["scope"] == "all":
        return True, f"право {p['id']} scope=all"
    if owner is None or requester is None:
        return None, f"право {p['id']} scope=own, владелец объекта неизвестен"
    if owner == requester:
        return True, f"право {p['id']} scope=own, владелец совпадает"
    return False, f"право {p['id']} scope=own, объект принадлежит {owner}"


def check_path(arch, spec):
    """spec: {"name", "hops": [[src,dst,transport,port],...], "auth": {...} | None, "facts": [{"name","value"}]}."""
    steps = []
    for src, dst, tr, port in spec["hops"]:
        l = connection_allowed(arch, src, dst, tr, port)
        steps.append({"check": f"соединение {src} -> {dst} {tr}/{port}",
                      "status": "pass" if l else "fail",
                      "basis": f"разрешено связью {l['id']} (основание {l['basis']})" if l else "нет разрешения: запрет по умолчанию"})
    if spec.get("auth"):
        a = spec["auth"]
        res, why = authorize(arch, a["subject"], a["operation"], a["object"], a.get("owner"), a.get("requester"))
        steps.append({"check": f"авторизация {a['subject']} {a['operation']} {a['object']}",
                      "status": {True: "pass", False: "fail", None: "unknown"}[res], "basis": why})
    for f in spec.get("facts", []):
        steps.append({"check": f["name"], "status": {True: "pass", False: "fail", None: "unknown"}[f["value"]],
                      "basis": f.get("basis", "")})
    st = [s["status"] for s in steps]
    status = "blocked" if "fail" in st else "unknown" if "unknown" in st else "reachable"
    return {"name": spec["name"], "status": status, "steps": steps}


def combine_alternatives(results):
    """Достаточно одного доступного пути; blocked - только если закрыты все."""
    st = [r["status"] for r in results]
    if "reachable" in st:
        return "reachable"
    if "unknown" in st:
        return "unknown"
    return "blocked"


def find_route(arch, src, dst, layers=("network",)):
    """Кратчайший путь по разрешённым связям (для построения проверяемых путей)."""
    adj = {}
    for l in arch["links"]:
        if l["layer"] in layers:
            adj.setdefault(l["src"], []).append(l)
    prev, queue, seen = {}, [src], {src}
    while queue:
        cur = queue.pop(0)
        if cur == dst:
            break
        for l in adj.get(cur, []):
            if l["dst"] not in seen:
                seen.add(l["dst"])
                prev[l["dst"]] = l
                queue.append(l["dst"])
    if dst not in prev and src != dst:
        return None
    hops, cur = [], dst
    while cur != src:
        l = prev[cur]
        hops.append([l["src"], l["dst"], l["transport"], l["port"]])
        cur = l["src"]
    return list(reversed(hops))


def standard_paths(project, arch):
    """Пользовательский, административный и служебный пути, а также запрещённые."""
    nodes = node_index(arch)
    assets = project.get("assets", [])
    rec = next((a["id"] for a in assets if a["category"] in ("pd", "medical")), None)
    paths = []
    if "users" in nodes and "app" in nodes:
        hops = find_route(arch, "users", "app") or [["users", "app", "tcp", 443]]
        if "db" in nodes:
            hops = hops + [["app", "db", "tcp", 5432]]
        if rec:
            paths.append(check_path(arch, {"name": "Пользователь читает свою запись", "hops": hops,
                                           "auth": {"subject": "role_customer", "operation": "read", "object": rec, "owner": "U-1", "requester": "U-1"}}))
            paths.append(check_path(arch, {"name": "Пользователь читает чужую запись через разрешённый API", "hops": hops,
                                           "auth": {"subject": "role_customer", "operation": "read", "object": rec, "owner": "U-2", "requester": "U-1"}}))
    if "db" in nodes:
        paths.append(check_path(arch, {"name": "Прямое соединение Internet -> БД", "hops": [["users", "db", "tcp", 5432]]}))
    if "admin_ws" in nodes:
        tgt = "db" if "db" in nodes else "app"
        hops = find_route(arch, "admin_ws", tgt, ("admin",))
        mfa = effective_answers(project).get("admin_mfa")
        paths.append(check_path(arch, {"name": f"Администратор -> {tgt} через управляемый путь",
                                       "hops": hops or [["admin_ws", tgt, "tcp", 22]],
                                       "facts": [{"name": "MFA на административном входе", "value": None if mfa in (None, "__unknown__") else mfa is True,
                                                  "basis": "ответ admin_mfa"}]}))
        paths.append(check_path(arch, {"name": f"Администратор напрямую из Internet -> {tgt}:22", "hops": [["admin_ws", tgt, "tcp", 22]]}))
    if "db" in nodes and "backup" in nodes:
        paths.append(check_path(arch, {"name": "Служебный путь: копия БД", "hops": [["db", "backup", "tcp", 443]]}))
    return paths


TRANSIT = {"firewall", "ips", "waf", "anti_ddos", "router"}


def compromise(project, arch, node_id):
    """Что доступно захваченному узлу: соединения, которые он может начать (через транзитные
    контроли на пути), и права его сервисной идентичности. Права пользователей он не получает."""
    nodes = node_index(arch)
    out = {}
    for l in arch["links"]:
        if l["layer"] in ("network", "admin"):
            out.setdefault(l["src"], []).append(l)
    # через транзитный контроль идём только по связям того же слоя: правило firewall для
    # пользовательского трафика не разрешает административные соединения и наоборот
    reach, queue, seen = {}, [(node_id, None)], {(node_id, None)}
    while queue:
        cur, layer = queue.pop(0)
        for l in out.get(cur, []):
            if layer and l["layer"] != layer:
                continue
            d = l["dst"]
            if nodes[d]["type"] in TRANSIT:
                if (d, l["layer"]) not in seen:
                    seen.add((d, l["layer"]))
                    queue.append((d, l["layer"]))
            elif d != node_id and d not in reach:
                reach[d] = f"{l['protocol']} {l['transport']}/{l['port']} (связь {l['id']})"
    ident = NODE_IDENTITY.get(nodes.get(node_id, {}).get("type"))
    rights = [p for p in arch["permissions"] if p["subject"] == ident] if ident else []
    res = {}
    for target in ("app", "db", "backup", "secrets"):
        if target in nodes:
            res[target] = ("доступен: " + reach[target]) if target in reach else "соединение не разрешено (default deny)"
    return {"node": node_id, "identity": ident, "direct": sorted(reach), "targets": res,
            "rights": [f"{p['operation']} {p['object']} scope={p['scope']}" for p in rights]}


def data_flows(project, arch):
    """Смысловые потоки данных и сетевые соединения, из которых они состоят."""
    nodes = node_index(arch)
    by_cat = {}
    for a in project.get("assets", []):
        by_cat.setdefault(a["category"], []).append(a["name"])
    flows = []
    def add(name, data, start, end, layers=("network",), extra=()):
        hops = find_route(arch, start, end, layers) if start in nodes and end in nodes else None
        if hops is None:
            return
        hops = hops + [list(x) for x in extra]
        crossed = []
        for s, d, *_ in hops:
            if nodes[s]["zone"] != nodes[d]["zone"]:
                crossed.append(f"{nodes[s]['zone']}->{nodes[d]['zone']}")
        flows.append({"name": name, "data": data, "hops": [f"{s}->{d} {t}/{p}" for s, d, t, p in hops],
                      "boundaries": crossed})
    if "db" in nodes:
        add("Запрос пользователя и запись в БД", by_cat.get("pd", []) + by_cat.get("medical", []), "users", "app",
            extra=[("app", "db", "tcp", 5432)] if connection_allowed(arch, "app", "db", "tcp", 5432) else [])
    else:
        add("Запрос пользователя", by_cat.get("pd", []) + by_cat.get("public", []), "users", "app")
    if "saas_provider" in nodes:
        add("Работа в SaaS", by_cat.get("pd", []) + by_cat.get("medical", []), "users", "saas_provider")
    tgt = "bastion" if "bastion" in nodes else "vpn"
    add("Административная сессия", by_cat.get("config", []) or ["конфигурация"], "admin_ws", tgt, ("admin",))
    add("Платёж (токен)", by_cat.get("payment", []), "app", "payment_provider")
    add("Секрет интеграции", by_cat.get("secrets", []), "app", "secrets")
    add("Загруженный файл", by_cat.get("pd", []), "app", "file_storage")
    add("Копия базы", by_cat.get("backup", []), "db", "backup", ("backup",))
    for l in arch["links"]:
        if l["layer"] == "logs" and l["protocol"] != "SPAN" and nodes.get(l["dst"], {}).get("type") == "siem":
            flows.append({"name": f"Журналы {l['src']}", "data": by_cat.get("logs", ["журналы"]),
                          "hops": [f"{l['src']}->{l['dst']} {l['transport']}/{l['port']}"], "boundaries": []})
    return flows
