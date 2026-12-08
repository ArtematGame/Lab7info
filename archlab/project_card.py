"""Итоговая карточка проекта: автономный HTML (встроенные SVG, без внешних ресурсов)."""

from datetime import datetime
from html import escape

from archlab import APP_VERSION
from archlab import questionnaire as Q
from archlab.analysis import check_arch, standard_paths, compromise, data_flows
from archlab.catalog import items as catalog_items
from archlab.diagram import render, render_context
from archlab.models import ZONE_LABELS, CATEGORY_LABELS, sha256, node_index
from archlab.rules import load_rules
from archlab import service as S

RESPONSIBILITY = {
    "rows": ["оборудование и площадка", "сеть провайдера", "гостевая ОС и обновления", "сетевые правила", "приложение и код",
             "идентичности и доступы", "данные", "журналирование", "восстановление"],
    "onprem": ["клиент", "клиент", "клиент", "клиент", "клиент", "клиент", "клиент", "клиент", "клиент"],
    "iaas": ["провайдер", "провайдер", "клиент", "клиент (группы безопасности)", "клиент", "клиент", "клиент", "совместно", "клиент (копии и процедура)"],
    "paas": ["провайдер", "провайдер", "провайдер", "совместно", "клиент", "клиент", "клиент", "совместно", "совместно"],
    "saas": ["провайдер", "провайдер", "провайдер", "провайдер", "провайдер", "клиент (арендатор)", "клиент", "совместно", "совместно (экспорт - клиент)"],
    "source": "Microsoft Learn, Shared responsibility in the cloud; точную границу уточняют по договору конкретного сервиса",
}
PLACEMENT_NAMES = {"onprem": "собственная инфраструктура", "iaas": "IaaS", "paas": "PaaS", "saas": "SaaS"}


def _t(rows, header):
    h = "".join(f"<th>{escape(str(x))}</th>" for x in header)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def _e(v):
    if v is None:
        return '<span class="unk">неизвестно</span>'
    if v is True:
        return "да"
    if v is False:
        return "нет"
    if isinstance(v, list):
        return escape(", ".join(map(str, v)))
    return escape(str(v))


def build_card(project, generated_at=None):
    version = S.current_version(project)
    arch = project["versions"].get(version) or {"nodes": [], "links": [], "permissions": []}
    nodes = node_index(arch)
    ans = Q.effective_answers(project)
    status, status_why = S.status(project)
    findings = check_arch(project, arch)
    paths = standard_paths(project, arch)
    cat = catalog_items()
    input_hash = S.inputs_fingerprint(project)
    stale = S.is_stale(project)
    placement = ans.get("placement")
    parts = []
    A = parts.append
    A(f"<h1>Карточка проекта: {escape(project['name'])}</h1>")
    A(f'<p class="status st-{status.split()[0]}"><b>Статус: {escape(status)}</b> - {escape(status_why)}</p>')
    if stale:
        A('<p class="warn">Результат устарел: ответы, активы или черновик изменились после генерации. Выполните повторный расчёт.</p>')
    A("<h2>1. Паспорт и версия</h2>")
    A(_t([["Проект", escape(project["id"])], ["Версия проекта", project["version"]], ["Отображаемая версия архитектуры", version],
          ["Назначение", _e(project.get("purpose") or ans.get("purpose"))], ["Владелец", _e(project.get("owner") or None)],
          ["Размещение", escape(PLACEMENT_NAMES.get(placement, "неизвестно"))],
          ["Версия набора правил", load_rules()["version"]], ["Версия ArchLab", APP_VERSION],
          ["Дата формирования", escape((generated_at or datetime.now().isoformat(timespec="seconds"))[:10])],
          ["SHA-256 исходных данных (ответы, активы, черновик, правила)", f"<code>{input_hash}</code>"]], ["Поле", "Значение"]))
    A("<h2>2. Назначение и границы</h2>")
    zones_used = sorted({n["zone"] for n in arch["nodes"]}, key=list(ZONE_LABELS).index)
    ext = [n["label"] for n in arch["nodes"] if cat[n["type"]]["role"] == "external"]
    A(f"<p>Используемые области: {escape(', '.join(ZONE_LABELS[z] for z in zones_used)) or 'нет'}. "
      f"Внешние участники и зависимости (вне управления владельца): {escape(', '.join(ext)) or 'нет'}. "
      "Пять областей конструктора - учебные рубежи и области, а не требование пяти физических подсетей: доступ реально ограничивают правила связей и права.</p>")
    A(render_context(project))
    A("<h2>3. Пользователи и владельцы</h2>")
    A(_t([[escape(i["id"]), escape(i["name"]), escape(i["kind"])] for i in project.get("identities", [])], ["Идентичность", "Описание", "Вид"]))
    A("<h2>4. Активы и свойства безопасности</h2>")
    A(_t([[escape(a["id"]), escape(a["name"]), escape(CATEGORY_LABELS.get(a["category"], a["category"])), _e(a["owner"]),
           escape("/".join(a["properties"])), _e(a["storage"]), _e(a["readers"]), _e(a["retention"]), _e(a.get("impact"))]
          for a in project.get("assets", [])],
         ["id", "Актив", "Категория", "Владелец", "К/Ц/Д", "Хранение", "Читатели", "Срок", "Последствие нарушения"]))
    A("<h2>5. Подключения и интеграции</h2>")
    A(_t([[escape(l["id"]), f"{escape(l['src'])} -> {escape(l['dst'])}", escape(l["initiator"]), f"{escape(l['protocol'])} {l['transport']}/{l['port']}",
           escape(l["purpose"]), escape(", ".join(l["data"])), _e(l["tls"]), _e(l.get("tls_termination")), escape(l["layer"]),
           escape(l["basis"]) + (" (egress)" if l.get("egress") else "")] for l in arch["links"]],
         ["id", "Откуда -> куда", "Инициатор", "Канал", "Назначение", "Данные", "TLS", "TLS завершается", "Слой", "Основание"]))
    A("<h2>6. Размещение и ответственность</h2>")
    rows = []
    for i, r in enumerate(RESPONSIBILITY["rows"]):
        rows.append([escape(r)] + [("<b>" if k == placement else "") + escape(RESPONSIBILITY[k][i]) + ("</b>" if k == placement else "")
                                   for k in ("onprem", "iaas", "paas", "saas")])
    A(_t(rows, ["Слой", "Собственная", "IaaS", "PaaS", "SaaS"]))
    A(f'<p class="src">Источник: {escape(RESPONSIBILITY["source"])}. Выделен выбранный вариант.</p>')
    A("<h2>7. Административный путь</h2>")
    adm = [l for l in arch["links"] if l["layer"] == "admin"]
    A(f"<p>Способ входа: {_e(ans.get('admin_method'))}; источник: {_e(ans.get('admin_source'))}; MFA: {_e(ans.get('admin_mfa'))}; "
      f"цели: {_e(ans.get('admin_targets'))}. Подрядчик: {_e(ans.get('contractor'))}, срок: {_e(ans.get('contractor_term'))}, "
      f"процедура отзыва: {_e(ans.get('contractor_revocation'))}.</p>")
    A(_t([[escape(l["id"]), escape(l["protocol"]), escape(l["purpose"])] for l in adm], ["Связь", "Протокол", "Назначение"]) if adm else "<p>Административных связей нет.</p>")
    A("<h2>8. Выбранные средства защиты и неприменимые</h2>")
    chosen = [n for n in arch["nodes"] if n["type"] in ("firewall", "waf", "anti_ddos", "ids", "ips", "siem", "vpn", "bastion", "secrets", "backup", "worker")]
    A(_t([[escape(n["label"]), escape(ZONE_LABELS[n["zone"]]), escape(n.get("basis", "")), escape(cat[n["type"]]["function"]),
           escape(cat[n["type"]]["limitations"])] for n in chosen], ["Средство", "Зона", "Правило", "Задача", "Ограничение"]))
    A(_t([[escape(e["name"]), escape(e["rule"]), escape(e["reason"]), escape(e["answers"])] for e in project.get("excluded", [])],
         ["Не потребовалось", "Правило", "Причина", "Ответы"]))
    A("<h2>9. Подробная схема</h2>")
    A("<h3>Развёртывание: сетевые связи и административный путь</h3>")
    A(render(project, version, ("network", "admin"), f"{project['name']} - сетевые связи и администрирование ({version})"))
    A("<h3>Служебные пути: журналы и копии</h3>")
    A(render(project, version, ("logs", "backup"), f"{project['name']} - журналы и копии ({version})"))
    A("<h3>Движение данных и границы доверия</h3>")
    A(_t([[escape(f["name"]), escape(", ".join(f["data"])), escape(" | ".join(f["hops"])), escape(", ".join(f["boundaries"]) or "в пределах зоны")]
          for f in data_flows(project, arch)], ["Смысловой поток", "Данные", "Сетевые соединения", "Пересекаемые границы"]))
    A("<h2>10. Решения с причинами</h2>")
    for d in project.get("decisions", []):
        A(f'<details id="{escape(d["id"])}"><summary><b>{escape(d["id"])}</b> {escape(d["title"])} - {escape(d["status"])}</summary>'
          f"<p><b>Ответ пользователя:</b> {escape('; '.join(a['text'] + ': ' + str(a['value']) for a in d['answers']))}</p>"
          f"<p><b>Требование:</b> {escape(d['requirement'])}. <b>Правило:</b> {escape(d['rule'])} ({escape(d['condition'])}).</p>"
          f"<p><b>Решение:</b> {escape(d['decision'])}</p><p><b>Элементы:</b> {escape(', '.join(d['elements']))}</p>"
          f"<p><b>Эффект:</b> {escape(d['effect'])}</p><p><b>Чем проверить:</b> {escape(d['check'])}</p>"
          f"<p><b>Ограничение:</b> {escape(d['limitation'])}</p><p class=\"src\">Источник: {escape(d['source'])}</p></details>")
    A("<h2>11. Результаты проверок</h2>")
    A(_t([[escape(f["level"]), escape(f["check"]), escape(f["title"]), escape(str(f["element"])), escape(f["message"]),
           escape(f["consequence"]), escape(f["fix"])] for f in findings],
         ["Уровень", "Проверка", "Название", "Элемент", "Замечание", "Последствие", "Исправление"]) if findings else "<p>Замечаний нет.</p>")
    A(_t([[escape(p["name"]), f'<b>{escape(p["status"])}</b>',
           "<br>".join(f"{escape(s['check'])}: {escape(s['status'])} ({escape(s['basis'])})" for s in p["steps"])] for p in paths],
         ["Путь", "Итог", "Проверки по участкам"]))
    A("<h2>12. Копии и восстановление</h2>")
    A(f"<p>Копии: {_e(ans.get('backup'))}; удаляет: {_e(ans.get('backup_delete_role'))}; восстановление проверялось: {_e(ans.get('restore_tested'))}; "
      f"RPO: {_e(ans.get('rpo_hours'))} ч; RTO: {_e(ans.get('rto_hours'))} ч. Наличие копии не доказывает восстановление: "
      "подтверждением служит измеренное восстановление законной операции.</p>")
    A("<h2>13. Допущения, неизвестности и остаточные ограничения</h2>")
    tasks = Q.tasks(project)
    A(_t([[escape(t["id"]), escape(t["what"]), escape(t["whom"]), escape(t["why"]), escape(", ".join(t["blocked_decisions"]))] for t in tasks],
         ["Задача", "Что выяснить", "У кого", "Почему важно", "Заблокированные решения"]) if tasks else "<p>Задач уточнения нет.</p>")
    unk = Q.unknowns(project)
    if unk:
        A("<p>Неизвестные сведения: " + escape("; ".join(f"{u['text']} ({u['kind']})" for u in unk)) + "</p>")
    rej = [(k, v) for k, v in project.get("review", {}).items() if v["status"] == "rejected"]
    if rej:
        A(_t([[escape(k), escape(v["reason"]), escape(v["residual"])] for k, v in rej], ["Отклонённая рекомендация", "Причина", "Остаточное ограничение"]))
    if project.get("conflicts"):
        A(_t([[escape(c["id"]), escape(c["text"]), escape("; ".join(c["options"])),
               escape(project.get("conflict_resolution", {}).get(c["id"], "не выбрано"))] for c in project["conflicts"]],
             ["Конфликт", "Суть", "Варианты", "Выбрано"]))
    lim = sorted({d["limitation"] for d in project.get("decisions", [])})
    A("<ul>" + "".join(f"<li>{escape(x)}</li>" for x in lim) + "</ul>")
    A("<h2>14. Теоретическое обоснование проекта</h2>")
    for t in sorted({n["type"] for n in arch["nodes"]}):
        c = cat[t]
        used = [n["id"] for n in arch["nodes"] if n["type"] == t]
        A(f"<details><summary>{escape(c['name'])} ({escape(', '.join(used))})</summary><p>{escape(c['function'])} {escape(c['theory'])}</p>"
          f"<p>Когда нужен: {escape(c['needed_when'])}. Ограничения: {escape(c['limitations'])}.</p><p class=\"src\">Источник: {escape(c['source'])}</p></details>")
    A("<h2>15. Вывод</h2>")
    legit = [p for p in paths if p["status"] == "reachable"]
    bad = [p for p in paths if p["status"] == "blocked"]
    comp = compromise(project, arch, "proxy") if "proxy" in nodes else None
    A("<p><b>Законные функции обеспечены:</b> " + escape("; ".join(p["name"] for p in legit) or "не подтверждены") + ".</p>")
    A("<p><b>Опасные пути ограничены:</b> " + escape("; ".join(
        f"{p['name']} - {next((s['check'] + ': ' + s['basis'] for s in p['steps'] if s['status'] == 'fail'), '')}" for p in bad) or "нет") + ".</p>")
    if comp:
        A(f"<p><b>Захваченный веб-вход сохраняет:</b> прямые связи с {escape(', '.join(comp['direct']))}; "
          f"{escape('; '.join(f'{k}: {v}' for k, v in comp['targets'].items()))}. Его компрометация не даёт прав БД и копий, "
          "но всё, что разрешено пропускать к приложению, остаётся доступно.</p>")
    A("<p><b>Нужные сведения:</b> " + escape("; ".join(t["what"] for t in tasks) or "нет") + ".</p>")
    todo = [f["fix"] for f in findings if f["level"] in ("error", "warning")]
    A("<p><b>До внедрения:</b> " + escape("; ".join(dict.fromkeys(todo)) or "выполнить проверки из раздела 10 на стенде") + ".</p>")
    A(f'<hr><p class="src">Время формирования карточки (не входит в воспроизводимую часть): {escape(generated_at or datetime.now().isoformat(timespec="seconds"))}</p>')
    css = ("body{font-family:Arial,sans-serif;max-width:1180px;margin:20px auto;color:#1f2933;font-size:14px}"
           "table{border-collapse:collapse;width:100%;margin:8px 0 16px}td,th{border:1px solid #9aa5b1;padding:4px 6px;vertical-align:top;font-size:12.5px}"
           "th{background:#eef1f5}h2{border-bottom:2px solid #1f3a5f;padding-bottom:3px;margin-top:28px}.src{color:#52606d;font-size:12px}"
           ".unk{color:#9b2c2c;font-style:italic}.warn{background:#fff4e0;border:1px solid #d69e2e;padding:6px}"
           ".status{padding:8px;border:1px solid #1f3a5f;background:#eef2ff}details{margin:4px 0;border:1px solid #d0d7de;padding:4px 8px}"
           "svg{max-width:100%;height:auto;border:1px solid #d0d7de;margin:6px 0}")
    return (f'<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>Карточка {escape(project["id"])} v{project["version"]}</title>'
            f"<style>{css}</style></head><body>" + "\n".join(parts) + "</body></html>")
