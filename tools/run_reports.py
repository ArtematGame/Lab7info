"""Выполняет 12 сквозных сценариев, 4 опыта и 3 контрольных дефекта; пишет reports/*.md и *.json.

Запуск из корня проекта: python3 tools/run_reports.py
"""
import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from archlab import service as S, storage, questionnaire as Q  # noqa: E402
from archlab.analysis import check_arch, standard_paths, compromise  # noqa: E402
from archlab.experiments import sql_injection, siem_alert, recovery  # noqa: E402
from archlab.models import new_project, sha256  # noqa: E402
from archlab.validation import validate_project, errors_only  # noqa: E402

REP = ROOT / "reports"
REP.mkdir(exist_ok=True)


def ex(name):
    return json.loads((ROOT / "data" / "examples" / f"{name}.json").read_text(encoding="utf-8"))


def names(arch):
    return sorted(n["id"] for n in arch["nodes"])


SC = []


def scenario(sid, title, given, actions, expected, actual, version, evidence):
    SC.append({"id": sid, "title": title, "input": given, "actions": actions, "expected": expected, "actual": actual,
               "ok": None, "version": version, "evidence": evidence})


# S01
p = new_project("Частичный проект", "S01-PARTIAL")
S.start(p, {"purpose": "Сайт записи на курсы", "public_web": True})
st0 = S.status(p)[0]
S.generate(p)
assum = [d["rule"] for d in p["decisions"] if d["status"] == "допущение"]
unk = [u["question"] for u in Q.unknowns(p)][:6]
scenario("S01", "Частично заполненный проект", "назначение и public_web=да, остальное пусто",
         "сохранить стартовую форму; сформировать предварительное предложение",
         "статус «черновик» до генерации; после - «требует уточнения», решения помечены как допущения, неизвестные перечислены",
         f"до: {st0}; после: {S.status(p)[0]}; допущения: {', '.join(assum)}; неизвестные (первые): {', '.join(unk)}",
         p["version"], "service.status, rules.generate, questionnaire.unknowns")
# S02
p = ex("shop-orbita"); S.answer(p, "admin_remote", False); vis0 = {q["id"] for q in Q.view(p)["questions"] if q["state"] not in ("hidden", "inactive")}
S.answer(p, "admin_remote", True); vis1 = {q["id"] for q in Q.view(p)["questions"] if q["state"] not in ("hidden", "inactive")}
new_q = sorted(vis1 - vis0)
scenario("S02", "Ветка удалённого администрирования", "пример SHOP-ORBITA, admin_remote: нет -> да",
         "ответить «да» на вопрос об удалённом администрировании", "появляются вопросы об источнике, способе, MFA и целях",
         "новые вопросы: " + ", ".join(new_q), p["version"], "questionnaire.view")
# S03
p = ex("shop-orbita"); S.generate(p); before = [d["rule"] for d in p["decisions"]]
ev = S.answer(p, "admin_method", "public_panel"); S.generate(p); after = [d["rule"] for d in p["decisions"]]
p2 = ex("shop-orbita"); ev2 = S.answer(p2, "admin_remote", False)
scenario("S03", "Изменение прежнего ответа", "SHOP-ORBITA: admin_method vpn_bastion -> public_panel; отдельно admin_remote да -> нет",
         "изменить ответ, пересчитать предложение",
         "решения пересчитаны (R05 -> R06, конфликт CF-ADMIN); ответы скрытой ветки помечены неактивными с записью в журнале",
         f"правила до: {','.join(before)}; после: {','.join(after)}; конфликты: {[c['id'] for c in p['conflicts']]}; "
         f"отключено ответов при admin_remote=нет: {sum(1 for e in ev2 if e['event'] == 'deactivated')}",
         p["version"], "answer_log, decisions")
# S04
p = ex("shop-orbita"); S.answer(p, "admin_mfa", unknown=True); S.generate(p); S.accept_all(p)
t = Q.tasks(p)
r07 = next(d for d in p["decisions"] if d["rule"] == "R07")
scenario("S04", "Неизвестный критичный факт", "SHOP-ORBITA: admin_mfa = «не знаю»", "ответить «не знаю», сформировать и принять предложение",
         "создана задача уточнения; R07 - допущение; статус «требует уточнения», «проверен» недоступен",
         f"задача: {t[0]['id']} (у кого: {t[0]['whom']}, блокирует {t[0]['blocked_decisions']}); R07: {r07['status']}; статус: {S.status(p)[0]}",
         p["version"], "questionnaire.tasks, service.status")
# S05
p = ex("shop-orbita")
with tempfile.TemporaryDirectory() as d:
    storage.save(p, d); q = storage.load(p["id"], d)
f = check_arch(q, q["versions"]["draft"])
scenario("S05", "Ручное размещение и соединение", "draft примера: 5 узлов, 4 связи, БД намеренно в DMZ",
         "разместить элементы, соединить, сохранить, открыть заново",
         "узлы, зоны и связи восстановлены; ошибка размещения видна в замечаниях, но черновик сохранён",
         f"узлы: {names(q['versions']['draft'])}; связей: {len(q['versions']['draft']['links'])}; замечания: " +
         "; ".join(f"{x['check']} {x['level']} {x['element']}" for x in f), q["version"], "editor.apply_op, storage.save/load, analysis.check_arch")
# S06
p = ex("shop-orbita"); r = S.generate(p)
added = [c["target"] for c in r["changes"] if c["kind"] == "добавлен узел"]
scenario("S06", "Автоматическое предложение", "SHOP-ORBITA с черновиком", "нажать «Сформировать предложение»",
         "версия proposed отдельно от draft; у каждого нового средства есть правило; неприменимые средства с причиной",
         f"изменений: {len(r['changes'])}; новые узлы: {', '.join(added)}; исключены: " +
         "; ".join(f"{e['type']} ({e['rule']}: {e['reason'][:60]}...)" for e in r["excluded"]), p["version"], "rules.generate, rules.diff")
# S07
p = ex("shop-orbita"); S.generate(p)
S.review(p, "node+:ids", "rejected", "нет бюджета на сенсор", "трафик между DMZ и Internal без сигнала IDS")
S.accept_all(p); fin = p["versions"]["final"]
c15 = [x for x in check_arch(p, fin) if x["check"] == "CHK15"]
scenario("S07", "Ручное отклонение рекомендации", "SHOP-ORBITA proposed", "отклонить node+:ids с причиной и остаточным ограничением, принять остальное",
         "IDS нет в final; отказ записан с причиной; проверки повторно запущены и показывают остаточное ограничение",
         f"ids в final: {'ids' in names(fin)}; замечание CHK15: {c15[0]['message'] if c15 else 'нет'}", p["version"], "service.review, analysis CHK15")
# S08, S09, S12 на итоговой версии магазина
p = ex("shop-orbita"); S.generate(p); S.accept_all(p)
paths = {x["name"]: x for x in standard_paths(p, p["versions"]["final"])}
d = paths["Прямое соединение Internet -> БД"]
scenario("S08", "Запрет прямого Internet -> БД", "final SHOP-ORBITA", "проверить путь users -> db tcp/5432",
         "blocked: соединения нет в разрешениях, запрет по умолчанию", f"{d['status']}: {d['steps'][0]['basis']}", p["version"], "analysis.connection_allowed")
o, f_ = paths["Пользователь читает свою запись"], paths["Пользователь читает чужую запись через разрешённый API"]
scenario("S09", "Своя и чужая запись через разрешённый API", "final SHOP-ORBITA, U-1 читает A02 владельца U-1 и U-2",
         "проверить оба пути", "сетевой путь одинаковый; своя - reachable, чужая - blocked авторизацией scope=own",
         f"своя: {o['status']} ({o['steps'][-1]['basis']}); чужая: {f_['status']} ({f_['steps'][-1]['basis']})", p["version"], "analysis.authorize")
# S10
with tempfile.TemporaryDirectory() as dd:
    text = json.dumps(p, ensure_ascii=False)
    q = storage.import_project(text, dd)
same = sha256(q["versions"]) == sha256(p["versions"])
scenario("S10", "Экспорт и повторный импорт", "final SHOP-ORBITA", "экспорт JSON, импорт в новый каталог проектов",
         "версии draft/proposed/final, связи и решения совпадают", f"совпадение версий по SHA-256: {same}; связей в final: {len(q['versions']['final']['links'])}",
         q["version"], "storage.import_project")
# S11
res = []
for nm in ("video-proc", "med-portal"):
    x = ex(nm); S.generate(x); S.accept_all(x)
    res.append(f"{x['id']}: узлы {names(x['versions']['final'])}; статус {S.status(x)[0]}")
scenario("S11", "Применение к двум другим кейсам", "VIDEO-PROC (PaaS, загрузка файлов), MED-PORTAL (собственная, публичная админка)",
         "сформировать и принять предложение", "разные наборы средств и разные статусы; изолированный обработчик только у видеосервиса, IPS только у медпортала",
         " | ".join(res), 1, "rules.generate на data/examples")
# S12
x = ex("med-portal"); S.generate(x); S.accept_all(x)
before = S.status(x)[0]
S.answer(x, "backup_delete_role", "separate"); S.answer(x, "contractor_revocation", True)
x.setdefault("conflict_resolution", {}).update({"CF-ADMIN": "принять VPN + bastion", "CF-DB": "сотрудники работают через функции приложения"})
S.answer(x, "admin_mfa", True)
S.generate(x); S.accept_all(x)
pp = {y["name"]: y["status"] for y in standard_paths(x, x["versions"]["final"])}
scenario("S12", "Сохранение законных операций после исправлений", "MED-PORTAL: есть нарушения",
         "отдельная роль копий, процедура отзыва подрядчика, MFA, выбор вариантов конфликтов, пересчёт",
         "ошибок нет; пациент читает свою запись, администратор работает через управляемый путь; чужая запись и прямые пути закрыты",
         f"статус до: {before}; после: {S.status(x)[0]}; пути: " + "; ".join(f"{k} - {v}" for k, v in pp.items()), x["version"], "analysis.standard_paths")

# ---------- опыты ----------
EXP = []
p = ex("shop-orbita"); S.generate(p); S.accept_all(p)
cp = compromise(p, p["versions"]["final"], "proxy")
EXP.append({"id": "E1", "title": "Публичный узел (proxy) захвачен", "change": "атакующий управляет веб-входом",
            "result": cp, "conclusion": "API доступен только по разрешённому HTTPS 8443 с правами пользователя запроса; "
            "соединения с БД, копиями и секретами у proxy нет; сервисной роли с правами на данные у proxy нет. "
            "Всё, что API отдаёт по законным запросам, остаётся доступным."})
EXP.append({"id": "E2", "title": "WAF отключён, параметризация включена", "change": "waf_enabled=false",
            "result": {"WAF вкл, параметризация вкл": sql_injection(True, True), "WAF выкл, параметризация вкл": sql_injection(False, True),
                       "WAF вкл, шаблон неизвестен, параметризации нет": sql_injection(True, False, known_pattern=False),
                       "WAF выкл, параметризации нет": sql_injection(False, False)},
            "conclusion": "слои независимы: при отключённом WAF параметризация всё равно блокирует инъекцию; без параметризации "
                          "неизвестный WAF шаблон проходит, и раскрываются таблицы, доступные роли приложения"})
EXP.append({"id": "E3", "title": "SIEM сформировала alert без настроенной реакции", "change": "reaction_configured=false",
            "result": {"без реакции": siem_alert(False), "с реакцией (блокировка учётной записи через 3 мин)": siem_alert(True, 2, 3)},
            "conclusion": "оповещение есть, путь остаётся reachable; блокировку даёт только настроенная реакция, и даже она не отменяет уже выполненные запросы"})
EXP.append({"id": "E4", "title": "Копия есть: проверка фактического восстановления", "change": "измерения пробного восстановления",
            "result": {"измерено": recovery("2026-11-20T14:00", "2026-11-20T03:00", "2026-11-20T15:30", "2026-11-20T19:10", 24, 4),
                       "нет отметки о подтверждении сервиса": recovery("2026-11-20T14:00", "2026-11-20T03:00", "2026-11-20T15:30", None, 24, 4)},
            "conclusion": "потеря данных 11 ч укладывается в RPO 24 ч, полный простой 5,17 ч превышает RTO 4 ч; без измерения возвращения сервиса вывод unknown"})

# ---------- дефекты ----------
DEF = []
ddir = REP / "defects"
if ddir.exists():
    shutil.rmtree(ddir)
ddir.mkdir()
base = ex("shop-orbita")
def defect(code, title, mutate, fix):
    bad = copy.deepcopy(base); mutate(bad)
    (ddir / f"{code}_до.json").write_text(json.dumps(bad, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        storage.parse_import(json.dumps(bad, ensure_ascii=False)); errs = []
    except storage.ImportErrorWithIssues as exc:
        errs = exc.issues
    fix(bad)
    (ddir / f"{code}_после.json").write_text(json.dumps(bad, ensure_ascii=False, indent=2), encoding="utf-8")
    after = errors_only(validate_project(bad))
    S.generate(bad); S.accept_all(bad)
    DEF.append({"id": code, "title": title, "errors_before": errs, "errors_after": after, "status_after": S.status(bad)[0]})
lk = lambda p: p["versions"]["draft"]["links"]
defect("D1", "связь с отсутствующим узлом", lambda p: lk(p)[0].__setitem__("dst", "ghost"), lambda p: lk(p)[0].__setitem__("dst", "proxy"))
defect("D2", "порт 70000", lambda p: lk(p)[0].__setitem__("port", 70000), lambda p: lk(p)[0].__setitem__("port", 443))
defect("D3", "критичный ответ строкой «false»", lambda p: p["answers"]["admin_mfa"].__setitem__("value", "false"),
       lambda p: p["answers"]["admin_mfa"].__setitem__("value", True))

(REP / "scenarios.json").write_text(json.dumps(SC, ensure_ascii=False, indent=2), encoding="utf-8")
(REP / "experiments.json").write_text(json.dumps(EXP, ensure_ascii=False, indent=2), encoding="utf-8")
(REP / "defects.json").write_text(json.dumps(DEF, ensure_ascii=False, indent=2), encoding="utf-8")
md = ["# Протокол 12 сквозных сценариев", ""]
for s in SC:
    md += [f"## {s['id']}. {s['title']}", f"- Вход: {s['input']}", f"- Действия: {s['actions']}", f"- Ожидается: {s['expected']}",
           f"- Фактически: {s['actual']}", f"- Версия проекта: {s['version']}", f"- Доказательство: {s['evidence']}", ""]
(REP / "scenarios.md").write_text("\n".join(md), encoding="utf-8")
md = ["# Опыты с изменением одного условия", ""]
for e in EXP:
    md += [f"## {e['id']}. {e['title']}", f"- Изменение: {e['change']}", "```", json.dumps(e["result"], ensure_ascii=False, indent=1), "```",
           f"- Вывод: {e['conclusion']}", ""]
(REP / "experiments.md").write_text("\n".join(md), encoding="utf-8")
md = ["# Контрольные дефекты", ""]
for d in DEF:
    md += [f"## {d['id']}. {d['title']}", "До исправления:"] + [f"- [{e['code']}] {e['where']} / {e['field']}: {e['message']}" for e in d["errors_before"]] + \
          [f"После исправления: ошибок {len(d['errors_after'])}, повторный расчёт выполнен, статус: {d['status_after']}", ""]
(REP / "defects.md").write_text("\n".join(md), encoding="utf-8")
print("сценариев", len(SC), "опытов", len(EXP), "дефектов", len(DEF))

# ---------- эталонный сохранённый проект с версиями draft/proposed/final и экспорт ----------
from archlab.project_card import build_card  # noqa: E402
from archlab.diagram import render  # noqa: E402
ref = ex("shop-orbita")
ref["id"], ref["name"] = "SHOP-ORBITA-FINAL", "Интернет-магазин «Орбита» (итоговая версия)"
S.generate(ref)
S.review(ref, "node~:db", "accepted")
S.accept_all(ref)
storage.save(ref, bump=False)
exp = ROOT / "exports"
exp.mkdir(exist_ok=True)
stem = f"{ref['id']}_v{ref['version']}"
(exp / f"{stem}.json").write_text(json.dumps(ref, ensure_ascii=False, indent=2), encoding="utf-8")
(exp / f"{stem}_schema.svg").write_text(render(ref, "final", ("network", "admin")), encoding="utf-8")
(exp / f"{stem}_service_paths.svg").write_text(render(ref, "final", ("logs", "backup")), encoding="utf-8")
(exp / f"{stem}_card.html").write_text(build_card(ref), encoding="utf-8")
print("эталонный проект:", ref["id"], S.status(ref)[0])
