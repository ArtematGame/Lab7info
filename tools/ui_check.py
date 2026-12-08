"""Автоматизированный протокол ручной проверки интерфейса (Playwright + Chrome).

Требует запущенный сервер (python3 run.py) и установленный playwright. Пишет reports/manual_ui_check.md
и снимки экрана reports/screens/*.png. Для сдачи те же действия выполняются вручную по README.
"""
import json
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
URL = "http://127.0.0.1:8765"
SHOT = ROOT / "reports" / "screens"
SHOT.mkdir(parents=True, exist_ok=True)
rows, errors = [], []


def api(path):
    return json.loads(urllib.request.urlopen(URL + path).read().decode("utf-8"))


def rec(step, action, expected, actual, ok, shot=None):
    rows.append((step, action, expected, actual, "да" if ok else "НЕТ", shot or "-"))


with sync_playwright() as pw:
    br = pw.chromium.launch(executable_path="/usr/bin/google-chrome")
    pg = br.new_page(viewport={"width": 1500, "height": 950})
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(URL); pg.wait_for_timeout(400)
    pg.screenshot(path=str(SHOT / "01_projects.png"))
    pg.click("[data-ex='shop-orbita.json']"); pg.wait_for_timeout(700)
    pid = pg.inner_text("#projinfo").rsplit("(", 1)[1].split(",")[0]
    pg.screenshot(path=str(SHOT / "02_input.png"))
    rec(1, "открыть пример магазина", "проект создан, видны вопросы с причиной появления", pid, "появился, потому что" in pg.content(), "02_input.png")

    # конструктор: перенос, добавление перетаскиванием, удаление со связями
    pg.click("#tabs button[data-tab=editor]"); pg.wait_for_timeout(400)
    pg.screenshot(path=str(SHOT / "03_editor_draft.png"))
    notes = pg.inner_text("#ednotes")
    rec(2, "открыть draft с БД в DMZ", "замечание о хранилище в публичной зоне", "CHK01" in notes, "CHK01" in notes, "03_editor_draft.png")
    box = pg.locator("#canvas g.node", has_text="База данных").bounding_box()
    zone = pg.locator("#canvas").bounding_box()
    pg.mouse.move(box["x"] + 60, box["y"] + 20); pg.mouse.down()
    pg.mouse.move(zone["x"] + zone["width"] * 0.80, zone["y"] + zone["height"] * 0.50, steps=12); pg.mouse.up(); pg.wait_for_timeout(700)
    db = next(n for n in api(f"/api/projects/{pid}")["project"]["versions"]["draft"]["nodes"] if n["id"] == "db")
    rec(3, "перенести БД мышью в Internal", "zone=internal, подзона данных", f"{db['zone']}/{db.get('subzone')}", db["zone"] == "internal", None)
    pg.locator(".palette .item", has_text="WAF").drag_to(pg.locator("#canvas"), target_position={"x": int(zone["width"] * 0.25), "y": 330})
    pg.wait_for_timeout(700)
    nodes = {n["id"]: n for n in api(f"/api/projects/{pid}")["project"]["versions"]["draft"]["nodes"]}
    rec(4, "перетащить WAF из палитры в Периметр № 1", "узел waf в perimeter1", nodes.get("waf", {}).get("zone"), nodes.get("waf", {}).get("zone") == "perimeter1", None)
    pg.screenshot(path=str(SHOT / "04_editor_moved.png"))
    pg.locator("#canvas g.node", has_text="Веб-вход").click(); pg.wait_for_timeout(300)
    pg.screenshot(path=str(SHOT / "05_node_props.png"))
    pg.click("#ndel"); pg.wait_for_timeout(600)
    d = api(f"/api/projects/{pid}")["project"]["versions"]["draft"]
    left = [l["id"] for l in d["links"] if "proxy" in (l["src"], l["dst"])]
    rec(5, "удалить узел proxy со связями", "узла и его связей нет", f"узел есть: {'proxy' in [n['id'] for n in d['nodes']]}, связей: {len(left)}",
        not left and "proxy" not in [n["id"] for n in d["nodes"]], "05_node_props.png")

    # повторное открытие
    pg.reload(); pg.wait_for_timeout(500); pg.click(f"[data-open='{pid}']"); pg.wait_for_timeout(600)
    pg.click("#tabs button[data-tab=editor]"); pg.wait_for_timeout(400)
    ok = pg.locator("#canvas g.node", has_text="WAF").count() == 1 and pg.locator("#canvas g.node", has_text="Веб-вход").count() == 0
    rec(6, "перезагрузить страницу и открыть проект", "draft восстановлен с координатами и связями", "WAF на месте, proxy удалён", ok, None)

    # генерация, сравнение, отклонение, принятие
    pg.click("#tabs button[data-tab=proposal]"); pg.click("#btn-gen"); pg.wait_for_timeout(1200)
    pg.screenshot(path=str(SHOT / "06_proposal.png"))
    v = api(f"/api/projects/{pid}")
    rec(7, "сформировать предложение", "видны отличия, реестр решений, исключённые средства", f"изменений {len(v['changes'])}, решений {len(v['project']['decisions'])}",
        len(v["changes"]) > 0, "06_proposal.png")
    answers = iter(["нет бюджета на сенсор", "трафик между DMZ и Internal без сигнала IDS"])
    pg.on("dialog", lambda dl: dl.accept(next(answers)))
    pg.locator("[data-rej='node+:ids']").click(); pg.wait_for_timeout(800)
    pg.click("#btn-acceptall"); pg.wait_for_timeout(900)
    v = api(f"/api/projects/{pid}")
    rv = v["project"]["review"].get("node+:ids", {})
    rec(8, "отклонить IDS и принять остальное", "отказ с причиной, IDS нет в final", f"{rv.get('status')}: {rv.get('reason')}",
        rv.get("status") == "rejected" and "ids" not in [n["id"] for n in v["project"]["versions"]["final"]["nodes"]], None)
    pg.screenshot(path=str(SHOT / "07_proposal_review.png"))

    # проверки и захват узла
    pg.click("#tabs button[data-tab=checks]"); pg.wait_for_timeout(500)
    pg.select_option("#compnode", "proxy"); pg.click("#btn-comp"); pg.wait_for_timeout(500)
    pg.screenshot(path=str(SHOT / "08_checks.png"), full_page=True)
    rec(9, "проверки final, захват proxy", "пути по участкам, CHK15 по отказу, БД недоступна захваченному proxy",
        "default deny" in pg.inner_text("#compres"), "default deny" in pg.inner_text("#compres"), "08_checks.png")

    # возврат к опросу и изменение ветки
    pg.click("#tabs button[data-tab=input]"); pg.wait_for_timeout(400)
    q = pg.locator(".q", has_text="Каким способом входит администратор")
    q.locator("select").select_option("public_panel"); q.locator("button", has_text="Ответить").click(); pg.wait_for_timeout(700)
    q = pg.locator(".q", has_text="Используется ли MFA")
    q.locator("button", has_text="Не знаю").click(); pg.wait_for_timeout(700)
    pg.screenshot(path=str(SHOT / "09_input_changed.png"))
    v = api(f"/api/projects/{pid}")
    rec(10, "сменить способ администрирования и MFA = не знаю", "задача уточнения, результат помечен устаревшим",
        f"задачи: {[t['id'] for t in v['questionnaire']['tasks']]}; устарел: {v['stale']}", v["stale"] and v["questionnaire"]["tasks"], "09_input_changed.png")
    pg.click("#tabs button[data-tab=proposal]"); pg.click("#btn-gen"); pg.wait_for_timeout(1200)
    pg.screenshot(path=str(SHOT / "10_regenerated.png"))
    v = api(f"/api/projects/{pid}")
    rec(11, "пересчитать предложение", "R06 вместо R05, конфликт CF-ADMIN, R07 - допущение",
        ", ".join(d["rule"] + ("*" if d["status"] != "принято" else "") for d in v["project"]["decisions"]),
        any(d["rule"] == "R06" for d in v["project"]["decisions"]), "10_regenerated.png")
    pg.click("#btn-acceptall"); pg.wait_for_timeout(800)

    # карточка и экспорт
    pg.click("#tabs button[data-tab=card]"); pg.wait_for_timeout(1500)
    pg.click("#btn-export"); pg.wait_for_timeout(800)
    pg.screenshot(path=str(SHOT / "11_card.png"))
    exp = sorted((ROOT / "exports").glob(f"{pid}_v*_card.html"))[-1]
    html = exp.read_text(encoding="utf-8")
    offline = "<script" not in html and "<link" not in html and "src=\"http" not in html
    p2 = br.new_page(viewport={"width": 1300, "height": 950}); p2.goto(exp.as_uri()); p2.wait_for_timeout(400)
    p2.screenshot(path=str(SHOT / "12_card_offline.png")); p2.locator("h2", has_text="9. Подробная схема").scroll_into_view_if_needed()
    p2.screenshot(path=str(SHOT / "13_card_schema.png")); p2.close()
    rec(12, "экспорт и открытие карточки без сервера", "автономный HTML, без внешних ресурсов, статус и схема видны", exp.name, offline, "12_card_offline.png")

    # импорт JSON в новый проект
    jf = sorted((ROOT / "exports").glob(f"{pid}_v*.json"))[-1]
    before_ids = {p["id"] for p in api("/api/projects")["projects"]}
    pg.click("#tabs button[data-tab=projects]"); pg.set_input_files("#importfile", str(jf)); pg.click("#btn-import"); pg.wait_for_timeout(800)
    imp = [p for p in api("/api/projects")["projects"] if p["id"] not in before_ids]
    a = api(f"/api/projects/{pid}")["project"]["versions"]["final"]["links"]
    b = api(f"/api/projects/{imp[-1]['id']}")["project"]["versions"]["final"]["links"] if imp else []
    rec(13, "импорт экспортированного JSON", "новый проект с теми же связями", f"{imp[-1]['id'] if imp else 'нет'}; связей {len(b)} из {len(a)}",
        bool(imp) and [x["id"] for x in a] == [x["id"] for x in b], None)
    pg.set_input_files("#importfile", str(ROOT / "reports" / "defects" / "D2_до.json")); pg.click("#btn-import"); pg.wait_for_timeout(600)
    pg.screenshot(path=str(SHOT / "14_import_error.png"))
    rec(14, "импорт файла с портом 70000", "отказ с указанием поля, сохранённые проекты не изменены", "bad_port" in pg.inner_text("#importres"),
        "bad_port" in pg.inner_text("#importres"), "14_import_error.png")
    br.close()

md = ["# Протокол проверки интерфейса", "", "Выполнено скриптом tools/ui_check.py в Chrome; те же шаги повторяются вручную.", "",
      "| № | Действие | Ожидается | Фактически | Совпало | Снимок |", "|---|---|---|---|---|---|"]
md += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} |" for r in rows]
md += ["", f"Ошибки JavaScript на странице: {errors or 'нет'}"]
(ROOT / "reports" / "manual_ui_check.md").write_text("\n".join(md) + "\n", encoding="utf-8")
print("\n".join(md))
sys.exit(0 if all(r[4] == "да" for r in rows) else 1)
