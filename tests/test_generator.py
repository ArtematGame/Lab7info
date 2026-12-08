"""Случаи 13-18: генератор, объяснения, конструктор."""
import tempfile
import unittest

try:
    from protocol import Case, example
except ImportError:
    from tests.protocol import Case, example
from archlab import service as S, storage
from archlab.analysis import check_arch
from archlab.models import sha256


class Generator(Case):
    def test_13_rule_condition(self):
        p = example("shop-orbita"); S.generate(p); a = "ips" in {n["id"] for n in p["versions"]["proposed"]["nodes"]}
        S.answer(p, "inline_blocking", True); S.generate(p); b = "ips" in {n["id"] for n in p["versions"]["proposed"]["nodes"]}
        self.check(13, "условие правила генератора", "inline_blocking: нет -> да (R18)", (False, True), (a, b))

    def test_14_explanation(self):
        p = example("shop-orbita"); S.generate(p)
        d = next(x for x in p["decisions"] if x["rule"] == "R03")
        self.check(14, "объяснение решения", "решение D-R03",
                   (True, True, True, True, True),
                   (any(a["question"] == "has_db" for a in d["answers"]), bool(d["requirement"]), "db" in d["elements"],
                    bool(d["effect"]), bool(d["check"])))

    def test_15_no_duplicates(self):
        p = example("shop-orbita"); S.generate(p); a = sha256(p["versions"]["proposed"])
        S.generate(p); arch = p["versions"]["proposed"]
        self.check(15, "отсутствие дублей при повторной генерации", "два запуска на тех же данных",
                   (True, len(arch["nodes"]), len(arch["links"])),
                   (a == sha256(arch), len({n["id"] for n in arch["nodes"]}), len({l["id"] for l in arch["links"]})))

    def test_16_manual_placement(self):
        p = example("shop-orbita")
        S.edit(p, "draft", {"op": "add_node", "type": "waf", "zone": "perimeter1"})
        S.edit(p, "draft", {"op": "move_node", "id": "db", "zone": "internal", "subzone": "data"})
        n = {x["id"]: x for x in p["versions"]["draft"]["nodes"]}
        self.check(16, "ручное размещение", "добавить waf в Периметр №1, перенести db в Internal/данные",
                   ("perimeter1", "internal", "data"), (n["waf"]["zone"], n["db"]["zone"], n["db"]["subzone"]))

    def test_17_links_saved(self):
        with tempfile.TemporaryDirectory() as d:
            p = example("shop-orbita"); storage.save(p, d)
            q = storage.load(p["id"], d)
            same = [l["id"] for l in q["versions"]["draft"]["links"]] == [l["id"] for l in p["versions"]["draft"]["links"]]
            S.edit(q, "draft", {"op": "remove_node", "id": "proxy"})
            left = [l["id"] for l in q["versions"]["draft"]["links"] if "proxy" in (l["src"], l["dst"], l.get("tls_termination"))]
            from archlab.validation import validate_project, errors_only
            valid = errors_only(validate_project(q)) == []
        self.check(17, "сохранение связей", "сохранить/открыть draft, затем удалить узел proxy (на него ссылалась точка TLS)", (True, [], True), (same, left, valid))

    def test_18_admin_path(self):
        p = example("shop-orbita")
        S.edit(p, "draft", {"op": "add_node", "type": "admin_ws", "zone": "internet"})
        S.edit(p, "draft", {"op": "add_link", "src": "admin_ws", "dst": "db", "protocol": "SSH", "port": 22, "layer": "admin", "tls": True, "basis": "удобно"})
        f = [x["check"] for x in check_arch(p, p["versions"]["draft"]) if x["level"] == "error"]
        self.check(18, "опасный административный путь", "admin_ws (Internet) -> db:22 слой admin", True, "CHK02" in f)

    def test_25_waf_tls(self):
        p = example("shop-orbita"); S.generate(p); S.accept_all(p)
        for l in p["versions"]["final"]["links"]:
            if l["dst"] == "waf":
                l["tls_termination"] = "proxy"
        f = [x["check"] for x in check_arch(p, p["versions"]["final"])]
        self.check(25, "WAF без доступа к HTTP", "TLS на входе в WAF завершается дальше, на proxy", True, "CHK06" in f)

    def test_26_conflict(self):
        p = example("med-portal"); S.generate(p)
        self.check(26, "конфликт требований", "медпортал: прямой доступ сотрудников к БД и публичная админка",
                   ["CF-ADMIN", "CF-DB"], sorted(c["id"] for c in p["conflicts"]))

    def test_27_reject(self):
        p = example("shop-orbita"); S.generate(p)
        S.review(p, "node+:ids", "rejected", "нет бюджета на сенсор", "подозрительный трафик между DMZ и Internal не замечается")
        S.accept_all(p)
        f = [x for x in check_arch(p, p["versions"]["final"]) if x["check"] == "CHK15"]
        self.check(27, "ручное отклонение рекомендации", "отклонён node+:ids с причиной",
                   (False, 1), ("ids" in {n["id"] for n in p["versions"]["final"]["nodes"]}, len(f)))

    def test_28_unknown_blocks_ok_status(self):
        p = example("shop-orbita"); S.generate(p); S.accept_all(p); a = S.status(p)[0]
        S.answer(p, "admin_mfa", unknown=True); S.generate(p); S.accept_all(p); b = S.status(p)[0]
        self.check(28, "неизвестный критичный факт исключает статус «проверен»", "admin_mfa: да -> не знаю",
                   ("проверен по реализованным правилам", "требует уточнения"), (a, b))


if __name__ == "__main__":
    unittest.main()
