"""Случаи 19-24: пути, авторизация, экспорт, повторяемость."""
import copy
import json
import tempfile
import unittest

try:
    from protocol import Case, example
except ImportError:
    from tests.protocol import Case, example
from archlab import service as S, storage
from archlab.analysis import connection_allowed, authorize, check_path, combine_alternatives, standard_paths
from archlab.models import sha256


def final(name="shop-orbita"):
    p = example(name); S.generate(p); S.accept_all(p); return p


class Analysis(Case):
    def test_19_default_deny(self):
        p = final(); a = p["versions"]["final"]
        self.check(19, "запрет по умолчанию", "users->db tcp/5432 и users->anti_ddos tcp/443",
                   (False, True), (connection_allowed(a, "users", "db", "tcp", 5432) is not None,
                                   connection_allowed(a, "users", "anti_ddos", "tcp", 443) is not None))

    def test_20_own_foreign(self):
        p = final(); a = p["versions"]["final"]
        own = authorize(a, "role_customer", "read", "A02", "U-1", "U-1")[0]
        foreign = authorize(a, "role_customer", "read", "A02", "U-2", "U-1")[0]
        self.check(20, "свой и чужой объект", "role_customer read A02, владелец U-1 / U-2", (True, False), (own, foreign))

    def test_21_unknown_and_deny(self):
        p = final(); a = p["versions"]["final"]
        r1 = check_path(a, {"name": "x", "hops": [["users", "anti_ddos", "tcp", 443]], "facts": [{"name": "MFA", "value": None}]})
        r2 = check_path(a, {"name": "y", "hops": [["users", "db", "tcp", 5432]], "facts": [{"name": "MFA", "value": None}]})
        self.check(21, "неизвестность вместе с явным отказом", "путь с unknown; путь с unknown и fail; альтернативы",
                   ("unknown", "blocked", "unknown", "reachable"),
                   (r1["status"], r2["status"], combine_alternatives([r1, r2]),
                    combine_alternatives([r1, r2, {"status": "reachable"}])))

    def test_22_legit_kept(self):
        p = example("shop-orbita"); S.generate(p); S.accept_all(p)
        st = {x["name"]: x["status"] for x in standard_paths(p, p["versions"]["final"])}
        self.check(22, "сохранение законной операции после исправлений", "final магазина",
                   ("reachable", "blocked", "reachable"),
                   (st["Пользователь читает свою запись"], st["Пользователь читает чужую запись через разрешённый API"],
                    st["Администратор -> db через управляемый путь"]))

    def test_23_export_import(self):
        p = final()
        with tempfile.TemporaryDirectory() as d:
            q = storage.import_project(json.dumps(p, ensure_ascii=False), d)
        same = [l["id"] for l in q["versions"]["final"]["links"]] == [l["id"] for l in p["versions"]["final"]["links"]]
        self.check(23, "экспорт/импорт без потери связей", "экспорт final в JSON и импорт в пустой каталог",
                   (True, sha256(p["versions"]), True), (same, sha256(q["versions"]), q["id"] == p["id"]))

    def test_24_repeatable(self):
        src = example("shop-orbita"); before = sha256(src)
        p1 = copy.deepcopy(src); S.generate(p1); S.accept_all(p1)
        p2 = copy.deepcopy(src); S.generate(p2); S.accept_all(p2)
        self.check(24, "повторяемость без изменения исходных данных", "два независимых расчёта",
                   (True, True, True), (sha256(p1["versions"]) == sha256(p2["versions"]), sha256(src) == before,
                                        S.analyze(p1)["findings"] == S.analyze(p2)["findings"]))


if __name__ == "__main__":
    unittest.main()
