"""Случаи 1-6: проверка входа."""
import json
import tempfile
import unittest

try:
    from protocol import Case, example
except ImportError:
    from tests.protocol import Case, example
from archlab import storage
from archlab.validation import validate_project, errors_only


def codes(p):
    return sorted({(i["where"], i["field"], i["code"]) for i in errors_only(validate_project(p))})


class Validation(Case):
    def test_01_required(self):
        p = example("shop-orbita"); del p["assets"][1]["owner"]
        self.check(1, "обязательные поля", "у актива A02 удалено owner", [("assets/A02", "owner", "missing_field")], codes(p))

    def test_02_duplicate(self):
        p = example("shop-orbita"); p["versions"]["draft"]["nodes"][1]["id"] = "users"
        got = [c for c in codes(p) if c[2] == "duplicate_id"]
        self.check(2, "дубликат id", "второй узел draft получил id users", [("versions/draft/nodes/users", "id", "duplicate_id")], got)

    def test_03_reference(self):
        p = example("shop-orbita"); p["versions"]["draft"]["links"][0]["dst"] = "ghost"
        lid = p["versions"]["draft"]["links"][0]["id"]
        self.check(3, "неизвестная ссылка", "связь ведёт на узел ghost", [(f"versions/draft/links/{lid}", "dst", "bad_reference")], codes(p))

    def test_04_port(self):
        p = example("shop-orbita"); l = p["versions"]["draft"]["links"][0]; l["port"] = 70000
        self.check(4, "неверный порт", "port = 70000", [(f"versions/draft/links/{l['id']}", "port", "bad_port")], codes(p))

    def test_05_string_bool(self):
        p = example("shop-orbita"); p["answers"]["public_web"]["value"] = "false"
        self.check(5, "строка вместо bool", "public_web.value = 'false'", [("answers/public_web", "value", "wrong_type")], codes(p))

    def test_06_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            before = storage.list_projects(d)
            try:
                storage.import_project('{"id": "X", "assets": [', d)
                res = "принят"
            except storage.ImportErrorWithIssues as exc:
                res = exc.issues[0]["code"]
            after = storage.list_projects(d)
        self.check(6, "повреждённый JSON", "обрезанный файл импорта", ("bad_json", True), (res, before == after))

    def test_31_import_keeps_existing(self):
        with tempfile.TemporaryDirectory() as d:
            p = example("shop-orbita"); storage.save(p, d, bump=False)
            bad = example("shop-orbita"); bad["answers"]["public_web"]["value"] = "false"
            try:
                storage.import_project(json.dumps(bad), d); res = "принят"
            except storage.ImportErrorWithIssues:
                res = "отклонён"
            kept = storage.load("SHOP-ORBITA", d)["answers"]["public_web"]["value"]
        self.check(31, "ошибочный импорт не портит сохранённое", "импорт копии с 'false'", ("отклонён", True), (res, kept))


if __name__ == "__main__":
    unittest.main()
