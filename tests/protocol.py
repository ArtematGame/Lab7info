"""Протокол тестов: вход, ожидание, факт -> reports/tests.txt."""
import atexit
import copy
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECORDS = []
_EX = {}


def example(name):
    """Свежая копия входного примера из data/examples."""
    if name not in _EX:
        _EX[name] = json.loads((ROOT / "data" / "examples" / f"{name}.json").read_text(encoding="utf-8"))
    return copy.deepcopy(_EX[name])


class Case(unittest.TestCase):
    def check(self, n, title, given, expected, actual):
        RECORDS.append({"n": n, "title": title, "given": given, "expected": expected, "actual": actual, "ok": expected == actual})
        self.assertEqual(expected, actual, f"случай {n}: {title}")


def _write():
    if not RECORDS:
        return
    rows = sorted(RECORDS, key=lambda r: r["n"])
    ok = sum(r["ok"] for r in rows)
    out = ["Протокол автоматических тестов ArchLab", "Запуск: python3 -m unittest discover -s tests -v",
           f"Случаев: {len(rows)}, пройдено: {ok}, не пройдено: {len(rows) - ok}", ""]
    for r in rows:
        out += [f"{r['n']:02d}. {r['title']} - {'пройден' if r['ok'] else 'НЕ ПРОЙДЕН'}", f"    вход: {r['given']}",
                f"    ожидается: {r['expected']}", f"    фактически: {r['actual']}"]
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "tests.txt").write_text("\n".join(out) + "\n", encoding="utf-8")


atexit.register(_write)
