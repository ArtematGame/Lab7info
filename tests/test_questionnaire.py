"""Случаи 7-12: адаптивный опрос."""
import tempfile
import unittest

try:
    from protocol import Case, example
except ImportError:
    from tests.protocol import Case, example
from archlab import questionnaire as Q, service as S, storage
from archlab.models import new_project


def visible(p):
    return {q["id"] for q in Q.view(p)["questions"] if q["state"] not in ("hidden", "inactive")}


class Questionnaire(Case):
    def test_07_appears(self):
        p = new_project("t"); a = "admin_method" in visible(p)
        Q.answer(p, "placement", "iaas"); Q.answer(p, "admin_remote", True); b = "admin_method" in visible(p)
        self.check(7, "появление вопроса", "placement=iaas, admin_remote=да", (False, True), (a, b))

    def test_08_hide_branch(self):
        p = new_project("t"); Q.answer(p, "placement", "iaas"); Q.answer(p, "admin_remote", True); Q.answer(p, "admin_method", "bastion")
        Q.answer(p, "admin_remote", False)
        self.check(8, "скрытие неприменимой ветки", "admin_remote: да -> нет",
                   (False, False, "deactivated"), ("admin_method" in visible(p), p["answers"]["admin_method"]["active"], p["answer_log"][-1]["event"]))

    def test_09_recompute(self):
        p = example("shop-orbita"); S.generate(p); before = "R05" in [d["rule"] for d in p["decisions"]]
        S.answer(p, "admin_method", "public_panel"); S.generate(p)
        rules = [d["rule"] for d in p["decisions"]]
        self.check(9, "пересчёт решений после ответа", "admin_method: vpn_bastion -> public_panel",
                   (True, False, True, ["CF-ADMIN"]), (before, "R05" in rules, "R06" in rules, [c["id"] for c in p["conflicts"]]))

    def test_10_unknown_kept(self):
        p = example("shop-orbita"); S.answer(p, "admin_mfa", unknown=True)
        a = p["answers"]["admin_mfa"]
        self.check(10, "сохранение «не знаю»", "admin_mfa = не знаю", (True, None, True), (a["unknown"], a["value"], a["active"]))

    def test_11_task(self):
        p = example("shop-orbita"); S.answer(p, "admin_mfa", unknown=True)
        t = Q.tasks(p)
        self.check(11, "задача уточнения", "admin_mfa = не знаю (критичный)",
                   [("T-admin_mfa", "администратор системы", ["R07"])], [(x["id"], x["whom"], x["blocked_decisions"]) for x in t])

    def test_12_resume(self):
        with tempfile.TemporaryDirectory() as d:
            p = new_project("resume", "PRJ-RESUME"); Q.answer(p, "purpose", "тест"); Q.answer(p, "users", ["customers"])
            nxt = Q.view(p)["next"]; storage.save(p, d)
            again = storage.load("PRJ-RESUME", d)
        self.check(12, "продолжение сохранённого опроса", "сохранить после 2 ответов и открыть снова",
                   (nxt, 2), (Q.view(again)["next"], len(again["answers"])))

    def test_29_admin_branch_questions(self):
        p = new_project("t"); Q.answer(p, "placement", "onprem"); Q.answer(p, "admin_remote", True)
        new = sorted(visible(p) & {"admin_source", "admin_method", "admin_mfa", "admin_targets"})
        self.check(29, "ветка удалённого администрирования", "admin_remote = да",
                   ["admin_method", "admin_mfa", "admin_source", "admin_targets"], new)

    def test_30_hidden_answer_not_used(self):
        p = example("shop-orbita"); S.answer(p, "placement", "saas"); S.generate(p)
        ids = {n["id"] for n in p["versions"]["proposed"]["nodes"]}
        self.check(30, "ответ скрытой ветки не используется", "placement: iaas -> saas (has_db был true)",
                   (False, True, False), ("db" in ids, "saas_provider" in ids, p["answers"]["has_db"]["active"]))


if __name__ == "__main__":
    unittest.main()
