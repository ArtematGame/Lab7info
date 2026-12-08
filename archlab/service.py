"""Сценарии работы с проектом: ввод, опрос, конструктор, генерация, сравнение, проверки, статус."""

import copy

from archlab import APP_VERSION
from archlab import questionnaire as Q
from archlab.analysis import check_arch, standard_paths
from archlab.editor import apply_op
from archlab.models import new_project, sha256, empty_arch, CATEGORIES, PROPERTIES
from archlab.rules import generate as rules_generate, diff, apply_changes, load_rules
from archlab.validation import validate_project, errors_only

STATUS_DRAFT = "черновик"
STATUS_NEEDS = "требует уточнения"
STATUS_VIOLATIONS = "есть нарушения"
STATUS_OK = "проверен по реализованным правилам"


def create(name, pid=None):
    return new_project(name, pid)


def start(project, form):
    """Стартовая форма: назначение, пользователи, размещение, интернет, данные, активы. Неполный ввод допустим."""
    project["purpose"] = form.get("purpose", project.get("purpose", ""))
    project["owner"] = form.get("owner", project.get("owner", ""))
    if form.get("purpose"):
        Q.answer(project, "purpose", form["purpose"], reason="стартовая форма")
    for qid in ("users", "placement", "public_web", "data_categories"):
        if qid in form and form[qid] is not None:
            if form[qid] == "unknown":
                Q.answer(project, qid, unknown=True, reason="стартовая форма")
            else:
                Q.answer(project, qid, form[qid], reason="стартовая форма")
    if "assets" in form:
        set_assets(project, form["assets"])
    return project


def set_assets(project, assets):
    clean = []
    for i, a in enumerate(assets, 1):
        if a.get("category") not in CATEGORIES:
            raise ValueError(f"актив {a.get('name')}: категория {a.get('category')!r} не из {CATEGORIES}")
        clean.append({"id": a.get("id") or f"A{i:02d}", "name": a["name"], "owner": a.get("owner") or None,
                      "value": a.get("value", ""), "category": a["category"],
                      "properties": [p for p in a.get("properties", []) if p in PROPERTIES],
                      "storage": a.get("storage") or None, "readers": a.get("readers") or None,
                      "retention": a.get("retention") or None, "impact": a.get("impact", "")})
    project["assets"] = clean


def answer(project, qid, value=None, unknown=False):
    return Q.answer(project, qid, value, unknown)


def inputs_fingerprint(project):
    """Хеш данных, от которых зависит предложение: ответы, активы, черновик."""
    return sha256({"answers": Q.effective_answers(project), "assets": project["assets"],
                   "draft": project["versions"].get("draft"), "rules": load_rules()["version"]})


def generate(project):
    arch, decisions, excluded, conflicts = rules_generate(project)
    project["versions"]["proposed"] = arch
    project["decisions"], project["excluded"], project["conflicts"] = decisions, excluded, conflicts
    changes = diff(project["versions"]["draft"] or empty_arch(), arch)
    valid_ids = {c["id"] for c in changes}
    project["review"] = {k: v for k, v in project.get("review", {}).items() if k in valid_ids}
    project["generated_from"] = inputs_fingerprint(project)
    rebuild_final(project)
    return {"changes": changes, "decisions": decisions, "excluded": excluded, "conflicts": conflicts}


def changes(project):
    if not project["versions"].get("proposed"):
        return []
    ch = diff(project["versions"]["draft"] or empty_arch(), project["versions"]["proposed"])
    for c in ch:
        c["review"] = project.get("review", {}).get(c["id"], {"status": "pending"})
    return ch


def review(project, change_id, status, reason="", residual=""):
    """Принять или отклонить одно изменение. Отказ требует причины и остаточного ограничения."""
    ids = {c["id"] for c in changes(project)}
    if change_id not in ids:
        raise ValueError(f"изменение {change_id!r} не найдено")
    if status == "rejected" and (not reason.strip() or not residual.strip()):
        raise ValueError("для отказа укажите причину и остаточное ограничение")
    if status not in ("accepted", "rejected", "pending"):
        raise ValueError("статус: accepted, rejected или pending")
    project.setdefault("review", {})[change_id] = {"status": status, "reason": reason, "residual": residual}
    return rebuild_final(project)


def accept_all(project):
    for c in changes(project):
        if project.get("review", {}).get(c["id"], {}).get("status") != "rejected":
            project.setdefault("review", {})[c["id"]] = {"status": "accepted", "reason": "", "residual": ""}
    return rebuild_final(project)


def rebuild_final(project):
    """final = draft + принятые изменения + ручные правки final (повторяются по журналу)."""
    if not project["versions"].get("proposed"):
        return []
    accepted = [k for k, v in project.get("review", {}).items() if v["status"] == "accepted"]
    if not accepted and not project.get("final_ops"):
        project["versions"]["final"] = None
        return []
    final, errors = apply_changes(project["versions"]["draft"] or empty_arch(), project["versions"]["proposed"], accepted)
    for op in project.get("final_ops", []):
        try:
            apply_op(final, op)
        except ValueError as exc:
            errors.append(f"ручная правка {op.get('op')}: {exc}")
    project["versions"]["final"] = final
    return errors


def edit(project, version, op):
    if version not in ("draft", "final"):
        raise ValueError("редактировать можно draft или final; proposed формирует генератор")
    if version == "final" and project["versions"].get("final") is None:
        raise ValueError("final ещё не создан: примите предложение или его часть")
    arch = project["versions"].get(version) or empty_arch()
    project["versions"][version] = arch
    res = apply_op(arch, op)
    if version == "final":
        project.setdefault("final_ops", []).append(op)
    return res


def current_version(project):
    for v in ("final", "proposed", "draft"):
        if project["versions"].get(v) and project["versions"][v]["nodes"]:
            return v
    return "draft"


def analyze(project, version=None):
    version = version or current_version(project)
    arch = project["versions"].get(version) or empty_arch()
    return {"version": version, "findings": check_arch(project, arch), "paths": standard_paths(project, arch)}


def is_stale(project):
    return bool(project["versions"].get("proposed")) and project.get("generated_from") != inputs_fingerprint(project)


def status(project):
    v = current_version(project)
    if v == "draft":
        return STATUS_DRAFT, "нет предложения генератора и итоговой версии"
    an = analyze(project, v)
    errs = [f for f in an["findings"] if f["level"] == "error"]
    unk = [f for f in an["findings"] if f["level"] == "unknown"]
    crit_open = [u for u in Q.unknowns(project) if u["critical"]]
    if errs:
        return STATUS_VIOLATIONS, f"ошибок: {len(errs)}"
    if is_stale(project):
        return STATUS_NEEDS, "исходные данные изменились после генерации, нужен пересчёт"
    if unk or crit_open:
        return STATUS_NEEDS, f"неизвестных критичных сведений: {len(unk) + len(crit_open)}"
    if v != "final":
        return STATUS_NEEDS, "предложение не принято: итоговой версии нет"
    return STATUS_OK, "реализованные проверки пройдены; это не сертификация и не доказательство абсолютной безопасности"


def input_issues(project):
    return validate_project(project)
