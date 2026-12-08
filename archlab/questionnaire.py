"""Адаптивный опрос: видимость вопросов, ответы, пересчёт веток, задачи уточнения."""

import json

from archlab import DATA
from archlab.conditions import evaluate, describe, qids, NA, UNANSWERED, UNKNOWN

_QUESTIONS = None


def load_questions():
    global _QUESTIONS
    if _QUESTIONS is None:
        _QUESTIONS = json.loads((DATA / "questions.json").read_text(encoding="utf-8"))["questions"]
    return _QUESTIONS


def labels():
    return {q["id"]: q["text"].rstrip("?") for q in load_questions()}


def _raw(project, qid):
    a = project["answers"].get(qid)
    if not a or not a.get("active", True):
        return UNANSWERED
    return UNKNOWN if a.get("unknown") else a.get("value")


def visibility(project):
    """Вопросы проверяются по порядку: условие видит только ответы уже видимых вопросов."""
    visible = {}
    def get(qid):
        if not visible.get(qid, False):
            return NA
        return _raw(project, qid)
    for q in load_questions():
        visible[q["id"]] = evaluate(q["show_if"], get) is True
    return visible


def getter(project, visible=None):
    """Функция получения ответа для правил генератора: скрытые вопросы - NA."""
    visible = visible or visibility(project)
    def get(qid):
        if not visible.get(qid, False):
            return NA
        return _raw(project, qid)
    return get


def effective_answers(project):
    vis = visibility(project)
    out = {}
    for q in load_questions():
        if vis[q["id"]]:
            v = _raw(project, q["id"])
            if v != UNANSWERED:
                out[q["id"]] = v
    return out


def check_value(q, value):
    """Проверка типа ответа. Возвращает текст ошибки или None."""
    t = q["type"]
    if t == "bool" and type(value) is not bool:
        return f"нужно логическое значение true/false, получено {value!r}"
    if t == "choice" and value not in [o["value"] for o in q["options"]]:
        return f"значение {value!r} не из списка вариантов"
    if t == "multi":
        if type(value) is not list or any(v not in [o["value"] for o in q["options"]] for v in value):
            return f"нужен список значений из вариантов, получено {value!r}"
    if t == "number" and (type(value) not in (int, float) or value < 0):
        return f"нужно неотрицательное число, получено {value!r}"
    if t == "text" and (type(value) is not str or not value.strip()):
        return "нужен непустой текст"
    return None


def answer(project, qid, value=None, unknown=False, reason="ответ пользователя"):
    """Записывает ответ, пересчитывает ветки. Возвращает список событий журнала."""
    qs = {q["id"]: q for q in load_questions()}
    if qid not in qs:
        raise ValueError(f"неизвестный вопрос {qid}")
    q = qs[qid]
    if not visibility(project).get(qid):
        raise ValueError(f"вопрос {qid} сейчас неприменим (скрыт)")
    if unknown and not q["allow_unknown"]:
        raise ValueError(f"для вопроса {qid} ответ «не знаю» не допускается")
    if not unknown:
        err = check_value(q, value)
        if err:
            raise ValueError(f"{qid}: {err}")
    log = project["answer_log"]
    seq = len(log) + 1
    old = project["answers"].get(qid)
    old_repr = None if old is None else ("не знаю" if old.get("unknown") else old.get("value"))
    project["answers"][qid] = {"value": None if unknown else value, "unknown": bool(unknown), "active": True}
    events = [{"seq": seq, "qid": qid, "event": "answer", "old": old_repr, "new": "не знаю" if unknown else value, "reason": reason}]
    events += recompute(project, seq)
    log.extend(events)
    return events


def recompute(project, seq):
    """Ответы на ставшие неприменимыми вопросы помечаются неактивными с записью в журнал."""
    vis = visibility(project)
    events = []
    for qid, a in project["answers"].items():
        if a.get("active", True) and not vis.get(qid, False):
            a["active"] = False
            events.append({"seq": seq, "qid": qid, "event": "deactivated", "old": a.get("value"), "new": None,
                           "reason": "ветка стала неприменимой после изменения ответа"})
    return events


def view(project):
    """Состояние опроса для интерфейса: видимые вопросы, причина появления, следующий вопрос."""
    vis = visibility(project)
    lab = labels()
    items, next_q = [], None
    for q in load_questions():
        a = project["answers"].get(q["id"])
        state = "hidden"
        if vis[q["id"]]:
            if a and a.get("active", True):
                state = "unknown" if a.get("unknown") else "answered"
            else:
                state = "open"
                if next_q is None:
                    next_q = q["id"]
        elif a:
            state = "inactive"
        items.append({
            "id": q["id"], "text": q["text"], "type": q["type"], "options": q.get("options", []),
            "required": q["required"], "allow_unknown": q["allow_unknown"], "critical": q["critical"],
            "affects": q["affects"], "why": q["why"], "state": state,
            "appears_because": "базовый вопрос" if not q["show_if"] else "появился, потому что " + describe(q["show_if"], lab),
            "answer": None if not a else ("не знаю" if a.get("unknown") else a.get("value")),
        })
    return {"questions": items, "next": next_q, "tasks": tasks(project), "unknowns": unknowns(project),
            "log": project["answer_log"][-30:]}


def tasks(project):
    """Задачи уточнения для критичных вопросов с ответом «не знаю»."""
    vis = visibility(project)
    out = []
    for q in load_questions():
        a = project["answers"].get(q["id"])
        if vis[q["id"]] and q["critical"] and a and a.get("active", True) and a.get("unknown"):
            out.append({"id": "T-" + q["id"], "question": q["id"], "what": q["text"],
                        "whom": q.get("ask_whom", "владелец проекта"), "why": q["why"],
                        "blocked_decisions": q["affects"]})
    return out


def unknowns(project):
    """Видимые обязательные вопросы без ответа и все ответы «не знаю»."""
    vis = visibility(project)
    out = []
    for q in load_questions():
        if not vis[q["id"]]:
            continue
        a = project["answers"].get(q["id"])
        if not a or not a.get("active", True):
            if q["required"]:
                out.append({"question": q["id"], "text": q["text"], "kind": "нет ответа", "critical": q["critical"]})
        elif a.get("unknown"):
            out.append({"question": q["id"], "text": q["text"], "kind": "не знаю", "critical": q["critical"]})
    return out
