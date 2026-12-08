"""Трёхзначные условия над ответами опроса.

Результат: True / False / None (None - сведений недостаточно).
Ответ на скрытый (неприменимый) вопрос считается отсутствующим, а не безопасным значением.
"""

NA = "__na__"          # вопрос не применим (скрыт)
UNANSWERED = "__none__"  # вопрос виден, но ответа нет
UNKNOWN = "__unknown__"  # пользователь ответил «не знаю»


def qids(cond):
    """Все id вопросов, на которые ссылается условие."""
    if not cond:
        return []
    if "all" in cond or "any" in cond:
        out = []
        for c in cond.get("all", cond.get("any", [])):
            out += qids(c)
        return out
    if "not" in cond:
        return qids(cond["not"])
    return [cond["q"]]


def evaluate(cond, get):
    """get(qid) -> значение, NA, UNANSWERED или UNKNOWN."""
    if cond is None:
        return True
    if "all" in cond:
        res = [evaluate(c, get) for c in cond["all"]]
        if False in res:
            return False
        return None if None in res else True
    if "any" in cond:
        res = [evaluate(c, get) for c in cond["any"]]
        if True in res:
            return True
        return None if None in res else False
    if "not" in cond:
        r = evaluate(cond["not"], get)
        return None if r is None else not r
    v = get(cond["q"])
    if "is_unknown" in cond:
        return v == UNKNOWN
    if "answered" in cond:
        return v not in (NA, UNANSWERED, UNKNOWN)
    if v == NA:
        return False
    if v in (UNANSWERED, UNKNOWN):
        return None
    if "eq" in cond:
        return v == cond["eq"]
    if "in" in cond:
        return v in cond["in"]
    if "has" in cond:
        return isinstance(v, list) and cond["has"] in v
    if "has_any" in cond:
        return isinstance(v, list) and any(x in v for x in cond["has_any"])
    raise ValueError(f"неизвестный оператор условия: {cond}")


def describe(cond, labels=None):
    """Человекочитаемая запись условия."""
    labels = labels or {}
    if cond is None:
        return "всегда"
    if "all" in cond:
        return " и ".join(describe(c, labels) for c in cond["all"])
    if "any" in cond:
        return "(" + " или ".join(describe(c, labels) for c in cond["any"]) + ")"
    if "not" in cond:
        return "не " + describe(cond["not"], labels)
    q = labels.get(cond["q"], cond["q"])
    for op, word in (("eq", "="), ("in", "∈"), ("has", "содержит"), ("has_any", "содержит одно из")):
        if op in cond:
            val = cond[op]
            if val is True:
                val = "да"
            elif val is False:
                val = "нет"
            return f"{q} {word} {val}"
    if "is_unknown" in cond:
        return f"{q} = «не знаю»"
    return q
