"""Учебные модели для опытов раздела 7.2 (детерминированные, без обращения к реальной инфраструктуре)."""

from datetime import datetime

from archlab.analysis import check_path


def sql_injection(waf_enabled, parameterized, known_pattern=True, role_tables=("orders",)):
    """Путь SQL-инъекции: атака успешна, только если каждый барьер не сработал.
    WAF останавливает лишь известный шаблон и только если включён; параметризация отделяет данные от команды."""
    waf_blocks = waf_enabled and known_pattern
    steps = [
        {"check": "запрос доходит до приложения через разрешённый вход", "status": "pass", "basis": "публичная операция поиска"},
        {"check": "WAF не остановил запрос", "status": "fail" if waf_blocks else "pass",
         "basis": "WAF распознал известный шаблон" if waf_blocks else ("WAF отключён" if not waf_enabled else "шаблон не распознан")},
        {"check": "ввод меняет структуру SQL-команды", "status": "fail" if parameterized else "pass",
         "basis": "значение передано параметром $1" if parameterized else "строка склеена с SQL"},
    ]
    st = [s["status"] for s in steps]
    status = "blocked" if "fail" in st else "reachable"
    exposed = list(role_tables) if status == "reachable" else []
    return {"status": status, "steps": steps, "exposed_tables": exposed}


def siem_alert(reaction_configured, alert_delay_min=2, reaction_delay_min=None):
    """Оповещение SIEM не равно блокировке: путь закрывается только настроенной реакцией."""
    detected = True
    blocked = bool(reaction_configured)
    window = None if not blocked else alert_delay_min + (reaction_delay_min or 0)
    return {"detected": detected, "path_after_alert": "blocked" if blocked else "reachable",
            "exposure_window_min": window if blocked else "до ручного разбора (не ограничено)",
            "note": "первые запросы до реакции уже выполнены" if blocked else "оповещение получено, действие не остановлено"}


def _t(s):
    return datetime.fromisoformat(s) if s else None


def recovery(crash, last_backup, restore_start, service_confirmed, rpo_h, rto_h):
    """Сравнение фактической потери данных и полного простоя с RPO/RTO. Нет измерения - unknown."""
    c, b, r, ok = _t(crash), _t(last_backup), _t(restore_start), _t(service_confirmed)
    res = {"rpo_h": rpo_h, "rto_h": rto_h}
    if c and b:
        loss = (c - b).total_seconds() / 3600
        res["data_loss_h"] = round(loss, 2)
        res["rpo"] = "выполнен" if loss <= rpo_h else "нарушен"
    else:
        res["data_loss_h"], res["rpo"] = None, "unknown"
    if c and ok:
        down = (ok - c).total_seconds() / 3600
        res["downtime_h"] = round(down, 2)
        res["restore_duration_h"] = round((ok - r).total_seconds() / 3600, 2) if r else None
        res["rto"] = "выполнен" if down <= rto_h else "нарушен"
    else:
        res["downtime_h"], res["rto"] = None, "unknown"
    res["conclusion"] = ("unknown" if "unknown" in (res["rpo"], res["rto"]) else
                         "восстановление соответствует целям" if res["rpo"] == res["rto"] == "выполнен" else "цели не достигнуты")
    return res
