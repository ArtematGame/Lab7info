"""Каталог типов элементов и средств защиты (data/catalog.json)."""

import json

from archlab import DATA

_CAT = None


def load_catalog():
    global _CAT
    if _CAT is None:
        _CAT = json.loads((DATA / "catalog.json").read_text(encoding="utf-8"))
    return _CAT


def items():
    return {i["type"]: i for i in load_catalog()["items"]}


def catalog_types():
    return set(items())


def role(node_type):
    return items().get(node_type, {}).get("role")


SECURITY_TOOLS = ["firewall", "waf", "anti_ddos", "ids", "ips", "siem", "vpn", "bastion", "secrets", "backup", "worker"]
