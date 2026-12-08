"""Отрисовка схемы в SVG из модели проекта (без внешних ресурсов)."""

from html import escape

from archlab.catalog import items as catalog_items
from archlab.models import (ZONES, ZONE_LABELS, ZONE_X, ZONE_W, CANVAS_W, CANVAS_H, SUBZONE_Y, SUBZONE_LABELS,
                            LAYER_LABELS, node_index)

NODE_W, NODE_H = 150, 44
STYLE = {
    "network": {"stroke": "#1f3a5f", "dash": "", "tag": ""},
    "admin": {"stroke": "#9b2c2c", "dash": "8 4", "tag": "ADM "},
    "logs": {"stroke": "#6b6b6b", "dash": "2 4", "tag": "LOG "},
    "backup": {"stroke": "#2f6f3e", "dash": "10 3 2 3", "tag": "BAK "},
}
ROLE_FILL = {"external": "#f3f4f6", "inline": "#fff4e0", "observer": "#eef2ff", "endpoint": "#e8f3ea",
             "data_store": "#fdecec", "admin_gateway": "#fbe9f5"}


def _edge_point(n, tx, ty):
    cx, cy = n["x"] + NODE_W / 2, n["y"] + NODE_H / 2
    dx, dy = tx - cx, ty - cy
    if dx == 0 and dy == 0:
        return cx, cy
    sx = (NODE_W / 2) / abs(dx) if dx else 1e9
    sy = (NODE_H / 2) / abs(dy) if dy else 1e9
    s = min(sx, sy)
    return cx + dx * s, cy + dy * s


def render(project, version, layers=("network", "admin", "logs", "backup"), title=None, interactive=False):
    arch = project["versions"].get(version) or {"nodes": [], "links": []}
    cat = catalog_items()
    nodes = node_index(arch)
    title = title or f"{project['name']} - развёртывание ({version})"
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {CANVAS_W} {CANVAS_H + 120}" width="{CANVAS_W}" '
           f'height="{CANVAS_H + 120}" font-family="Arial, sans-serif" data-version="{escape(version)}">']
    out.append('<defs>' + "".join(
        f'<marker id="ar-{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M0,0 L10,5 L0,10 z" fill="{v["stroke"]}"/></marker>' for k, v in STYLE.items()) + '</defs>')
    out.append(f'<rect x="0" y="0" width="{CANVAS_W}" height="{CANVAS_H + 120}" fill="#ffffff"/>')
    for z in ZONES:
        x, w = ZONE_X[z], ZONE_W[z]
        fill = "#f7f9fc" if z in ("internet", "dmz", "internal") else "#fffaf0"
        out.append(f'<rect class="zone" data-zone="{z}" x="{x + 2}" y="2" width="{w - 4}" height="{CANVAS_H - 4}" fill="{fill}" stroke="#9aa5b1" stroke-dasharray="{"" if z in ("internet", "dmz", "internal") else "6 4"}"/>')
        sub = "рубеж контроля" if z.startswith("perimeter") else "область размещения"
        out.append(f'<text x="{x + w / 2}" y="24" text-anchor="middle" font-size="15" font-weight="bold" fill="#1f2933">{ZONE_LABELS[z]}</text>')
        out.append(f'<text x="{x + w / 2}" y="40" text-anchor="middle" font-size="10" fill="#52606d">{sub}</text>')
    for sz, (y1, y2) in SUBZONE_Y.items():
        x = ZONE_X["internal"]
        out.append(f'<rect x="{x + 8}" y="{y1 + 6}" width="{ZONE_W["internal"] - 16}" height="{y2 - y1 - 10}" fill="none" stroke="#c3cad3" stroke-dasharray="3 3"/>')
        out.append(f'<text x="{x + 14}" y="{y1 + 20}" font-size="10" fill="#52606d">подзона: {SUBZONE_LABELS[sz]}</text>')
    used = []
    for l in arch["links"]:
        if l["layer"] not in layers or l["src"] not in nodes or l["dst"] not in nodes:
            continue
        a, b = nodes[l["src"]], nodes[l["dst"]]
        st = STYLE[l["layer"]]
        mirror = l["protocol"] == "SPAN"
        x1, y1 = _edge_point(a, b["x"] + NODE_W / 2, b["y"] + NODE_H / 2)
        x2, y2 = _edge_point(b, a["x"] + NODE_W / 2, a["y"] + NODE_H / 2)
        dash = "1 3" if mirror else st["dash"]
        out.append(f'<line class="link" data-id="{escape(l["id"])}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                   f'stroke="{st["stroke"]}" stroke-width="{2 if l["layer"] == "network" else 1.6}" '
                   f'stroke-dasharray="{dash}" marker-end="url(#ar-{l["layer"]})"/>')
        enc = "шифр." if l["protocol"] in ("SSH", "WireGuard") else "TLS"
        tls = enc if l["tls"] is True else ("без шифр." if l["tls"] is False else enc + " ?")
        label = ("копия трафика" if mirror else f'{st["tag"]}{l["protocol"]} {l["transport"]}/{l["port"]} {tls}')
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 - 4
        while any(abs(mx - ux) < 70 and abs(my - uy) < 11 for ux, uy in used):
            my += 12
        used.append((mx, my))
        w = len(label) * 5.4 + 6
        out.append(f'<rect x="{mx - w / 2:.1f}" y="{my - 9:.1f}" width="{w:.1f}" height="12" fill="#ffffff" opacity="0.85"/>')
        out.append(f'<text x="{mx:.1f}" y="{my:.1f}" text-anchor="middle" font-size="9.5" fill="{st["stroke"]}">{escape(label)}</text>')
    for n in arch["nodes"]:
        role = cat.get(n["type"], {}).get("role", "endpoint")
        fill = ROLE_FILL.get(role, "#ffffff")
        dash = ' stroke-dasharray="5 3"' if n.get("assumption") else ""
        out.append(f'<g class="node" data-id="{escape(n["id"])}" transform="translate({n["x"]},{n["y"]})">'
                   f'<rect width="{NODE_W}" height="{NODE_H}" rx="6" fill="{fill}" stroke="#1f2933" stroke-width="1.2"{dash}/>'
                   f'<text x="{NODE_W / 2}" y="18" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#1f2933">{escape(n["label"][:24])}</text>'
                   f'<text x="{NODE_W / 2}" y="33" text-anchor="middle" font-size="9.5" fill="#52606d">{escape(n["id"])} · {escape(role)}'
                   f'{" · допущение" if n.get("assumption") else ""}</text></g>')
    y0 = CANVAS_H + 14
    out.append(f'<text x="10" y="{y0 + 4}" font-size="13" font-weight="bold">{escape(title)}</text>')
    out.append(f'<text x="10" y="{y0 + 22}" font-size="10.5" fill="#52606d">Проект {escape(project["id"])}, версия проекта {project["version"]}; '
               f'область охвата: компоненты внутри зон и внешние зависимости в Internet; зоны - учебные области, а не обязательные подсети</text>')
    lx = 10
    for k, v in STYLE.items():
        if k not in layers:
            continue
        out.append(f'<line x1="{lx}" y1="{y0 + 44}" x2="{lx + 40}" y2="{y0 + 44}" stroke="{v["stroke"]}" stroke-width="2" stroke-dasharray="{v["dash"]}"/>'
                   f'<text x="{lx + 46}" y="{y0 + 48}" font-size="10.5">{v["tag"] or ""}{LAYER_LABELS[k]}</text>')
        lx += 190
    out.append(f'<text x="10" y="{y0 + 70}" font-size="10.5" fill="#52606d">Подпись связи: протокол транспорт/порт и защита канала (TLS, у SSH/WireGuard - собственное шифрование); стрелка от инициатора соединения. '
               f'Пунктирная рамка узла - допущение до уточнения. Точечная линия «копия трафика» - IDS наблюдает, на пути не стоит.</text>')
    out.append(f'<text x="10" y="{y0 + 88}" font-size="10.5" fill="#52606d">Цвет узла: серый - внешний, жёлтый - контроль на пути, '
               f'синий - наблюдение, зелёный - приложение, красный - хранилище данных, розовый - административный вход.</text>')
    out.append("</svg>")
    return "\n".join(out)


def render_context(project):
    """Контекст: пользователи и внешние зависимости вокруг системы."""
    users = [u for u in project.get("answers", {}).get("users", {}).get("value") or []]
    names = {"customers": "Клиенты из интернета", "patients": "Пациенты", "employees": "Сотрудники", "admins": "Администраторы",
             "contractors": "Подрядчики", "operators": "Операторы"}
    arch = project["versions"].get("final") or project["versions"].get("proposed") or {"nodes": []}
    ext = [n for n in arch["nodes"] if catalog_items().get(n["type"], {}).get("role") == "external" and n["type"] not in ("users", "admin_ws")]
    h = max(len(users), len(ext), 2) * 60 + 80
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {h}" width="760" height="{h}" font-family="Arial, sans-serif">',
           '<defs><marker id="c" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#1f3a5f"/></marker></defs>',
           f'<rect width="760" height="{h}" fill="#fff"/>',
           f'<rect x="280" y="40" width="200" height="{h - 80}" rx="10" fill="#e8f3ea" stroke="#1f2933"/>',
           f'<text x="380" y="{h / 2 - 6}" text-anchor="middle" font-size="13" font-weight="bold">{escape(project["name"][:28])}</text>',
           f'<text x="380" y="{h / 2 + 12}" text-anchor="middle" font-size="10">граница управления владельца</text>',
           '<text x="10" y="22" font-size="13" font-weight="bold">Контекст системы: пользователи и внешние зависимости</text>']
    for i, u in enumerate(users):
        y = 60 + i * 60
        out.append(f'<rect x="20" y="{y}" width="190" height="36" rx="6" fill="#f3f4f6" stroke="#1f2933"/>'
                   f'<text x="115" y="{y + 22}" text-anchor="middle" font-size="11">{escape(names.get(u, u))}</text>'
                   f'<line x1="210" y1="{y + 18}" x2="278" y2="{y + 18}" stroke="#1f3a5f" marker-end="url(#c)"/>')
    for i, n in enumerate(ext):
        y = 60 + i * 60
        out.append(f'<line x1="480" y1="{y + 18}" x2="548" y2="{y + 18}" stroke="#1f3a5f" marker-end="url(#c)"/>'
                   f'<rect x="550" y="{y}" width="190" height="36" rx="6" fill="#f3f4f6" stroke="#1f2933" stroke-dasharray="5 3"/>'
                   f'<text x="645" y="{y + 22}" text-anchor="middle" font-size="11">{escape(n["label"][:28])}</text>')
    out.append("</svg>")
    return "\n".join(out)
