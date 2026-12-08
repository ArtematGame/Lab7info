"""Локальный веб-сервер ArchLab (только стандартная библиотека). Слушает 127.0.0.1."""

import json
import re
import traceback
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from archlab import ROOT, APP_VERSION, service as S, storage, questionnaire as Q
from archlab.analysis import data_flows, compromise
from archlab.catalog import load_catalog
from archlab.diagram import render
from archlab.editor import EditError
from archlab.models import ZONES, ZONE_LABELS, ZONE_X, ZONE_W, CANVAS_W, CANVAS_H, SUBZONE_Y, CATEGORIES, CATEGORY_LABELS, PROTOCOLS, LAYERS
from archlab.project_card import build_card
from archlab.rules import load_rules

STATIC = ROOT / "static"
EXPORTS = ROOT / "exports"


def project_view(p):
    """Всё, что нужно интерфейсу о проекте, одним ответом."""
    st, why = S.status(p)
    v = S.current_version(p)
    return {"project": p, "status": st, "status_why": why, "stale": S.is_stale(p), "questionnaire": Q.view(p),
            "changes": S.changes(p), "analysis": {k: S.analyze(p, k) for k in ("draft", "proposed", "final") if p["versions"].get(k)},
            "flows": data_flows(p, p["versions"].get(v) or {"nodes": [], "links": []}), "current": v,
            "input_issues": S.input_issues(p)}


class Handler(BaseHTTPRequestHandler):
    server_version = "ArchLab/" + APP_VERSION

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        data = body if isinstance(body, bytes) else (json.dumps(body, ensure_ascii=False) if ctype.startswith("application/json") else body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8") if n else ""
        return raw

    def _json(self):
        raw = self._body()
        return json.loads(raw) if raw else {}

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        path = u.path
        try:
            if path in ("/", "/index.html"):
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if path.startswith("/static/"):
                f = STATIC / path.split("/static/", 1)[1]
                if f.resolve().parent != STATIC.resolve() or not f.is_file():
                    return self._send(404, {"error": "нет файла"})
                ctype = {"js": "text/javascript", "css": "text/css"}.get(f.suffix[1:], "text/plain")
                return self._send(200, f.read_bytes(), ctype + "; charset=utf-8")
            if path == "/api/meta":
                return self._send(200, {"zones": ZONES, "zone_labels": ZONE_LABELS, "zone_x": ZONE_X, "zone_w": ZONE_W,
                                        "canvas": [CANVAS_W, CANVAS_H], "subzone_y": SUBZONE_Y, "catalog": load_catalog()["items"],
                                        "categories": CATEGORIES, "category_labels": CATEGORY_LABELS, "protocols": PROTOCOLS,
                                        "layers": LAYERS, "rules": load_rules()["rules"], "version": APP_VERSION})
            if path == "/api/projects":
                return self._send(200, {"projects": storage.list_projects(), "examples": storage.list_examples()})
            m = re.fullmatch(r"/api/projects/([^/]+)(/[a-z.]+)?", path)
            if m:
                p = storage.load(m.group(1))
                sub = m.group(2) or ""
                if sub == "":
                    return self._send(200, project_view(p))
                if sub == "/export.json":
                    return self._send(200, json.dumps(p, ensure_ascii=False, indent=2), "application/json; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="{p["id"]}_v{p["version"]}.json"'})
                if sub == "/diagram.svg":
                    version = qs.get("version", [S.current_version(p)])[0]
                    layers = tuple(qs.get("layers", ["network,admin,logs,backup"])[0].split(","))
                    return self._send(200, render(p, version, layers), "image/svg+xml; charset=utf-8")
                if sub == "/card.html":
                    return self._send(200, build_card(p), "text/html; charset=utf-8")
                if sub == "/compromise":
                    v = qs.get("version", [S.current_version(p)])[0]
                    if v not in p["versions"] or p["versions"][v] is None:
                        return self._send(400, {"error": "Версия архитектуры не существует"})
                    return self._send(200, compromise(p, p["versions"][v], qs.get("node", ["proxy"])[0]))
            return self._send(404, {"error": "нет такого адреса"})
        except FileNotFoundError as exc:
            return self._send(404, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return self._send(500, {"error": f"{type(exc).__name__}: {exc}"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/projects" or path == "/api/request":
                d = self._json()
                if path == "/api/request":
                    from archlab.request_input import build
                    p = build(d.get("name"), d.get("text"))
                    existing = {x["id"] for x in storage.list_projects()}
                    base, k = p["id"], 2
                    while p["id"] in existing:
                        p["id"] = f"{base}-{k}"
                        k += 1
                elif d.get("example"):
                    p = storage.load_example(d["example"])
                    existing = {x["id"] for x in storage.list_projects()}
                    base, k = p["id"], 2
                    while p["id"] in existing:
                        p["id"] = f"{base}-{k}"
                        k += 1
                else:
                    p = S.create(d.get("name") or "Новый проект")
                    existing = {x["id"] for x in storage.list_projects()}
                    base, k = p["id"], 2
                    while p["id"] in existing:
                        p["id"] = f"{base}-{k}"
                        k += 1
                storage.save(p, bump=False)
                return self._send(200, project_view(p))
            if path == "/api/import":
                try:
                    p = storage.import_project(self._body())
                except storage.ImportErrorWithIssues as exc:
                    return self._send(400, {"error": str(exc), "issues": exc.issues})
                return self._send(200, project_view(p))
            m = re.fullmatch(r"/api/projects/([^/]+)/([a-z_]+)", path)
            if not m:
                return self._send(404, {"error": "нет такого адреса"})
            pid, action = m.groups()
            if action == "copy":
                return self._send(200, project_view(storage.copy_project(pid)))
            p = storage.load(pid)
            d = self._json()
            extra = {}
            if action == "start":
                S.start(p, d)
            elif action == "assets":
                S.set_assets(p, d.get("assets", []))
            elif action == "answer":
                S.answer(p, d["qid"], d.get("value"), bool(d.get("unknown")))
            elif action == "edit":
                extra = S.edit(p, d.get("version", "draft"), d["op"])
            elif action == "generate":
                S.generate(p)
            elif action == "review":
                extra = {"errors": S.review(p, d["change_id"], d["status"], d.get("reason", ""), d.get("residual", ""))}
            elif action == "accept_all":
                extra = {"errors": S.accept_all(p)}
            elif action == "resolve":
                p.setdefault("conflict_resolution", {})[d["conflict"]] = d["choice"]
            elif action == "export":
                EXPORTS.mkdir(exist_ok=True)
                base = EXPORTS / f"{p['id']}_v{p['version']}"
                v = S.current_version(p)
                (base.with_suffix(".json")).write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")
                (base.parent / (base.name + "_schema.svg")).write_text(render(p, v, ("network", "admin")), encoding="utf-8")
                (base.parent / (base.name + "_card.html")).write_text(build_card(p), encoding="utf-8")
                return self._send(200, {"files": [str(base.with_suffix(".json").name), base.name + "_schema.svg", base.name + "_card.html"],
                                        "dir": str(EXPORTS)})
            else:
                return self._send(404, {"error": f"неизвестное действие {action}"})
            storage.save(p)
            view = project_view(p)
            view["result"] = extra
            return self._send(200, view)
        except (ValueError, EditError, KeyError) as exc:
            return self._send(400, {"error": str(exc)})
        except FileNotFoundError as exc:
            return self._send(404, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return self._send(500, {"error": f"{type(exc).__name__}: {exc}"})


def run(port=8765):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"ArchLab {APP_VERSION}: откройте http://127.0.0.1:{port}  (остановка - Ctrl+C)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("остановлено")
