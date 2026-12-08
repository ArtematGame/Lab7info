"""Сохранение проектов, копирование, импорт и экспорт JSON."""

import copy
import json
from datetime import datetime
from pathlib import Path

from archlab import ROOT
from archlab.validation import validate_project, errors_only

PROJECTS_DIR = ROOT / "user_projects"
EXAMPLES_DIR = ROOT / "data" / "examples"


class ImportErrorWithIssues(ValueError):
    def __init__(self, message, issues):
        super().__init__(message)
        self.issues = issues


def _dir(base=None):
    d = Path(base) if base else PROJECTS_DIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def path_for(pid, base=None):
    return _dir(base) / f"{pid}.json"


def save(project, base=None, bump=True):
    if bump:
        project["version"] = project.get("version", 0) + 1
    project.setdefault("meta", {})["saved_at"] = datetime.now().isoformat(timespec="seconds")
    p = path_for(project["id"], base)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(project, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)  # атомарная замена: при сбое старый файл не теряется
    return p


def load(pid, base=None):
    p = path_for(pid, base)
    if not p.is_file():
        raise FileNotFoundError(f"проект {pid} не найден")
    return json.loads(p.read_text(encoding="utf-8"))


def list_projects(base=None):
    out = []
    for p in sorted(_dir(base).glob("*.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            out.append({"id": d["id"], "name": d["name"], "version": d["version"], "saved_at": d.get("meta", {}).get("saved_at")})
        except (OSError, ValueError, KeyError):
            out.append({"id": p.stem, "name": "(файл повреждён)", "version": None, "saved_at": None})
    return out


def list_examples():
    return [{"file": p.name, "name": json.loads(p.read_text(encoding="utf-8"))["name"]} for p in sorted(EXAMPLES_DIR.glob("*.json"))]


def load_example(fname):
    p = EXAMPLES_DIR / Path(fname).name
    return json.loads(p.read_text(encoding="utf-8"))


def parse_import(text):
    """Разбирает и проверяет JSON. При ошибке ничего не сохраняется."""
    try:
        project = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportErrorWithIssues(f"повреждённый JSON: строка {exc.lineno}, столбец {exc.colno}: {exc.msg}",
                                    [{"level": "error", "where": "file", "field": "-", "code": "bad_json", "message": exc.msg}]) from None
    issues = validate_project(project)
    errs = errors_only(issues)
    if errs:
        raise ImportErrorWithIssues(f"проект не прошёл проверку: ошибок {len(errs)}", errs)
    return project


def import_project(text, base=None):
    project = parse_import(text)
    existing = {p["id"] for p in list_projects(base)}
    if project["id"] in existing:
        k = 2
        while f"{project['id']}-{k}" in existing:
            k += 1
        project["id"] = f"{project['id']}-{k}"
    save(project, base, bump=False)
    return project


def copy_project(pid, base=None):
    src = load(pid, base)
    dup = copy.deepcopy(src)
    existing = {p["id"] for p in list_projects(base)}
    k = 2
    while f"{pid}-COPY{k}" in existing:
        k += 1
    dup["id"], dup["name"] = f"{pid}-COPY{k}", src["name"] + " (копия)"
    save(dup, base, bump=False)
    return dup
