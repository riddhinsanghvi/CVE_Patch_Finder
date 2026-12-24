"""Reads what each project actually depends on. Gaps become warnings, because a
missing lockfile means "we cannot see it", not "it is not there"."""
import json
import re
from pathlib import Path

from .models import Dependency, Project


def load_projects(config_path):
    config_path = Path(config_path).resolve()
    entries = json.loads(config_path.read_text(encoding="utf-8"))["projects"]
    names = [e["name"] for e in entries]
    if len(names) != len(set(names)):
        raise ValueError("project names must be unique")
    return [load_project(e["name"], config_path.parent / e["path"]) for e in entries]


def load_project(name, path):
    path = Path(path).resolve()
    project = Project(name, str(path))
    if not path.is_dir():
        project.warnings.append("project folder not found")
        return project
    found = False
    if (path / "package.json").exists():
        found = True
        _guard(project, "package.json", _load_npm, path)
    if (path / "requirements.txt").exists():
        found = True
        _guard(project, "requirements.txt", _load_requirements, path)
    if not found:
        project.warnings.append("no supported manifest (package.json, requirements.txt)")
    return project


def _guard(project, label, loader, path):
    try:
        loader(project, path)
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
        project.warnings.append(f"{label} could not be read: {type(exc).__name__}")


def _load_npm(project, path):
    manifest = json.loads((path / "package.json").read_text(encoding="utf-8"))
    declared = {**manifest.get("devDependencies", {}), **manifest.get("optionalDependencies", {}),
                **manifest.get("dependencies", {})}
    lock_path = path / "package-lock.json"
    packages = None
    if lock_path.exists():
        packages = json.loads(lock_path.read_text(encoding="utf-8")).get("packages")
    if not packages:
        project.warnings.append("no usable package-lock.json (v2 or v3): indirect packages are not visible")
        packages = {}

    root = packages.get("", {})
    locked = {**root.get("devDependencies", {}), **root.get("optionalDependencies", {}),
              **root.get("dependencies", {})}
    stale = {n for n, spec in declared.items() if locked.get(n) != spec}
    if packages and stale:
        project.warnings.append("package-lock.json is out of date for: " + ", ".join(sorted(stale)))

    # npm workspaces: one lockfile at the top covers several apps inside the project
    apps = {k: {**m.get("devDependencies", {}), **m.get("dependencies", {})}
            for k, m in packages.items() if k and "node_modules/" not in k}
    for app, wanted in apps.items():
        file = path / app / "package.json"
        if file.exists():
            m = json.loads(file.read_text(encoding="utf-8"))
            now = {**m.get("devDependencies", {}), **m.get("dependencies", {})}
            changed = sorted(n for n in {**now, **wanted} if now.get(n) != wanted.get(n))
            if changed:
                project.warnings.append(f"package-lock.json is out of date for {app}: " + ", ".join(changed))

    def is_direct(key, name):
        if key == f"node_modules/{name}":
            return name in declared or any(name in wanted for wanted in apps.values())
        return any(key == f"{app}/node_modules/{name}" and name in wanted for app, wanted in apps.items())

    dependents = {}
    for key, meta in packages.items():
        if key:
            for child in {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {}),
                          **meta.get("peerDependencies", {})}:
                dependents.setdefault(child, set()).add(meta.get("name") or key.split("node_modules/")[-1])

    seen = set()
    for key, meta in packages.items():
        if not key or meta.get("link") or "node_modules/" not in key:
            continue
        name = meta.get("name") or key.split("node_modules/")[-1]
        top_level = key == f"node_modules/{name}"
        if name in stale and top_level:
            continue                       # lockfile disagrees with the manifest, use the range
        item = (name, meta.get("version", ""))
        if item in seen:
            continue
        seen.add(item)
        project.dependencies.append(Dependency(
            name, "npm", version=item[1], direct=is_direct(key, name),
            dependents=sorted(dependents.get(name, ())), dev=bool(meta.get("dev"))))

    for name, spec in declared.items():
        if name in stale:
            exact = re.fullmatch(r"\d+\.\d+\.\d+(-[\w.-]+)?", spec)
            project.dependencies.append(Dependency(
                name, "npm", version=spec if exact else "", declared="" if exact else spec,
                direct=True, dependents=sorted(dependents.get(name, ()))))


def _load_requirements(project, path):
    project.warnings.append("requirements.txt may not list indirect packages")
    for raw in (path / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = re.sub(r"(^|\s)#.*", "", raw).split(";")[0].split(" --hash")[0].strip().rstrip("\\").strip()
        if not line or line.startswith("--hash"):
            continue
        m = re.match(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(.*)$", line)
        if not m or line.startswith("-") or "://" in line:
            project.warnings.append(f"requirements line not understood: {line[:60]}")
            continue
        spec = m.group(2).strip()
        pin = re.fullmatch(r"==\s*([^\s,*]+)", spec)
        project.dependencies.append(Dependency(
            m.group(1), "pypi", version=pin.group(1) if pin else "",
            declared="" if pin else (spec or "any"), direct=True))
