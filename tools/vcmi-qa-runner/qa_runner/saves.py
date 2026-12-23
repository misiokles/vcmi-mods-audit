"""Conservative save migration checks over two single-mod snapshots."""
from collections import defaultdict, Counter
from hashlib import sha256
from pathlib import PurePosixPath
import re
from .static import REG, roots, under, mod_id, join, parse
from .cache import content_hash


def inventory(files, name):
    rr = roots(files)
    if not rr or not all(under(r, rr[0]) for r in rr):
        raise ValueError("Save comparison requires one root mod per snapshot")
    paths = {p.casefold(): p for p in files}
    if len(paths) != len(files):
        raise ValueError("Ambiguous case-insensitive paths")
    entries, scopes, scripts, gaps, notices = {}, set(), {}, set(), set()

    def read(path):
        try:
            if files[path] is not None:
                obj = parse(files[path])
                if isinstance(obj, dict):
                    return obj
        except (ValueError, RecursionError):
            pass
        gaps.add(path)
        return {}

    def record(kind, key, src, data):
        if not isinstance(data, dict):
            gaps.add(src)
            return
        entries[kind, key] = src
        if type(data.get("id")) is int:
            entries[kind + ".id", key + "#" + str(data["id"])] = src
        if kind == "factions" and isinstance(data.get("town"), dict):
            children = data["town"].get("buildings", {})
            child = "building"
        elif kind == "objects":
            children = data.get("types", {})
            child = "objectType"
        else:
            return
        if isinstance(children, dict):
            for sub, val in children.items():
                record(child, key + "/" + sub, src, val)
        else:
            gaps.add(src)

    for root in rr:
        scope = mod_id(root, rr[0], name)
        if scope in scopes:
            raise ValueError("Ambiguous mod scope")
        scopes.add(scope)
        manifest = paths[join(root, "mod.json").casefold()]
        meta = read(manifest)
        if root == rr[0]:
            version = str(meta.get("version", ""))
        if meta.get("filesystem"):
            gaps.add(manifest + " (custom mount)")
        for line in str([meta.get("description"), meta.get("changelog")]).split("'"):
            if re.search(r"break.{0,12}save|save.{0,40}incompatib|start a new game|new game required", line, re.I):
                notices.add((scope, line[:300]))
        for kind, category in REG.items():
            if not category:
                continue
            refs = meta.get(kind, [])
            if not isinstance(refs, list):
                gaps.add(manifest + "/" + kind)
                continue
            for ref in refs:
                if not isinstance(ref, str) or not ref or ":" in ref or ref.startswith("/") or ".." in PurePosixPath(ref).parts:
                    gaps.add(manifest + "/" + kind)
                    continue
                src = next((paths[p] for ext in ("", ".json", ".json5")
                            for mount in ("Content", "")
                            if (p := join(root, mount, ref + ext).casefold()) in paths), None)
                if not src:
                    gaps.add(manifest + "/" + ref)
                    continue
                for ident, data in read(src).items():
                    key = ident if ":" in ident else scope + ":" + ident
                    record(kind, key, src, data)
    for path, data in files.items():
        if path.lower().endswith(".lua") and under(path, rr[0]):
            if data is None:
                gaps.add(path)
            else:
                scripts[str(PurePosixPath(path).relative_to(rr[0]))] = sha256(data).hexdigest()
    return entries, scopes, scripts, gaps, notices, version


def attach(report, previous, current, name):
    old, before, lua, missing, warnings, v1 = inventory(previous, name)
    new, after, now, gaps, notices, v2 = inventory(current, name)
    events = []

    def add(code, message, path="", level="warning"):
        events.append(dict(code="SAVE_" + code, message=message, path=path,
                           pointer="", severity=level))

    candidates = defaultdict(list)
    for kind, key in sorted(new):
        candidates[kind, key.partition(":")[2]].append(key)
    for kind, key in sorted(old.keys() - new.keys()):
        matches = candidates[kind, key.partition(":")[2]]
        detail = f"{kind} {key}"
        if matches:
            add("SCOPE", detail + " absent, possible replacements: " + ", ".join(matches), old[kind, key])
        else:
            add("ID_REMOVED", detail + " absent or renamed", old[kind, key])
    for scope in sorted(before - after):
        add("SUBMOD_REMOVED", scope)
    for scope, msg in sorted(notices - warnings):
        add("AUTHOR_NOTICE", msg, scope)
    for path in sorted(lua.keys() | now.keys()):
        if lua.get(path) != now.get(path):
            add("LUA_REVIEW", "Review persisted state and migration if active", path)
    for side, issues in (("previous", missing), ("current", gaps)):
        for path in sorted(issues):
            add("INCOMPLETE", side, path, "blocked")
    if v1 and v2 and v1.split(".")[0] != v2.split(".")[0]:
        add("MAJOR", f"{v1} -> {v2}")
    status = "INCOMPLETE" if missing or gaps else "REVIEW" if events else "NO_STATIC_SIGNAL"
    report["save_compatibility"] = dict(status=status, previous_sha256=content_hash(previous),
        versions=[v1, v2], registered_keys=[len(old), len(new)], runtime="NOT_RUN",
        counts=dict(Counter(e["code"] for e in events)))
    report["checks"]["SAVE_STATIC"] = {"NOT_RUN" if missing or gaps else "REVIEW" if events else "NOTICE": 1}
    if events and report["status"] != "FAIL":
        report["status"] = "REVIEW"
    report["findings"].extend(events)
    report["finding_counts"] = dict(Counter(e["severity"] for e in report["findings"]))


def probe(report, driver, save, timeout):
    """Run only an explicitly selected local adapter against a private copy."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    import subprocess
    import shutil
    from .cache import filehash
    from .inputs import is_link
    driver, save = Path(driver), Path(save)
    if not 1 <= timeout <= 3600 or any(is_link(p) or not p.is_file() for p in (driver, save)):
        raise ValueError("Expected regular driver and save files and 1–3600 second timeout")
    with TemporaryDirectory() as work:
        copy = Path(work) / save.name
        shutil.copyfile(save, copy)
        digest = filehash(copy)
        marker = "PASS SAVE_LOADED " + digest
        with (Path(work) / "probe-output").open("xb+") as log:
            try:
                result = subprocess.run([str(driver.resolve()), str(copy)], cwd=work,
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.DEVNULL, timeout=timeout)
                log.seek(0)
                valid = log.read(4096).strip() == marker.encode() and not log.read(1)
                state = "PASS" if result.returncode == 0 and valid else "FAIL"
            except subprocess.TimeoutExpired:
                state = "TIMEOUT"
    report["save_compatibility"].update(runtime=state, save_sha256=digest, driver_sha256=filehash(driver))
    report["checks"]["SAVE_RUNTIME"] = {"PASS" if state == "PASS" else "FAIL": 1}
    if state != "PASS":
        report["status"] = "FAIL"
        report["findings"].append(dict(code="SAVE_RUNTIME", severity="error", path="",
            pointer="", message="Save probe failed or evidence missing: " + state))
        report["finding_counts"]["error"] = report["finding_counts"].get("error", 0) + 1
