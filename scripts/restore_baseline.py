#!/usr/bin/env python3
"""Select a compatible, complete previous audit from this repository only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

POLICY = "text-and-assets-no-hd-v1"
ARTIFACT = "VCMI-Mods-Audit-Full"
# Seventh Battle predates the commit history report but passed full integrity.
LEGACY_SEED = 47906382925
ARCHIVES = ("VCMI_Mods_Audit.zip", "VCMI_Mods_Additional.zip",
            "VCMI_Engine_Reference.zip")
SHA = re.compile(r"[0-9a-f]{40}")


def load(folder, name):
    return json.loads((folder / name).read_text())


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def validate(folder, run_id):
    manifest = load(folder, "VCMI_Mods_Manifest.json")
    stats = load(folder, "VCMI_Mods_Statistics.json")
    if manifest["vcmi_version"] != "1.8" or manifest.get("selection_policy") != POLICY:
        raise ValueError("Incompatible selection policy or VCMI version")
    if load(folder, "VCMI_Mods_Errors.json") or stats["errors"]:
        raise ValueError("Baseline has source errors")
    rows = manifest["mods"]
    if (stats["official_packaged"] != stats["official_expected_entries"]
            or stats["official_packaged"] != sum(r["category"] == "official" for r in rows)
            or stats["additional_packaged"] != sum(r["category"] == "additional" for r in rows)
            or stats["total_files"] != sum(r["files"] for r in rows)):
        raise ValueError("Incomplete manifest")
    if any(r["repository"].lower() == "vcmi-mods/hd-remastered" for r in rows):
        raise ValueError("Excluded HD source in baseline")
    history = folder / "VCMI_Commit_History.json"
    if history.exists():
        if load(folder, history.name)["status"] != "COMPLETE":
            raise ValueError("Incomplete commit history")
    elif run_id != LEGACY_SEED:
        raise ValueError("Missing commit history; not the approved bootstrap snapshot")
    records = load(folder, "VCMI_Archive_Integrity.json")
    integrity = {x["archive"]: x for x in records}
    if set(integrity) != set(ARCHIVES) or len(records) != len(ARCHIVES):
        raise ValueError("Unexpected archive integrity inventory")
    for name in ARCHIVES:
        path = folder / name
        item = integrity[name]
        if path.stat().st_size != item["bytes"] or digest(path) != item["sha256"]:
            raise ValueError("Archive hash or size mismatch: " + name)
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) != item["files"] or len(set(names)) != len(names):
                raise ValueError("Archive count or duplicate paths: " + name)
            if archive.testzip() is not None:
                raise ValueError("Archive CRC mismatch: " + name)
    engine = load(folder, "VCMI_Engine_Manifest.json")
    sha = (folder / "VCMI_Engine_SHA.txt").read_text().strip()
    if (not SHA.fullmatch(sha) or engine["commit"] != sha
            or engine["sha256"] != integrity[ARCHIVES[2]]["sha256"]):
        raise ValueError("Inconsistent engine identity")
    assets = load(folder, "VCMI_Asset_Index.json")
    if not isinstance(assets, list) or not assets:
        raise ValueError("Missing asset index")
    print(f"Validated baseline {run_id}: {len(rows)} mod rows, {len(assets)} assets, engine {sha}")
    return sha


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True, timeout=180)


def restore(branch, target, repo, request=gh):
    if branch not in ("main", "qa-infra-2"):
        raise ValueError("Unsupported audit branch")
    # Prefer production once a v2 production baseline exists. Experimental
    # artifacts are a one-way migration seed, not a way to override main.
    for source in ([branch, "qa-infra-2"] if branch == "main" else [branch]):
        runs = json.loads(request("run", "list", "--repo", repo, "--workflow",
                                  "vcmi-mods-full.yml", "--branch", source,
                                  "--status", "success", "--limit", "30",
                                  "--json", "databaseId,createdAt"))
        production_pin_seen = False
        for run in sorted(runs, key=lambda x: x["createdAt"], reverse=True):
            rid = int(run["databaseId"])
            if source == "main":
                jobs = json.loads(request("api", f"repos/{repo}/actions/runs/{rid}/jobs?per_page=100"))["jobs"]
                production_pin_seen |= any(
                    re.fullmatch(r"Engine pin [0-9a-f]{40}", j["name"])
                    and j["conclusion"] == "success" for j in jobs)
            artifacts = json.loads(request("api", f"repos/{repo}/actions/runs/{rid}/artifacts?per_page=100"))["artifacts"]
            candidates = [a for a in artifacts if a["name"] == ARTIFACT and not a["expired"]]
            if not candidates:
                continue
            if len(candidates) != 1:
                raise RuntimeError(f"Ambiguous baseline artifact for run {rid}")
            with tempfile.TemporaryDirectory(prefix="baseline-", dir=target.parent) as tmp:
                folder = Path(tmp) / "snapshot"
                folder.mkdir()
                try:
                    request("run", "download", str(rid), "--repo", repo,
                            "--name", ARTIFACT, "--dir", str(folder))
                    validate(folder, rid)
                except (ValueError, KeyError, OSError, zipfile.BadZipFile,
                        subprocess.SubprocessError) as exc:
                    print(f"Rejected baseline {rid}: {exc}")
                    # Never silently roll back a failed/corrupt v2 production snapshot.
                    if production_pin_seen:
                        raise RuntimeError("Production baseline failed validation") from exc
                    continue
                folder.rename(target)
                return rid, source
        if source == "main" and production_pin_seen:
            raise RuntimeError("No usable production baseline; refusing experimental rollback")
    raise RuntimeError("No compatible, unexpired baseline. Restore the last verified snapshot before continuing.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", type=Path)
    parser.add_argument("--run-id", type=int)
    args = parser.parse_args()
    if args.validate is not None:
        if args.run_id is None:
            parser.error("--validate requires --run-id")
        validate(args.validate, args.run_id)
        return
    target = Path("previous").resolve()
    if target.exists():
        raise RuntimeError("Previous snapshot directory must not already exist")
    rid, source = restore(os.environ["GITHUB_REF_NAME"], target,
                          os.environ["GITHUB_REPOSITORY"])
    with open(os.environ["GITHUB_ENV"], "a") as f:
        f.write(f"PREVIOUS_RUN_ID={rid}\nPREVIOUS_RUN_BRANCH={source}\n")
    print(f"Selected verified baseline run {rid} from {source}")


if __name__ == "__main__":
    main()
