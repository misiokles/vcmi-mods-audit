"""Record commit ranges between two verified audit snapshots, without checkout."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile

SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[\w.-]+/[\w.-]+", re.ASCII)


def git(folder, *args, timeout=90, allowed=(0,)):
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_") or key in ("GH_TOKEN", "GITHUB_TOKEN"):
            env.pop(key)
    env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false",
               GIT_NO_LAZY_FETCH="1")
    cmd = ["git", "-C", str(folder), "-c", "credential.helper=",
           "-c", "core.hooksPath=/dev/null", *args]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            raise RuntimeError("Git history operation timed out: " + args[0])
        if proc.returncode not in allowed:
            raise RuntimeError(f"Git {args[0]} exited {proc.returncode}: "
                               + stderr.decode("utf-8", "replace")[-600:])
    return proc.returncode, stdout.decode("utf-8", "replace")


def log_range(folder, base, head):
    _, raw = git(folder, "log", "--topo-order", "--reverse",
                 "--format=%H%x09%P%x09%cI%x09%s", f"{base}..{head}")
    result = []
    for line in raw.split("\n"):
        if not line:
            continue
        sha, parents, date, subject = line.split("\t", 3)
        if not SHA.fullmatch(sha):
            raise ValueError("Invalid commit record")
        result.append(dict(sha=sha, parents=parents.split(),
                           committed_at=date, subject=subject))
    return result


def read_range(folder, old, new):
    for sha in (old, new):
        if not SHA.fullmatch(sha):
            raise ValueError("Invalid commit SHA")
        git(folder, "cat-file", "-e", sha + "^{commit}")
    if git(folder, "rev-parse", "--is-shallow-repository")[1].strip() != "false":
        raise RuntimeError("Shallow history is not sufficient")
    ancestor = git(folder, "merge-base", "--is-ancestor", old, new,
                   allowed=(0, 1))[0] == 0
    return dict(status="FAST_FORWARD" if ancestor else "NON_FAST_FORWARD",
                added=log_range(folder, old, new),
                removed=[] if ancestor else log_range(folder, new, old))


def fetch_range(repo, old, new):
    if not REPO.fullmatch(repo) or not all(SHA.fullmatch(x) for x in (old, new)):
        raise ValueError("Invalid repository or SHA")
    # Only current, public sources already checked by the main audit are used.
    # No checkout, no blobs or trees requested, no credentials.
    with tempfile.TemporaryDirectory(prefix="vcmi-history-") as tmp:
        git(tmp, "init", "-q")
        git(tmp, "remote", "add", "origin", f"https://github.com/{repo}.git")
        git(tmp, "config", "remote.origin.promisor", "true")
        git(tmp, "config", "remote.origin.partialclonefilter", "tree:0")
        git(tmp, "-c", "protocol.version=2", "fetch", "--no-tags",
            "--no-recurse-submodules", "--filter=tree:0", "origin", old, new)
        return read_range(tmp, old, new)


def snapshot(folder):
    data = json.loads((folder / "VCMI_Mods_Manifest.json").read_text())
    rows = defaultdict(set)
    for row in data["mods"]:
        key = (row["category"], row["repository"].lower(), row["mod_id"])
        rows[key].add((row["requested_ref"], row["commit"]))
    engine = json.loads((folder / "VCMI_Engine_Manifest.json").read_text())
    rows[("engine", "vcmi/vcmi", "engine")].add(("develop", engine["commit"]))
    result = {}
    for key, values in rows.items():
        if len(values) != 1:
            raise ValueError(f"Ambiguous source identity: {key}")
        ref, sha = next(iter(values))
        if not REPO.fullmatch(key[1]) or not SHA.fullmatch(sha):
            raise ValueError(f"Invalid source identity: {key}")
        result[key] = (ref, sha)
    return result


def compare(before, after, resolver=fetch_range):
    sources = []
    ranges = {}
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        row = dict(category=key[0], repository=key[1], mod_id=key[2],
                   before=None if old is None else dict(ref=old[0], sha=old[1]),
                   after=None if new is None else dict(ref=new[0], sha=new[1]))
        if old is None:
            row["status"] = "NEW_SOURCE"
        elif new is None:
            row["status"] = "REMOVED_FROM_SCOPE"
        elif old[1] == new[1]:
            row["status"] = "UNCHANGED" if old[0] == new[0] else "REF_CHANGED_SAME_SHA"
        else:
            pair = (key[1], old[1], new[1])
            row["status"] = "RANGE"
            row["range_id"] = ":".join(pair)
            ranges[pair] = None
        sources.append(row)

    def resolve(pair):
        try:
            return dict(repository=pair[0], old=pair[1], new=pair[2],
                        **resolver(*pair))
        except (RuntimeError, ValueError, OSError) as exc:
            return dict(repository=pair[0], old=pair[1], new=pair[2],
                        status="UNAVAILABLE", reason=str(exc))

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(resolve, sorted(ranges)))
    return sources, {":".join((r["repository"], r["old"], r["new"])): r
                     for r in results}


def build(previous, current, previous_run):
    report = dict(format="commit-ranges-v1", previous_run=previous_run,
                  status="NO_BASELINE", sources=[], ranges={},
                  limitations=[
                      "Reachable commits between observed snapshots, including merged side branches.",
                      "Commits pushed and removed between snapshots cannot be reconstructed.",
                      "New sources have no starting SHA; removed sources are not queried.",
                      "Non-fast-forward ranges include commits no longer reachable from the new tip.",
                      "Commit history does not assert runtime compatibility."
                  ])
    if not previous_run:
        return report
    before, after = snapshot(previous), snapshot(current)
    report["sources"], report["ranges"] = compare(before, after)
    report["status"] = ("PARTIAL" if any(r["status"] == "UNAVAILABLE"
                                       for r in report["ranges"].values())
                        else "COMPLETE")
    report["summary"] = dict(
        sources=len(report["sources"]), ranges=len(report["ranges"]),
        unavailable=sum(r["status"] == "UNAVAILABLE" for r in report["ranges"].values()),
        added_commits=sum(len(r.get("added", [])) for r in report["ranges"].values()),
        removed_commits=sum(len(r.get("removed", [])) for r in report["ranges"].values()))
    return report


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        git(tmp, "init", "-q", "-b", "main")
        git(tmp, "config", "user.name", "QA")
        git(tmp, "config", "user.email", "qa@example.invalid")

        def commit(message):
            git(tmp, "commit", "-q", "--allow-empty", "-m", message)
            return git(tmp, "rev-parse", "HEAD")[1].strip()

        base = commit("base")
        git(tmp, "checkout", "-q", "-b", "side")
        side1 = commit("side 1")
        side2 = commit("side 2")
        git(tmp, "checkout", "-q", "main")
        main1 = commit("main 1")
        git(tmp, "merge", "-q", "--no-ff", "side", "-m", "merge")
        merged = git(tmp, "rev-parse", "HEAD")[1].strip()
        forward = read_range(tmp, base, merged)
        assert forward["status"] == "FAST_FORWARD"
        assert {x["sha"] for x in forward["added"]} == {side1, side2, main1, merged}
        assert forward["removed"] == []
        git(tmp, "checkout", "-q", "-b", "rewrite", base)
        rewrite = commit("rewrite")
        divergent = read_range(tmp, merged, rewrite)
        assert divergent["status"] == "NON_FAST_FORWARD"
        assert [x["sha"] for x in divergent["added"]] == [rewrite]
        assert {x["sha"] for x in divergent["removed"]} == {side1, side2, main1, merged}
        calls = []

        def resolver(repo, old, new):
            calls.append((repo, old, new))
            return read_range(tmp, old, new)

        keys = [("official", "example/mod", "mod"), ("additional", "example/mod", "mod")]
        before = {k: ("old-ref", base) for k in keys}
        after = {k: ("new-ref", merged) for k in keys}
        before[("official", "example/removed", "removed")] = ("main", base)
        after[("official", "example/new", "new")] = ("main", merged)
        before[("engine", "vcmi/vcmi", "engine")] = ("develop", base)
        after[("engine", "vcmi/vcmi", "engine")] = ("develop", base)
        sources, ranges = compare(before, after, resolver)
        assert len(calls) == len(ranges) == 1
        assert sorted(x["status"] for x in sources) == [
            "NEW_SOURCE", "RANGE", "RANGE", "REMOVED_FROM_SCOPE", "UNCHANGED"]

        def unavailable(*args):
            raise RuntimeError("missing old SHA")

        _, failed = compare(before, after, unavailable)
        assert next(iter(failed.values()))["status"] == "UNAVAILABLE"
        print("PASS: merge commits, side history, non-fast-forward, ref change, deduplication, scope change, missing history")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--previous", type=Path, default=Path("previous"))
    parser.add_argument("--current", type=Path, default=Path("output"))
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    report = build(args.previous, args.current, os.environ.get("PREVIOUS_RUN_ID"))
    path = args.current / "VCMI_Commit_History.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("Commit history:", report["status"], report.get("summary", {}))


if __name__ == "__main__":
    main()
