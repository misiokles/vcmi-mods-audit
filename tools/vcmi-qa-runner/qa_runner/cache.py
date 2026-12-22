"""Content-addressed, opt-in static cache; never caches runtime."""
import hashlib
import json
import os
import tempfile
from pathlib import Path
from importlib.metadata import version

def stable(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()

def filehash(path):
    with open(path,"rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def content_hash(files):
    h=hashlib.sha256()
    for name,b in sorted(files.items()):
        h.update(stable([name,hashlib.sha256(b).hexdigest() if b is not None else None])+b"\n")
    return h.hexdigest()

def key_for(*,identity,schemas,assets,available,enabled,compiler):
    source_dir=Path(__file__).parent
    inputs=dict(identity=identity,schemas=content_hash(schemas) if schemas is not None else None,
                asset_paths=sorted(assets or []),available=sorted(available or []),
                enabled=None if enabled is None else sorted(enabled),compiler=compiler,
                implementation={p.name:filehash(p) for p in source_dir.glob("*.py")},
                dependencies={k:version(k) for k in ("json5","jsonschema","ijson","referencing")})
    return hashlib.sha256(stable(inputs)).hexdigest()

def cached_scan(cache_dir,key,work):
    if cache_dir is None:
        report=work();report["cache"]={"status":"DISABLED","key":key};return report
    folder=Path(cache_dir);folder.mkdir(parents=True,exist_ok=True)
    loc=folder/(key+".json")
    try:
        envelope=json.loads(loc.read_text(encoding="utf-8"))
        report=envelope["report"]
        if envelope["key"]!=key or envelope["report_sha256"]!=hashlib.sha256(stable(report)).hexdigest():
            raise ValueError("Cache integrity")
        if not {"identity","status","checks","findings","finding_counts","files","parsed_json","evidence_level"}<=report.keys():raise ValueError("Cache structure")
        report["cache"]={"status":"HIT","key":key};return report
    except (OSError,ValueError,TypeError,KeyError,AttributeError):pass
    report=work()
    # Transient tooling/blocked findings must be retried.
    if not any(f["severity"]=="blocked" for f in report["findings"]):
        envelope={"key":key,"report_sha256":hashlib.sha256(stable(report)).hexdigest(),"report":report}
        tmp=None
        try:
            with tempfile.NamedTemporaryFile(dir=folder,delete=False) as f:
                tmp=Path(f.name);f.write(stable(envelope))
            os.replace(tmp,loc)
        finally:
            if tmp and tmp.exists():tmp.unlink()
    report["cache"]={"status":"MISS","key":key};return report

def compare(before,after):
    a=before["identity"];b=after["identity"]
    # Reports with different provenance/coverage cannot imply resolved errors.
    # "comparison" excludes only changing target content digest.
    if before.get("comparison") is None or before.get("comparison")!=after.get("comparison"):
        return {"status":"INCOMPARABLE","reason":"Different or missing validation context"}
    old={stable(f):f for f in before["findings"]}
    new={stable(f):f for f in after["findings"]}
    return {"status":"COMPARED","new":[new[k] for k in sorted(new.keys()-old.keys())],
            "removed":[old[k] for k in sorted(old.keys()-new.keys())],
            "unchanged":len(old.keys()&new.keys())}
