"""Verify same-repository successful main full audit metadata, no credentials handled."""
import json,re,sys
from pathlib import Path
from datetime import datetime,timezone

REPO="misiokles/vcmi-mods-audit"
WORKFLOW=".github/workflows/vcmi-mods-full.yml"
PIN=re.compile(r"Engine pin ([0-9a-f]{40})")
DIGEST=re.compile(r"sha256:([0-9a-f]{64})")

def select(run,jobs,artifacts,run_id,now=None):
    if (str(run.get("id"))!=str(run_id) or run.get("head_branch")!="main" or run.get("path")!=WORKFLOW
        or run.get("name")!="VCMI Mods Audit - Full" or run.get("conclusion")!="success" or run.get("status")!="completed"
        or run.get("repository",{}).get("full_name")!=REPO or run.get("head_repository",{}).get("full_name")!=REPO):
        raise ValueError("Not a successful production full audit run")
    js=jobs["jobs"];ats=artifacts["artifacts"]
    if jobs.get("total_count")!=len(js) or artifacts.get("total_count")!=len(ats):raise ValueError("Metadata truncated")
    build=[j for j in js if j["name"]=="build-audit"]
    preflight=[j for j in js if j["name"]=="preflight-only" and j["conclusion"]=="success"]
    if len(build)==1 and build[0]["conclusion"]=="skipped" and len(preflight)==1:
        return {"skip":"true"}
    if len(build)!=1 or build[0]["conclusion"]!="success":raise ValueError("Full audit job not successful")
    pins=[PIN.fullmatch(j["name"]).group(1) for j in js if j["conclusion"]=="success" and PIN.fullmatch(j["name"])]
    if len(pins)!=1:raise ValueError("Expected one successful Engine pin job")
    matches=[a for a in ats if a["name"]=="VCMI-Mods-Audit-Full" and a.get("expired") is False
             and str(a.get("workflow_run",{}).get("id"))==str(run_id)]
    if len(matches)!=1:raise ValueError("Expected one unexpired full artifact")
    a=matches[0]
    now=now or datetime.now(timezone.utc)
    expiry=datetime.fromisoformat(a["expires_at"].replace("Z","+00:00"))
    if expiry<=now or not DIGEST.fullmatch(a.get("digest","")) or type(a.get("id")) is not int or a["id"]<=0:
        raise ValueError("Artifact expiry/digest/id invalid")
    return {"skip":"false","pin":pins[0],"artifact_id":str(a["id"]),"digest":DIGEST.fullmatch(a["digest"]).group(1)}

def main():
    run_id,run,jobs,arts,out=sys.argv[1:]
    result=select(*(json.loads(Path(p).read_text(encoding="utf-8")) for p in (run,jobs,arts)),run_id)
    with open(out,"a",encoding="utf-8") as f:
        for k,v in result.items():f.write(f"{k}={v}\n")
if __name__=="__main__":main()
