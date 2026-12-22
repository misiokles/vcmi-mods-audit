"""Explicit trusted restored Debian runtime; strict smoke evidence."""
import hashlib,json,os,re,subprocess,tempfile,time
from pathlib import Path
from .inputs import SHA
from .cache import filehash
from . import __version__

BATTLE_PASS="PASS complete AI battle"
MAP_PASS="PASS RMG populated both towns and heroes"
NAME=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}")
UNIT=re.compile(r"[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+")
SUMMARY=re.compile(r"AI_SUMMARY(?: [a-zA-Z]+ [0-9]+)+")
def validated_cases(data):
    if not isinstance(data,list) or not data or len(data)>100:raise ValueError("Expected 1–100 scenarios")
    seen=set()
    for c in data:
        if not isinstance(c,dict) or not set(c)<= {"id","seed","mode","attack","defend","attack_count","defend_count","multi","siege","rank"}:raise ValueError("Unknown scenario fields")
        n=c.get("id")
        if not isinstance(n,str) or not NAME.fullmatch(n) or n in seen:raise ValueError("Invalid/duplicate scenario ID")
        seen.add(n)
        if type(c.get("seed")) is not int or not 0<=c["seed"]<=2147483647:raise ValueError("Invalid seed")
        if c.get("mode") not in {"map","battle"}:raise ValueError("Unsupported scenario mode")
        if c["mode"]=="map" and set(c)!={"id","seed","mode"}:raise ValueError("Map smoke takes only seed")
        if c["mode"]=="battle":
            for k in ("attack","defend"):
                if not isinstance(c.get(k),str) or not UNIT.fullmatch(c[k]):raise ValueError("Invalid creature identifier")
            for k in ("attack_count","defend_count"):
                if type(c.get(k)) is not int or not 1<=c[k]<=100000:raise ValueError("Invalid creature count")
            for k in ("multi","siege"):
                if k in c and type(c[k]) is not bool:raise ValueError("Invalid flag")
            if "rank" in c and (type(c["rank"]) is not int or not 0<=c["rank"]<=10):raise ValueError("Invalid stack rank")
    return data

def evaluate(case,returncode,output):
    lines=output.splitlines()
    markers=[l for l in lines if l.startswith(("PASS ","FAIL ","AI_SUMMARY","SEED ","RANK ","EXCEPTION ","INVALID_REASON"))]
    fatal=any(l.startswith(("FAIL ","EXCEPTION ","INVALID_REASON")) for l in lines)
    # Store structured, allowlisted lines only. No raw private logs.
    evidence={"map_marker_count":lines.count(MAP_PASS),"battle_marker_count":lines.count(BATTLE_PASS),
              "seed_marker":any(re.fullmatch(r"SEED "+str(case["seed"])+r" templates [0-9]+",l) for l in lines)}
    summaries=[l for l in lines if SUMMARY.fullmatch(l)]
    stats={}
    if len(summaries)==1:
        parts=summaries[0].split()[1:]
        if len(set(parts[::2]))==len(parts)//2:stats={k:int(v) for k,v in zip(parts[::2],parts[1::2])}
    evidence["summary"]=stats
    rank=case.get("rank")
    valid=returncode==0 and not fatal and evidence["map_marker_count"]==1 and evidence["seed_marker"]
    if case["mode"]=="battle":
        valid=valid and evidence["battle_marker_count"]==1 and stats.get("results")==1 and stats.get("applied")==1 and stats.get("actions",0)>0
        if rank is not None:valid=valid and lines.count(f"RANK {rank}")==2 and lines.count("PASS requested rank")==2
    else:valid=valid and not summaries and evidence["battle_marker_count"]==0
    return {"status":"PASS" if valid else "FAIL","exit_code":returncode,"failed_marker":fatal,**evidence}

def execute(root,expected_sha,cases,timeout=60):
    if os.name!="posix":raise ValueError("Headless runtime requires restored Debian amd64; Windows static scan is supported")
    root=Path(root).resolve()
    status=json.loads((root.parent/"STATUS_BUILD.json").read_text())
    sha=status["source_commit"]
    if not SHA.fullmatch(expected_sha) or sha!=expected_sha:raise ValueError("Runtime pin mismatch")
    if not (root/".restored").is_file() or status.get("driver_binary_included") is not True:raise ValueError("Unrestored/unsupported runtime")
    bin=root/"build/bin";driver=bin/"generic_driver";server=bin/"vcmiserver"
    if not driver.is_file() or not server.is_file():raise ValueError("Missing runtime binary")
    cases=validated_cases(cases)
    if not 1<=timeout<=180:raise ValueError("Timeout must be 1–180 seconds")
    env={"PATH":os.defpath,"LANG":"C.UTF-8","VCMI_RESTORED_WORK":str(root),
         "LD_LIBRARY_PATH":os.pathsep.join(str(root/p) for p in ("build/bin","prefix/usr/lib/x86_64-linux-gnu","prefix/usr/lib")),
         "VCMI_HEADLESS_TEST_STUB_MEDIA":"1"}
    with tempfile.TemporaryDirectory(prefix="vcmi-qa-home-") as home:
        def clean_env():
            return {**env,"HOME":home,"XDG_CONFIG_HOME":home+"/config","XDG_DATA_HOME":home+"/data","XDG_CACHE_HOME":home+"/cache"}
        v=subprocess.run([str(server),"--version"],cwd=bin,env=clean_env(),capture_output=True,timeout=15)
        if v.returncode or not re.search(rb"1\.8\.0\."+sha[:7].encode()+rb"\b",v.stdout+v.stderr):raise ValueError("Runtime binary version contradicts manifest")
    results=[]
    for c in cases:
        args=[str(driver),str(c["seed"]),c["mode"]]
        flags={}
        if c["mode"]=="battle":
            args += [c["attack"],c["defend"],str(c["attack_count"]),str(c["defend_count"])]
            for k in ("multi","siege"):
                if c.get(k):flags["QA_"+k.upper()]="1"
            if "rank" in c:flags["QA_RANK"]=str(c["rank"])
        started=time.monotonic()
        with tempfile.TemporaryDirectory(prefix="vcmi-qa-home-") as home:
            try:
                # Unique home for every scenario; no installed user mods carried over.
                with tempfile.TemporaryFile() as log:
                    p=subprocess.run(args,cwd=bin,env={**clean_env(),**flags},stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
                    log.seek(0);b=log.read(32*1024**2+1)
                    if len(b)>32*1024**2: result={"status":"ERROR","reason":"Log exceeds evidence limit"}
                    else:result=evaluate(c,p.returncode,b.decode("utf-8",errors="replace"));result["output_sha256"]=hashlib.sha256(b).hexdigest()
            except subprocess.TimeoutExpired:result={"status":"TIMEOUT"}
            except OSError as e:result={"status":"ERROR","reason":type(e).__name__}
        results.append({"scenario":c,"elapsed_ms":round((time.monotonic()-started)*1000),**result})
    return {"identity":{"engine_sha":sha,"version_prefix_verified":sha[:7],"driver_sha256":filehash(driver),
                         "server_sha256":filehash(server),"runner_version":__version__,"runtime":"trusted restored Debian",
                         "media_stub":True,"mod_scope":"fresh user home; runtime bundled Mods only; activation not asserted"},
            "status":"PASS" if all(r["status"]=="PASS" for r in results) else "FAIL",
            "results":results,"evidence_level":"actual generic_driver smoke; not proof of mod mechanics; no runtime cache"}
