"""Command line entrypoint."""
import argparse,json,sys,hashlib,subprocess,zipfile,os,shutil
from pathlib import Path
from contextlib import ExitStack
from collections import Counter
from . import __version__
from .inputs import Audit,local_files,SHA,is_link,walk_local
from .static import scan,Schemas,roots
from .cache import content_hash,key_for,cached_scan,compare,filehash
from .headless import execute
from .matrix import choose
from .html_report import render

def default_mods_root():
    if os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"])/"vcmi"/"Mods"
    return Path(os.environ.get("XDG_DATA_HOME",Path.home()/".local/share"))/"vcmi"/"Mods"

def installed(root):
    root=Path(root)
    if not root.is_dir() or is_link(root):raise ValueError("Mods directory does not exist or is a symlink")
    mods=[];skipped=[];seen=set()
    for p in sorted(root.iterdir(),key=lambda x:x.name.casefold()):
        if is_link(p):skipped.append({"path":p.name,"reason":"link/junction"});continue
        if not p.is_dir():continue
        if not (p/"mod.json").is_file():skipped.append({"path":p.name,"reason":"no top-level mod.json"});continue
        if p.name.casefold() in seen:raise ValueError("Case-insensitive mod ID collision")
        seen.add(p.name.casefold());mods.append(p)
    if not mods:raise ValueError("No direct mod directories found")
    return mods,skipped

def outside(path,root):
    if path and Path(path).resolve().is_relative_to(Path(root).resolve()):raise ValueError("Output/cache must be outside mod input directory")

def output(path,report):
    out=Path(path);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:json.dump(report,f,ensure_ascii=False,indent=2);f.write("\n")

def compiler_info(path):
    if not path:return None,None
    resolved=shutil.which(path)
    if not resolved:raise ValueError("Lua compiler not found")
    path=str(Path(resolved).resolve())
    v=subprocess.run([path,"-v"],capture_output=True,text=True,timeout=10)
    if v.returncode or not (v.stdout+v.stderr).strip():raise ValueError("Lua compiler version failed")
    return path,{"version":(v.stdout+v.stderr).strip(),"sha256":filehash(path)}

def context_options(p):
    p.add_argument("--audit");p.add_argument("--engine-sha")
    p.add_argument("--luac",help="Explicit trusted Lua compiler executable; syntax only")
    p.add_argument("--enabled",nargs="*",help="Explicit list of mod IDs; not auto-activation")
    p.add_argument("--cache-dir",help="Opt-in private static cache outside Mods")
    p.add_argument("--out",required=True,help="Fresh JSON report")

def main(argv=None):
    p=argparse.ArgumentParser(description="VCMI 1.8 QA: static scan and explicit headless smoke")
    p.add_argument("--version",action="version",version=__version__)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("audit-list");a.add_argument("audit");a.add_argument("--engine-sha")
    s=sub.add_parser("scan");s.add_argument("target",nargs="?");s.add_argument("--mod")
    s.add_argument("--category",choices=["official","additional"]);s.add_argument("--repository");s.add_argument("--mod-id")
    s.add_argument("--save-from",help="Older ZIP or directory of this same mod")
    s.add_argument("--save-driver",help="Trusted external local load-test adapter")
    s.add_argument("--save-file",help="Private local save for the adapter")
    s.add_argument("--save-timeout",type=int,default=120)
    s.add_argument("--strict-saves",action="store_true",help="Exit 1 on migration review or incomplete evidence")
    s.add_argument("--baseline",help="Previous comparable scan report")
    context_options(s)
    i=sub.add_parser("scan-installed");i.add_argument("--mods-root");context_options(i)
    m=sub.add_parser("audit-matrix");g=m.add_mutually_exclusive_group(required=True);g.add_argument("--matrix");g.add_argument("--all-official",action="store_true");context_options(m)
    v=sub.add_parser("html");v.add_argument("reports",nargs="+");v.add_argument("--out",required=True)
    h=sub.add_parser("headless");h.add_argument("--runtime",required=True);h.add_argument("--engine-sha",required=True)
    h.add_argument("--scenarios",required=True);h.add_argument("--timeout",type=int,default=60);h.add_argument("--out",required=True)
    args=p.parse_args(argv)
    try:
        if args.command=="html":
            report=render([json.loads(Path(p).read_text(encoding="utf-8")) for p in args.reports]);out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
            with out.open("x",encoding="utf-8") as f:f.write(report)
            print("HTML report:",out);return 0
        if args.engine_sha and not SHA.fullmatch(args.engine_sha):raise ValueError("Expected 40-char lowercase SHA")
        if args.command=="headless":
            if Path(args.out).exists():raise ValueError("Output already exists")
            outside(args.out,Path(args.runtime).parent)
            r=execute(args.runtime,args.engine_sha,json.loads(Path(args.scenarios).read_text()),args.timeout)
            output(args.out,r);print(json.dumps({"status":r["status"],"cases":len(r["results"])}))
            return 0 if r["status"]=="PASS" else 1
        with ExitStack() as stack:
            if args.command!="audit-list" and Path(args.out).exists():raise ValueError("Output already exists")
            audit=stack.enter_context(Audit(args.audit,args.engine_sha)) if args.audit else None
            if args.command=="audit-list":
                print(json.dumps({"engine_sha":audit.sha,"stats":audit.stats,"mods":audit.rows},ensure_ascii=False,indent=2));return 0
            schema_bytes=audit.schemas() if audit else None
            schema= None # Construct lazily; cache hits need not parse schemas.
            available=audit.available_mods() if audit else set()
            compiler,compiler_id=compiler_info(args.luac)
            def run(files,identity,assets=None):
                nonlocal schema
                identity.update(engine_sha=audit.sha if audit else args.engine_sha,engine_sha_verified=bool(audit),
                                runner_version=__version__,target_engine="1.8",rulebook="1.27.1",enabled_mods=args.enabled,
                                text_and_inventory_sha256=content_hash(files))
                if compiler_id:identity["lua_compiler"]=compiler_id
                common={k:v for k,v in identity.items() if k not in {"text_and_inventory_sha256","commit","files"}}
                comparison=key_for(identity=common,schemas=schema_bytes,assets=None,available=available,enabled=args.enabled,compiler=compiler_id)
                key=key_for(identity=identity,schemas=schema_bytes,assets=assets,available=available,enabled=args.enabled,compiler=compiler_id)
                def work():
                    nonlocal schema
                    if schema is None and schema_bytes is not None:schema=Schemas(schema_bytes)
                    return scan(files,identity=identity,schemas=schema,asset_paths=assets,available=available,luac=compiler,enabled=args.enabled)
                r=cached_scan(args.cache_dir,key,work);r["comparison"]=comparison
                if audit:r["audit"]={"generated":audit.manifest["generated"],"integrity":audit.integrity,"engine_sha":audit.sha}
                return r
            if args.command=="audit-matrix":
                if not audit:raise ValueError("--audit required")
                selectors=json.loads(Path(args.matrix).read_text(encoding="utf-8")) if args.matrix else None
                rows,errors=choose(audit,selectors,args.all_official)
                reports=[]
                for row,assets in zip(rows,audit.assets_many(rows)):
                    try:reports.append(run(audit.mod_files(row),{"source":"audit-text-snapshot",**row},assets))
                    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,TypeError) as e:
                        errors.append({"mod":row["mod_id"],"error":str(e)})
                counts=Counter(r["status"] for r in reports);caches=Counter(r["cache"]["status"] for r in reports)
                report={"status":"ERROR" if errors else "FAIL" if counts["FAIL"] else "REVIEW" if counts["REVIEW"] else "STATIC_ONLY",
                        "runner_version":__version__,"engine_sha":audit.sha,"summary":dict(counts),"cache":dict(caches),"errors":errors,"reports":reports,
                        "evidence_level":"audit snapshot static only; no enabled or runtime mod tests"}
                output(args.out,report);print(json.dumps({k:report[k] for k in ("status","summary","cache")}))
                return 2 if errors else 1 if counts["FAIL"] else 0
            if args.command=="scan-installed":
                root=Path(args.mods_root) if args.mods_root else default_mods_root()
                outside(args.out,root);outside(args.cache_dir,root)
                mods,skipped=installed(root)
                # Installed dependency presence must not be confused with GitHub availability.
                available={folder.name.casefold() for folder in mods}
                reports=[];errors=[];valid=[]
                for folder in mods:
                    try:
                        for m in walk_local(folder):
                            if m.name.casefold()!="mod.json":continue
                            tail=m.parent.relative_to(folder).parts
                            if len(tail)%2==0 and all(x.casefold()=="mods" for x in tail[::2]):
                                available.add(".".join([folder.name,*tail[1::2]]).casefold())
                        valid.append(folder)
                    except (ValueError,OSError) as e:
                        errors.append({"mod":folder.name,"error":str(e)})
                for folder in valid:
                    try:
                        reports.append(run(local_files(folder),{"source":"local-installed","mod_id":folder.name,"target":str(folder),"name":folder.name,
                                                               "dependency_inventory":"installed directories, not enabled state"}))
                    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile) as e:
                        errors.append({"mod":folder.name,"error":str(e)})
                counts=Counter(r["status"] for r in reports)
                caches=Counter(r["cache"]["status"] for r in reports)
                report={"status":"ERROR" if errors else "FAIL" if counts["FAIL"] else "REVIEW" if counts["REVIEW"] else "STATIC_ONLY",
                        "mods_root":str(root),"runner_version":__version__,"summary":dict(counts),"cache":dict(caches),
                        "skipped":skipped,"errors":errors,"reports":reports,
                        "evidence_level":"static inventory, not actual enabled/load order"}
                output(args.out,report);print(json.dumps({k:report[k] for k in ("status","summary","cache")}))
                return 2 if errors else 1 if counts["FAIL"] else 0
            if bool(args.target)==bool(args.mod):raise ValueError("Provide local TARGET OR --mod with --audit")
            if args.mod and not audit:raise ValueError("--mod requires --audit")
            if (args.save_driver or args.save_file) and not (args.save_driver and args.save_file and args.save_from and args.target):
                raise ValueError("Local save probe needs TARGET, --save-from, --save-driver and --save-file")
            if args.strict_saves and not args.save_from:
                raise ValueError("--strict-saves requires --save-from")
            if args.save_from and Path(args.save_from).is_dir():
                outside(args.out,args.save_from)
                outside(args.cache_dir,args.save_from)
            if args.target:
                if Path(args.target).is_dir():outside(args.out,args.target);outside(args.cache_dir,args.target)
                files=local_files(args.target)
                identity={"source":"local","name":Path(args.target).stem,"mod_id":args.mod_id,"target":str(Path(args.target))}
                assets=None
            else:
                row=audit.select(args.mod,args.category,args.repository)
                files=audit.mod_files(row);assets=audit.assets(row)
                identity={"source":"audit-text-snapshot",**row}
            report=run(files,identity,assets)
            report["checks"]["SAVE_RUNTIME"]={"NOT_RUN":1}
            if args.save_from:
                from .saves import attach
                attach(report,local_files(args.save_from),files,identity.get("mod_id") or "root")
                if args.save_driver:
                    from .saves import probe
                    probe(report,args.save_driver,args.save_file,args.save_timeout)
            else:
                report["checks"]["SAVE_STATIC"]={"NOT_RUN":1}
            if args.baseline:report["regression"]=compare(json.loads(Path(args.baseline).read_text()),report)
            output(args.out,report)
            print(json.dumps({k:report[k] for k in ("status","files","parsed_json","finding_counts","evidence_level","cache")},ensure_ascii=False))
            if args.save_from:
                print(json.dumps(report["save_compatibility"]))
                if args.strict_saves and report["save_compatibility"]["status"]!="NO_STATIC_SIGNAL":
                    return 1
            return 1 if report["status"]=="FAIL" else 0
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,zipfile.BadZipFile,subprocess.TimeoutExpired) as e:
        print(f"QA input/tool error: {e}",file=sys.stderr);return 2

if __name__=="__main__":raise SystemExit(main())
