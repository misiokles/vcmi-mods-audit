"""Conservative static validation: no game execution and no mutation."""
from collections import Counter, defaultdict
from pathlib import PurePosixPath
import hashlib, json, math, re, subprocess, tempfile
import json5
from .def_frames import groups as def_groups
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

REG = dict(creatures="creature", heroes="hero", heroClasses="heroClass", factions="faction",
           artifacts="artifact", spells="spell", spellSchools="spellSchool", skills="skill",
           scripts="script", bonuses="bonus", battleActions="battleAction", biomes="biome",
           terrains="terrain", roads="road", rivers="river", battlefields="battlefield",
           obstacles="obstacle", mapLayers="mapLayer", rumors="rumor", campaignRegions="campaignRegion",
           templates="template", objects="object", resources="resources", translations=None, settings=None)
RENAMED = {"COMBAT_EVENT_TRIGGER":"BATTLE_EVENT_TRIGGER"}
ASSET_KEYS={"icon","iconLarge","iconSmall","image","animation","map","background","sound","sprite",
            "small","large","mapAttackFromLeft","mapAttackFromRight","guildBackground"}
ASSET_EXT={".png",".bmp",".def",".pcx",".jpg",".jpeg",".wav",".ogg",".mp3",".webp"}
SCHEMA_URI="https://vcmi-qa.invalid/schemas/"

def pointer(parts):
    return "".join("/"+str(p).replace("~","~0").replace("/","~1") for p in parts)

def walk(v, path=()):
    yield path,v
    if isinstance(v,dict):
        for k,x in v.items(): yield from walk(x,path+(k,))
    elif isinstance(v,list):
        for i,x in enumerate(v): yield from walk(x,path+(i,))

def parse(b):
    value=json5.loads(b.decode("utf-8-sig"),allow_duplicate_keys=False,consume_trailing=True)
    for _,v in walk(value):
        if isinstance(v,float) and not math.isfinite(v): raise ValueError("Non-finite JSON number")
    return value

def roots(files):
    return sorted((str(PurePosixPath(n).parent) for n in files if PurePosixPath(n).name.lower()=="mod.json"),
                  key=lambda p:(len(PurePosixPath(p).parts),p))

def under(n,r): return PurePosixPath(n).is_relative_to(PurePosixPath(r))
def join(r,*parts): return PurePosixPath(r,*parts).as_posix()
def mod_id(root,base,explicit):
    tail=PurePosixPath(root).relative_to(base).parts
    return ".".join([explicit,*tail[1::2]]).casefold()

class Schemas:
    def __init__(self,source):
        self.data={name:parse(b) for name,b in source.items()}
        # VCMI advertises draft-04 but uses if/then/const. Draft7 approximates it.
        registry=Registry()
        for name,value in self.data.items():
            registry=registry.with_resource(SCHEMA_URI+name,Resource(value,DRAFT7))
        self.registry=registry
    def errors(self,name,value):
        if name not in self.data: raise ValueError(f"Schema not present: {name}")
        # Root ref supplies base URI for relative references. Registry never fetches remotely.
        return list(Draft7Validator({"$ref":SCHEMA_URI+name},registry=self.registry).iter_errors(value))

def scan(files, *, identity, schemas=None, asset_paths=None, available=None, luac=None, enabled=None):
    findings=[]; checks=defaultdict(Counter); parsed={}; registered=set()
    def check(code, status): checks[code][status]+=1
    def issue(code, level, path, detail, ptr=()):
        findings.append(dict(code=code,severity=level,path=path,pointer=pointer(ptr),message=str(detail)))
        check(code,{"error":"FAIL","warning":"REVIEW","info":"NOTICE","blocked":"NOT_RUN"}[level])
    rr=roots(files)
    if not rr:
        issue("ROOT","error","","No mod.json found")
    folded=defaultdict(list)
    for n in sorted(files):
        folded[n.casefold()].append(n)
    for paths in folded.values():
        if len(paths)>1: issue("PATH_CASE","error",paths[0],f"Case-insensitive collision: {paths}")
    # Restrict content checks to each mod root, exclude non-mod repo files.
    for n,b in sorted(files.items()):
        ext=PurePosixPath(n).suffix.lower()
        if not any(under(n,r) for r in rr): continue
        if ext not in {".json",".json5",".lua"}: continue
        if b is None:
            issue("TEXT_READ","blocked",n,"Skipped oversized file")
            continue
        try: source=b.decode("utf-8-sig")
        except UnicodeError as e:
            issue("UTF8","error",n,e); continue
        check("UTF8","PASS")
        if ext==".lua":
            if not luac:
                check("LUA_SYNTAX","NOT_RUN"); continue
            try:
                # Compiler parses only, never runs source; do not generate output file.
                with tempfile.TemporaryDirectory() as d:
                    p=__import__("pathlib").Path(d)/"input.lua";p.write_bytes(b)
                    proc=subprocess.run([luac,"-p",str(p)],capture_output=True,text=True,timeout=15)
                if proc.returncode:
                    issue("LUA_SYNTAX","error",n,(proc.stderr or proc.stdout).replace(str(p),n)[:1000])
                else: check("LUA_SYNTAX","PASS")
            except (OSError,subprocess.TimeoutExpired) as e:
                issue("LUA_SYNTAX","blocked",n,e)
            continue
        try: parsed[n]=parse(b); check("JSON5","PASS")
        except (ValueError,RecursionError) as e:
            issue("JSON5","error",n,e)
    available=set(available or [])
    enabled=None if enabled is None else {x.casefold() for x in enabled}
    top=[r for r in rr if not any(r!=s and under(r,s) for s in rr)]
    for base in top:
        baseid=identity.get("mod_id") or PurePosixPath(base).name or identity.get("name","local")
        for r in rr:
            if under(r,base): available.add(mod_id(r,base,baseid))
    inventory=set(files) | set(asset_paths or [])
    def resolve(r,ref):
        # Standard VCMI Content virtual mount only; custom mounts are not guessed.
        if not isinstance(ref,str) or not ref or ":" in ref or "\\" in ref or ".." in PurePosixPath(ref).parts or ref.startswith("/"): return None
        variants=[ref] if PurePosixPath(ref).suffix.lower() in {".json",".json5"} else [ref,ref+".json",ref+".json5"]
        for v in variants:
            for candidate in (join(r,"Content",v), join(r,v)):
                if candidate.casefold() in folded: return folded[candidate.casefold()][0]
        return None
    def schema_check(name,val,n,ptr=(),severity="warning"):
        if schemas is None:
            check("SCHEMA_APPROX","NOT_RUN"); return
        try:
            errors=schemas.errors(name,val)
            if not errors: check("SCHEMA_APPROX","PASS")
            for e in errors:
                issue("SCHEMA_APPROX",severity,n,e.message,ptr+tuple(e.absolute_path))
        except Exception as e:
            issue("SCHEMA_APPROX","blocked",n,f"{name}: {type(e).__name__}: {e}")
    for r in rr:
        n=folded.get(join(r,"mod.json").casefold(),[join(r,"mod.json")])[0]
        data=parsed.get(n)
        if not isinstance(data,dict):
            if n in parsed: issue("MOD_METADATA","error",n,"Expected object")
            continue
        check("MOD_METADATA","PASS")
        schema_check("mod.json",data,n,severity="error")
        groups=[(key,data.get(key),()) for key in REG]
        entities=defaultdict(list)
        translations=defaultdict(dict)
        for k,v in data.items():
            if isinstance(v,dict) and "translations" in v:
                groups.append(("translations",v["translations"],(k,)))
        for key,val,ptr in groups:
            if isinstance(val,list):
                for i,ref in enumerate(val):
                    refpath=resolve(r,ref)
                    if refpath is None:
                        issue("REGISTERED_FILE","warning" if data.get("filesystem") else "error",n,
                              f"Unresolved registration {ref!r} (standard mount only)",ptr+(key,i))
                        continue
                    check("REGISTERED_FILE","PASS");registered.add(refpath)
                    if key=="translations" and isinstance(parsed.get(refpath),dict):
                        lang=ptr[0] if ptr else data.get("language","english")
                        for k,v in parsed[refpath].items():
                            if k in translations[lang] and translations[lang][k]!=v:
                                issue("TRANSLATION_DUPLICATE","warning",refpath,f"Different values for key {k!r} in registered {lang} files")
                            translations[lang][k]=v
                    if refpath in parsed and REG[key] and isinstance(parsed[refpath],dict):
                        for ident,obj in parsed[refpath].items():
                            if ":" not in ident and isinstance(obj,dict):
                                entities[(REG[key],ident)].append((refpath,obj))
                            else: check("ENTITY_PATCH","NOT_RUN")
            elif isinstance(val,dict):
                # Inline definitions or settings are legal. Do not treat as paths.
                check("INLINE_REGISTRATION","NOT_RUN")
        # Compare explicitly registered translation sets only. Partial translations are valid.
        base_language=data.get("language","english")
        baseline=set(translations.get(base_language,{}))
        if baseline:
            for lang,values in sorted(translations.items()):
                if lang==base_language: continue
                missing=baseline-set(values)
                if missing:
                    issue("TRANSLATION_COVERAGE","warning",n,f"{lang}: {len(missing)}/{len(baseline)} base keys absent from registered files (fallback/partial translation may be intentional)",(lang,"translations"))
                else: check("TRANSLATION_COVERAGE","PASS")
        for (kind,ident),definitions in sorted(entities.items()):
            # Engine merges fragments and resolves inheritance before validating.
            # Do not validate a fragment as if it were the complete object.
            if len(definitions)>1:
                check("ENTITY_MERGE_REQUIRED","NOT_RUN"); continue
            refpath,obj=definitions[0]
            if kind=="spell" and isinstance(obj.get("levels"),dict) and "base" in obj["levels"]:
                check("ENTITY_INHERIT_REQUIRED","NOT_RUN"); continue
            schema_check(kind+".json",obj,refpath,(ident,))
            if kind=="creature":
                graphics=obj.get("graphics",{})
                missile=graphics.get("missile",{}) if isinstance(graphics,dict) else {}
                if isinstance(missile,dict) and "attackClimaxFrame" in missile:
                    code="RANGED_CLIMAX_FRAME"; frame=missile["attackClimaxFrame"]
                    ptr=(ident,"graphics","missile","attackClimaxFrame")
                    anim=graphics.get("animation")
                    if type(frame) is not int or frame<1:
                        issue(code,"error",refpath,"Expected positive one-based integer",ptr); continue
                    if not isinstance(anim,str):
                        check(code,"NOT_RUN"); continue
                    stem=anim.removesuffix(".def").removesuffix(".DEF")
                    base=join(r,"Content","Sprites",stem).casefold()
                    paths=folded.get(base+".def",[])
                    # JSON animation overrides may change the effective frame count.
                    if base+".json" in {x.casefold() for x in inventory} or len(paths)!=1 or files.get(paths[0]) is None:
                        check(code,"NOT_RUN"); continue
                    try: counts=def_groups(files[paths[0]])
                    except ValueError as e:
                        issue(code,"blocked",refpath,e,ptr); continue
                    for group in (14,15,16):
                        if not counts.get(group): check(code,"NOT_RUN")
                        elif frame>counts[group]:
                            issue(code,"error",refpath,f"Group {group}: climax {frame}, only {counts[group]} frames",ptr)
                        else: check(code,"PASS")

        for dep in data.get("depends",[]) if isinstance(data.get("depends"),list) else []:
            if not isinstance(dep,str): continue
            if dep.casefold() not in available and dep.casefold()!="core":
                issue("DEPENDENCY_INVENTORY","warning",n,f"Not in supplied inventory: {dep}")
            else: check("DEPENDENCY_INVENTORY","PASS")
            if enabled is not None and dep.casefold() not in enabled and dep.casefold()!="core":
                issue("DEPENDENCY_ENABLED","warning",n,f"Not in explicitly supplied enabled list: {dep}")
        for conf in data.get("conflicts",[]) if isinstance(data.get("conflicts"),list) else []:
            if isinstance(conf,str) and enabled is not None and conf.casefold() in enabled:
                issue("CONFLICT_ENABLED","warning",n,f"Declared conflict with enabled {conf}")
    # Deprecation check uses exact type field; leftovers not declared active.
    for n,data in parsed.items():
        for path,v in walk(data):
            if isinstance(v,dict) and isinstance(v.get("type"),str) and v["type"] in RENAMED:
                issue("DEPRECATED_BONUS","warning",n,f"{v['type']} -> {RENAMED[v['type']]} (activation unverified)",path+("type",))
    # Resource presence is not decode/loadability. Restrict explicit extension & known key.
    inv={n.casefold() for n in inventory}
    for n,data in parsed.items():
        r=max((r for r in rr if under(n,r)),key=lambda p:len(PurePosixPath(p).parts),default=".")
        for path,v in walk(data):
            if not path or path[-1] not in ASSET_KEYS or not isinstance(v,str) or "://" in v or ":" in v: continue
            if PurePosixPath(v).suffix.lower() not in ASSET_EXT: continue
            options=[join(r,"Content",p,v).casefold() for p in ("","Data","Sprites","Sounds","Music")]
            if any(o in inv for o in options):check("ASSET_PRESENCE","PASS")
            else:issue("ASSET_PRESENCE","warning",n,f"Not found in same mod inventory: {v}; could resolve in base/dependency/custom mount",path)
    for n in parsed:
        if "/config/" in ("/"+n.casefold()) and n not in registered:
            check("CONFIG_NOT_EXPLICITLY_REGISTERED","NOTICE")
    if schemas is None: checks["SCHEMA_APPROX"]["NOT_RUN"]+=1
    for code in ("ENGINE_RUNTIME","FULL_ID_RESOLUTION","ASSET_DECODE","TRANSLATION_REGRESSION","LUA_BEHAVIOR","ENABLED_LOAD_ORDER"):
        checks[code]["NOT_RUN"]+=1
    findings.sort(key=lambda f:(f["severity"],f["code"],f["path"],f["pointer"],f["message"]))
    counts=Counter(f["severity"] for f in findings)
    return dict(identity=identity,files=len(files),mod_roots=rr,parsed_json=len(parsed),
                registered_files=len(registered),checks={k:dict(v) for k,v in sorted(checks.items())},
                finding_counts=dict(counts),findings=findings,
                status="FAIL" if counts["error"] else "REVIEW" if counts["warning"] or counts["blocked"] else "STATIC_ONLY",
                evidence_level="static; no runtime validation")
