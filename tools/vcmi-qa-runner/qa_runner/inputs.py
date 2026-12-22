"""Read-only local inputs and bounded ZIP handling."""
import hashlib
import os
import io
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath
from contextlib import ExitStack
import ijson

SHA = re.compile(r"[0-9a-f]{40}")
ARCHIVES = {"official": "VCMI_Mods_Audit.zip", "additional": "VCMI_Mods_Additional.zip"}
ENGINE = "VCMI_Engine_Reference.zip"
MAX_ENTRY = 512 * 1024**2
MAX_TOTAL = 4 * 1024**3

def safe_name(name):
    p = PurePosixPath(name)
    if not name or "\\" in name or p.is_absolute() or ":" in name or ".." in p.parts or str(p) != name.rstrip("/"):
        raise ValueError(f"Unsafe archive path: {name!r}")
    return name.rstrip("/")

def checked_zip(z):
    seen = set()
    total = 0
    for i in z.infolist():
        n = safe_name(i.filename)
        if n in seen or stat.S_ISLNK(i.external_attr >> 16) or i.flag_bits & 1:
            raise ValueError(f"Duplicate, symlink or encrypted ZIP entry: {n}")
        seen.add(n)
        total += i.file_size
        if i.file_size > MAX_ENTRY or total > MAX_TOTAL:
            raise ValueError("ZIP size limit exceeded")
    return z

def hash_bytes(b):
    return hashlib.sha256(b).hexdigest()

class Audit:
    """Consumes the actual full workflow artifact, without credentials or network."""
    def __init__(self, path, expected_sha=None):
        self.path = Path(path)
        self.stack = ExitStack()
        try:
            self.outer = None if self.path.is_dir() else checked_zip(self.stack.enter_context(zipfile.ZipFile(self.path)))
            self.manifest = self.read_json("VCMI_Mods_Manifest.json")
            self.stats = self.read_json("VCMI_Mods_Statistics.json")
            self.engine = self.read_json("VCMI_Engine_Manifest.json")
            self.sha = self.read("VCMI_Engine_SHA.txt").decode().strip()
            if self.manifest["vcmi_version"] != "1.8" or self.manifest["selection_policy"] != "text-and-assets-no-hd-v1":
                raise ValueError("Unsupported audit version/selection policy")
            if self.read_json("VCMI_Mods_Errors.json") or self.stats["errors"] or self.stats["official_packaged"] != self.stats["official_expected_entries"]:
                raise ValueError("Incomplete audit snapshot")
            if self.read_json("VCMI_Commit_History.json")["status"] == "PARTIAL":
                raise ValueError("Incomplete audit history")
            if not SHA.fullmatch(self.sha) or self.engine["commit"] != self.sha or (expected_sha and self.sha != expected_sha):
                raise ValueError("Engine pin mismatch")
            if self.engine["source"] != "https://github.com/vcmi/vcmi":
                raise ValueError("Unexpected engine source")
            integrity = {r["archive"]:r for r in self.read_json("VCMI_Archive_Integrity.json")}
            self.zips = {}
            self.integrity = []
            for name in (*ARCHIVES.values(), ENGINE):
                b = self.read(name)
                rec = integrity[name]
                digest = hash_bytes(b)
                if digest != rec["sha256"] or len(b) != rec["bytes"]:
                    raise ValueError(f"Checksum/size mismatch: {name}")
                z = checked_zip(self.stack.enter_context(zipfile.ZipFile(io.BytesIO(b))))
                if len(z.infolist()) != rec["files"] or z.testzip():
                    raise ValueError(f"Invalid archive contents: {name}")
                self.zips[name] = z
                self.integrity.append({"archive":name,"sha256":digest,"files":rec["files"]})
            if integrity[ENGINE]["sha256"] != self.engine["sha256"]:
                raise ValueError("Engine reference hash mismatch")
            self.names = {name:z.namelist() for name,z in self.zips.items()}
            self.rows = self.manifest["mods"]
            # Validate mapping and count without extracting anything.
            for row in self.rows:
                if row["category"] not in ARCHIVES or not SHA.fullmatch(row["commit"]):
                    raise ValueError("Invalid manifest entry")
                if not re.fullmatch(r"[\w.-]+/[\w.-]+",row["repository"]):
                    raise ValueError("Invalid repository identity")
                archive,prefix = self.location(row)
                names = [n for n in self.names[archive] if n.startswith(prefix+"/")]
                if prefix+"/mod.json" not in names:
                    raise ValueError(f"Manifest root missing: {prefix}")
                if not row.get("alias_of") and len(names) != row["files"]:
                    raise ValueError(f"Manifest count mismatch: {prefix}")
                if row.get("alias_of") and not any(
                    x["category"]=="official" and x["archive_path"]==prefix and
                    x["repository"].lower()==row["repository"].lower() and x["commit"]==row["commit"] and
                    x["source_root"]==row["source_root"] for x in self.rows):
                    raise ValueError(f"Invalid alias: {prefix}")
        except BaseException:
            self.stack.close()
            raise

    def __enter__(self): return self
    def __exit__(self,*args): self.stack.close()

    def open(self,name):
        safe_name(name)
        if self.outer: return self.outer.open(name)
        p = self.path / name
        if p.is_symlink() or p.stat().st_size > MAX_ENTRY:
            raise ValueError(f"Invalid audit file: {name}")
        return p.open("rb")
    def read(self,name):
        with self.open(name) as f:
            data=f.read(MAX_ENTRY+1)
            if len(data)>MAX_ENTRY: raise ValueError(f"Oversized audit member: {name}")
            return data
    def read_json(self,name): return json.loads(self.read(name))

    def location(self,row):
        alias = row.get("alias_of")
        if alias:
            if alias["archive"] != ARCHIVES["official"]: raise ValueError("Unexpected alias archive")
            return alias["archive"], safe_name(alias["path"])
        return ARCHIVES[row["category"]], safe_name(row["archive_path"])

    def select(self,mod,category=None,repository=None):
        rows = [r for r in self.rows if r["mod_id"].casefold()==mod.casefold()
                and (not category or r["category"]==category)
                and (not repository or r["repository"].casefold()==repository.casefold())]
        if not category and any(r["category"]=="official" for r in rows):
            rows=[r for r in rows if r["category"]=="official"]
        if len(rows)!=1: raise ValueError(f"Expected unique mod {mod!r}; matched {len(rows)} (use --category/--repository)")
        return rows[0]

    def mod_files(self,row):
        archive,prefix=self.location(row)
        z=self.zips[archive]
        return {n[len(prefix)+1:]:z.read(n) for n in z.namelist() if n.startswith(prefix+"/") and not n.endswith("/")}

    def assets_many(self,rows):
        # Stream the large asset index once for a selected matrix.
        from collections import defaultdict
        wanted=defaultdict(list)
        result=[set() for _ in rows]
        for i,row in enumerate(rows):
            key=(row["category"],row["repository"].lower(),row["commit"])
            wanted[key].append((i,PurePosixPath(row["source_root"])))
        with self.open("VCMI_Asset_Index.json") as f:
            for a in ijson.items(f,"item"):
                key=(a["category"],a["repository"].lower(),a["commit"])
                if key not in wanted:continue
                p=PurePosixPath(safe_name(a["path"]))
                for i,root in wanted[key]:
                    if p.is_relative_to(root):result[i].add(p.relative_to(root).as_posix())
        return result

    def assets(self,row):
        return self.assets_many([row])[0]

    def schemas(self):
        z=self.zips[ENGINE]
        return {n.removeprefix("config/schemas/"):z.read(n) for n in z.namelist()
                if n.startswith("config/schemas/") and n.endswith(".json")}

    def available_mods(self):
        # Only inventory, never equivalent to installed/enabled.
        ids=set()
        for row in self.rows:
            ids.add(row["mod_id"].casefold())
            archive,prefix=self.location(row)
            for name in self.names[archive]:
                if name.startswith(prefix+"/") and name.endswith("/mod.json"):
                    rel=PurePosixPath(name[len(prefix)+1:]).parts[:-1]
                    if len(rel)%2==0 and all(x.lower()=="mods" for x in rel[::2]):
                        ids.add(".".join([row["mod_id"],*rel[1::2]]).casefold())
        return ids

def is_link(path):
    # Windows reparse points include junctions (also on Python 3.11).
    st=Path(path).lstat()
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))

def walk_local(path):
    path=Path(path)
    if is_link(path):raise ValueError("Link/junction target not supported")
    def fail(e):raise e
    for folder,dirs,files in os.walk(path,followlinks=False,onerror=fail):
        dirs[:]=sorted(d for d in dirs if d!=".git")
        for d in dirs:
            if is_link(Path(folder)/d):raise ValueError(f"Link/junction not supported: {Path(folder)/d}")
        for name in sorted(files):
            p=Path(folder)/name
            if is_link(p):raise ValueError(f"Link/junction not supported: {p}")
            if not p.is_file():continue
            yield p

def local_files(path):
    path=Path(path)
    if is_link(path):raise ValueError("Link/junction target not supported")
    if path.is_dir():
        result={}
        for p in walk_local(path):
            n=p.relative_to(path).as_posix()
            result[n]=p.read_bytes() if p.suffix.lower() in {".json",".json5",".lua",".def"} and p.stat().st_size<=MAX_ENTRY else None
        return result
    with checked_zip(zipfile.ZipFile(path)) as z:
        return {i.filename:z.read(i) if PurePosixPath(i.filename).suffix.lower() in {".json",".json5",".lua",".def"} else None
                for i in z.infolist() if not i.is_dir()}
