import io,json,hashlib,tempfile,unittest,zipfile
from pathlib import Path
from qa_runner.inputs import Audit,checked_zip,local_files
from qa_runner.static import scan,parse,Schemas
from qa_runner.__main__ import main

PIN="a"*40
MOD={"name":"Test","modType":"Other","version":"1.0","author":"QA"}
def j(x):return json.dumps(x).encode()
def zipbytes(files):
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED) as z:
        for n,v in files.items():z.writestr(n,v)
    return b.getvalue()
def fixture(path,**overrides):
    cfg=j({**MOD,"creatures":["config/unit"]})
    files={"test/mod.json":cfg,"test/Content/config/unit.json":j({"a":{"type":"COMBAT_EVENT_TRIGGER","icon":"icon.png"}})}
    schemas={"config/schemas/mod.json":j({"type":"object","required":["author"]}),
             "config/schemas/creature.json":j({"type":"object"})}
    archives={"VCMI_Mods_Audit.zip":zipbytes(files),"VCMI_Mods_Additional.zip":zipbytes({}),"VCMI_Engine_Reference.zip":zipbytes(schemas)}
    hashes={n:hashlib.sha256(b).hexdigest() for n,b in archives.items()}
    row={"category":"official","repository":"vcmi-mods/test","mod_id":"test","requested_ref":"vcmi-1.8","commit":"b"*40,"source_root":".","archive_path":"test","files":2}
    alias={**row,"category":"additional","archive_path":None,"files":0,"alias_of":{"archive":"VCMI_Mods_Audit.zip","path":"test"}}
    meta={"VCMI_Mods_Manifest.json":j({"vcmi_version":"1.8","selection_policy":"text-and-assets-no-hd-v1","generated":"test","mods":[row,alias]}),
          "VCMI_Mods_Statistics.json":j({"errors":0,"official_packaged":1,"official_expected_entries":1}),
          "VCMI_Mods_Errors.json":j([]),"VCMI_Commit_History.json":j({"status":"COMPARED"}),
          "VCMI_Engine_SHA.txt":PIN.encode(),"VCMI_Engine_Manifest.json":j({"commit":PIN,"sha256":hashes["VCMI_Engine_Reference.zip"],"source":"https://github.com/vcmi/vcmi"}),
          "VCMI_Archive_Integrity.json":j([{"archive":n,"sha256":hashes[n],"files":len(zipfile.ZipFile(io.BytesIO(b)).namelist()),"bytes":len(b)} for n,b in archives.items()]),
          "VCMI_Asset_Index.json":j([{"category":"official","repository":row["repository"],"commit":row["commit"],"path":"Content/Sprites/icon.png"}])}
    path.write_bytes(zipbytes({**archives,**meta,**overrides}))

class StaticTests(unittest.TestCase):
    def test_json5(self):self.assertEqual(parse(b'// comment\n{a:1,}'),{"a":1})
    def test_duplicate(self):
        with self.assertRaises(ValueError):parse(b'{a:1,a:2}')
    def test_nonfinite(self):
        with self.assertRaises(ValueError):parse(b'{a:NaN}')
    def test_zero_mods(self):self.assertEqual(scan({},identity={})["status"],"FAIL")
    def test_registration(self):
        r=scan({"mod.json":j({**MOD,"creatures":["config/x"]})},identity={})
        self.assertEqual(r["status"],"FAIL")
        self.assertIn("REGISTERED_FILE",[f["code"] for f in r["findings"]])
    def test_case_insensitive_registration(self):
        r=scan({"mod.json":j({**MOD,"creatures":["config/x"]}),"content/Config/X.JSON":j({})},identity={})
        self.assertEqual(r["registered_files"],1)
    def test_submods(self):
        r=scan({"mod.json":j(MOD),"Mods/ex/mod.json":j({**MOD,"creatures":["config/u"]}),"Mods/ex/Content/config/u.json":j({})},identity={"mod_id":"test"})
        self.assertEqual(r["registered_files"],1)
    def test_localization(self):
        r=scan({"mod.json":j({**MOD,"polish":{"translations":["translation/pl"]}}),"Content/translation/pl.json":j({})},identity={})
        self.assertEqual(r["registered_files"],1)
    def test_actual_type_not_text(self):
        r=scan({"mod.json":j(MOD),"Content/x.json":j({"desc":"COMBAT_EVENT_TRIGGER","obj":{"type":"COMBAT_EVENT_TRIGGER"}})},identity={})
        self.assertEqual(sum(f["code"]=="DEPRECATED_BONUS" for f in r["findings"]),1)
    def test_binary_presence_from_index(self):
        r=scan({"mod.json":j(MOD),"Content/x.json":j({"icon":"icon.png"})},identity={},asset_paths={"Content/Sprites/icon.png"})
        self.assertEqual(r["checks"]["ASSET_PRESENCE"]["PASS"],1)
    def test_dependency_unknown(self):
        r=scan({"mod.json":j({**MOD,"depends":["other"]})},identity={})
        self.assertEqual(r["status"],"REVIEW")
    def test_not_runtime(self):
        r=scan({"mod.json":j(MOD)},identity={})
        self.assertEqual(r["checks"]["ENGINE_RUNTIME"],{"NOT_RUN":1})
    def test_schema_ref(self):
        schemas=Schemas({"mod.json":j({"$ref":"x.json"}),"x.json":j({"required":["author"]})})
        r=scan({"mod.json":j({})},identity={},schemas=schemas)
        self.assertEqual(r["status"],"FAIL")
    def test_fs_not_guessed(self):
        r=scan({"mod.json":j({**MOD,"filesystem":{},"creatures":["x"]})},identity={})
        self.assertEqual(r["status"],"FAIL") # empty filesystem does not define alternate mounts
    def test_split_definition_not_schema_failure(self):
        schemas=Schemas({"mod.json":j({}),"creature.json":j({"required":["attack"]})})
        r=scan({"mod.json":j({**MOD,"creatures":["config/a","config/b"]}),
                "Content/config/a.json":j({"unit":{"attack":1}}),
                "Content/config/b.json":j({"unit":{"name":"x"}})},identity={},schemas=schemas)
        self.assertEqual(r["checks"]["ENTITY_MERGE_REQUIRED"]["NOT_RUN"],1)
        self.assertEqual(r["status"],"STATIC_ONLY")
    def test_base_spell_not_raw_schema_failure(self):
        schemas=Schemas({"mod.json":j({}),"spell.json":j({"required":["power"]})})
        r=scan({"mod.json":j({**MOD,"spells":["config/a"]}),
                "Content/config/a.json":j({"spell":{"levels":{"base":{"power":1}}}})},identity={},schemas=schemas)
        self.assertEqual(r["checks"]["ENTITY_INHERIT_REQUIRED"]["NOT_RUN"],1)
    def test_translation_partial_review(self):
        r=scan({"mod.json":j({**MOD,"translations":["trans/en"],"polish":{"translations":["trans/pl"]}}),
                "Content/trans/en.json":j({"a":"A","b":"B"}),"Content/trans/pl.json":j({"a":"Ą"})},identity={})
        self.assertIn("TRANSLATION_COVERAGE",[f["code"] for f in r["findings"]])
        self.assertEqual(r["status"],"REVIEW")
    def test_traversal(self):
        with self.assertRaises(ValueError):checked_zip(zipfile.ZipFile(io.BytesIO(zipbytes({"../x":b"x"}))))
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"mod.json").write_bytes(j(MOD));out=p/"r.json";out.write_text("original")
            self.assertEqual(main(["scan",d,"--out",str(out)]),2);self.assertEqual(out.read_text(),"original")

class AuditTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.zip";fixture(p)
            with Audit(p,PIN) as a:
                self.assertEqual(a.select("test")["category"],"official")
                self.assertEqual(a.mod_files(a.select("test","additional")),a.mod_files(a.select("test")))
                self.assertIn("Content/Sprites/icon.png",a.assets(a.select("test")))
                self.assertIn("test",a.available_mods())
                self.assertEqual(len(a.integrity),3)
            out=Path(d)/"report.json"
            self.assertEqual(main(["scan","--audit",str(p),"--mod","test","--out",str(out)]),0)
            r=json.loads(out.read_text());self.assertEqual(r["status"],"REVIEW");self.assertEqual(r["identity"]["engine_sha"],PIN)
    def reject(self,overrides,sha=PIN):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"a.zip";fixture(p,**overrides)
            with self.assertRaises(ValueError):Audit(p,sha)
    def test_hash_failure(self):self.reject({"VCMI_Mods_Audit.zip":b"bad"})
    def test_wrong_pin(self):self.reject({},"c"*40)
    def test_incomplete(self):self.reject({"VCMI_Mods_Errors.json":j([{"error":"missing"}])})

if __name__=="__main__":unittest.main()
