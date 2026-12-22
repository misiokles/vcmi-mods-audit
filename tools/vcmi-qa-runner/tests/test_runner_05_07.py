import os,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qa_runner.__main__ import main,default_mods_root
from qa_runner.cache import cached_scan,compare,content_hash,key_for
from qa_runner.headless import validated_cases,evaluate,MAP_PASS,BATTLE_PASS,execute
from test_runner import MOD,j

CASE={"id":"basic","seed":42,"mode":"battle","attack":"core:archer","defend":"core:pikeman","attack_count":5,"defend_count":10}
GOOD="SEED 42 templates 1\n"+MAP_PASS+"\nAI_SUMMARY actions 5 results 1 applied 1 rounds 2 ms 22\n"+BATTLE_PASS+"\n"
class RuntimeTests(unittest.TestCase):
    def test_pass_requires_actual_markers(self):self.assertEqual(evaluate(CASE,0,GOOD)["status"],"PASS")
    def test_exit_zero_is_not_pass(self):self.assertEqual(evaluate(CASE,0,"PASS build")["status"],"FAIL")
    def test_nonzero_not_pass(self):self.assertEqual(evaluate(CASE,1,GOOD)["status"],"FAIL")
    def test_wrong_seed(self):self.assertEqual(evaluate(CASE,0,GOOD.replace("42","43"))["status"],"FAIL")
    def test_multiple_summaries(self):self.assertEqual(evaluate(CASE,0,GOOD+GOOD)["status"],"FAIL")
    def test_unapplied(self):self.assertEqual(evaluate(CASE,0,GOOD.replace("applied 1","applied 0"))["status"],"FAIL")
    def test_explicit_error_invalidates(self):self.assertEqual(evaluate(CASE,0,GOOD+"FAIL unexpected\n")["status"],"FAIL")
    def test_rank_requires_markers(self):
        self.assertEqual(evaluate({**CASE,"rank":3},0,GOOD)["status"],"FAIL")
        self.assertEqual(evaluate({**CASE,"rank":3},0,GOOD+"RANK 3\nPASS requested rank\n"*2)["status"],"PASS")
    def test_map_not_battle(self):
        case={"id":"m","mode":"map","seed":42}
        self.assertEqual(evaluate(case,0,"SEED 42 templates 1\n"+MAP_PASS)["status"],"PASS")
        self.assertEqual(evaluate(case,0,GOOD)["status"],"FAIL")
    def test_invalid_scenario(self):
        for case in ({**CASE,"attack_count":0},{**CASE,"attack":"--bad"},{**CASE,"evil":"cmd"},{**CASE,"seed":True}):
            with self.assertRaises(ValueError):validated_cases([case])
        with self.assertRaises(ValueError):validated_cases([CASE,CASE])
    def test_pin_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"restored";root.mkdir();(root.parent/"STATUS_BUILD.json").write_text(json.dumps({"source_commit":"a"*40}))
            with self.assertRaisesRegex(ValueError,"pin mismatch"):execute(root,"b"*40,[CASE])

class CacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name)
        self.mod=self.p/"mods"/"test";self.mod.mkdir(parents=True)
        (self.mod/"mod.json").write_bytes(j({**MOD,"creatures":["config/u"]}))
        (self.mod/"Content/config").mkdir(parents=True)
        (self.mod/"Content/config/u.json").write_bytes(b"{}")
        self.cache=self.p/"cache"
    def tearDown(self):self.tmp.cleanup()
    def scan(self,name,*args):
        out=self.p/(name+".json")
        rc=main(["scan",str(self.mod),"--cache-dir",str(self.cache),"--out",str(out),*args]);return rc,json.loads(out.read_text())
    def test_hit_change_and_regression(self):
        _,a=self.scan("a");_,b=self.scan("b")
        self.assertEqual((a["cache"]["status"],b["cache"]["status"]),("MISS","HIT"))
        self.assertEqual(a["findings"],b["findings"])
        (self.mod/"Content/config/u.json").write_bytes(b"{invalid")
        rc,c=self.scan("c","--baseline",str(self.p/"b.json"))
        self.assertEqual(rc,1);self.assertEqual(c["cache"]["status"],"MISS")
        self.assertEqual(c["regression"]["status"],"COMPARED")
        self.assertTrue(any(f["code"]=="JSON5" for f in c["regression"]["new"]))
    def test_pin_enabled_and_asset_inventory(self):
        _,a=self.scan("a","--engine-sha","a"*40);_,b=self.scan("b","--engine-sha","b"*40)
        self.assertNotEqual(a["cache"]["key"],b["cache"]["key"])
        _,c=self.scan("c","--engine-sha","b"*40,"--enabled","foo")
        self.assertEqual(c["cache"]["status"],"MISS")
        (self.mod/"icon.png").write_bytes(b"x")
        _,d=self.scan("d","--engine-sha","b"*40,"--enabled","foo")
        self.assertEqual(d["cache"]["status"],"MISS")
    def test_corruption_recomputes(self):
        _,a=self.scan("a");(self.cache/(a["cache"]["key"]+".json")).write_text("bad")
        _,b=self.scan("b");self.assertEqual(b["cache"]["status"],"MISS")
    def test_compare_diff_context(self):
        _,a=self.scan("a");_,b=self.scan("b","--engine-sha","a"*40,"--baseline",str(self.p/"a.json"))
        self.assertEqual(b["regression"]["status"],"INCOMPARABLE")
    def test_installed_incremental(self):
        other=self.mod.parent/"other";other.mkdir();(other/"mod.json").write_bytes(j(MOD))
        def batch(name):
            out=self.p/(name+".json")
            rc=main(["scan-installed","--mods-root",str(self.mod.parent),"--cache-dir",str(self.cache),"--out",str(out)])
            return rc,json.loads(out.read_text())
        self.assertEqual(batch("batch1")[1]["cache"],{"MISS":2})
        self.assertEqual(batch("batch2")[1]["cache"],{"HIT":2})
        (self.mod/"Content/config/u.json").write_bytes(b"{broken")
        rc,r=batch("batch3");self.assertEqual(rc,1);self.assertEqual(r["cache"],{"HIT":1,"MISS":1})
    def test_installed_dependencies(self):
        other=self.mod.parent/"other";other.mkdir();(other/"mod.json").write_bytes(j(MOD))
        (self.mod/"mod.json").write_bytes(j({**MOD,"depends":["other"]}))
        out=self.p/"batch.json"
        rc=main(["scan-installed","--mods-root",str(self.mod.parent),"--out",str(out)])
        self.assertEqual(rc,0)
        data=json.loads(out.read_text());self.assertEqual(data["summary"],{"STATIC_ONLY":2})
        report=next(r for r in data["reports"] if r["identity"]["mod_id"]=="test")
        self.assertEqual(report["checks"]["DEPENDENCY_INVENTORY"]["PASS"],1)
    def test_windows_default_path(self):
        with patch.dict(os.environ,{"LOCALAPPDATA":str(self.p)},clear=True):
            self.assertEqual(default_mods_root(),self.p/"vcmi"/"Mods")
    def test_no_writes_inside_mod(self):
        target=self.mod/"r.json"
        self.assertEqual(main(["scan",str(self.mod),"--out",str(target)]),2);self.assertFalse(target.exists())
    def test_blocked_not_cached(self):
        def work():return {"findings":[{"severity":"blocked"}]}
        a=cached_scan(self.cache,"a"*64,work);b=cached_scan(self.cache,"a"*64,work)
        self.assertEqual(a["cache"]["status"],"MISS");self.assertEqual(b["cache"]["status"],"MISS")

if __name__=="__main__":unittest.main()
