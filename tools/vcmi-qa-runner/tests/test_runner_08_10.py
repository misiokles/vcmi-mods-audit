import copy,json,tempfile,unittest
from datetime import datetime,timezone
from pathlib import Path
from qa_runner.__main__ import main
from qa_runner.inputs import Audit
from qa_runner.matrix import choose
from qa_runner.html_report import render
from ci.verify_run import select,REPO,WORKFLOW
from test_runner import fixture,PIN

class MatrixTests(unittest.TestCase):
    def test_select_and_one_pass_asset_index(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"audit.zip";fixture(p)
            with Audit(p) as a:
                rows,err=choose(a,[{"mod":"test"},{"mod":"missing"}])
                self.assertEqual(len(rows),1);self.assertEqual(len(err),1)
                self.assertEqual(a.assets_many(rows),[{"Content/Sprites/icon.png"}])
                with self.assertRaises(ValueError):choose(a,[{"mod":"test"},{"mod":"test"}])
    def test_matrix_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"audit.zip";fixture(p)
            out=Path(d)/"matrix.json"
            rc=main(["audit-matrix","--audit",str(p),"--all-official","--out",str(out)])
            r=json.loads(out.read_text());self.assertEqual(rc,0)
            self.assertEqual(r["summary"],{"REVIEW":1})
            self.assertEqual(r["engine_sha"],PIN)
            h=Path(d)/"report.html";self.assertEqual(main(["html",str(out),"--out",str(h)]),0)
            self.assertIn("Static QA",h.read_text())
    def test_invalid_selector(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"audit.zip";fixture(p)
            with Audit(p) as a:
                with self.assertRaises(ValueError):choose(a,[{"mod":"test","script":"bad"}])
    def test_missing_selector_reports_error(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"audit.zip";fixture(p)
            m=Path(d)/"m.json";m.write_text('[{"mod":"missing"}]')
            out=Path(d)/"report.json"
            self.assertEqual(main(["audit-matrix","--audit",str(p),"--matrix",str(m),"--out",str(out)]),2)
            self.assertEqual(json.loads(out.read_text())["status"],"ERROR")

class HtmlTests(unittest.TestCase):
    def test_injection_escaped(self):
        r={"status":"REVIEW","identity":{"mod_id":"<script>alert(1)</script>","engine_sha":"a"*40},"findings":[{"message":"<img src=x onerror=alert(1)>"}]}
        h=render([r]);self.assertNotIn("<script>",h);self.assertNotIn("<img",h);self.assertIn("&lt;script&gt;",h)
        self.assertIn("Content-Security-Policy",h)
    def test_mixed_pin_warning(self):
        r={"status":"STATIC_ONLY","identity":{"engine_sha":"a"*40},"findings":[]}
        s={"status":"PASS","identity":{"engine_sha":"b"*40},"results":[]}
        h=render([r,s]);self.assertIn("Different engine pins",h);self.assertIn("Runtime smoke",h)
    def test_same_pin_no_warning(self):
        r={"status":"STATIC_ONLY","identity":{"engine_sha":"a"*40},"findings":[]}
        h=render([r]);self.assertNotIn("Different engine pins",h)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"r.json";p.write_text('{"status":"STATIC_ONLY","findings":[]}')
            out=Path(d)/"report.html";out.write_text("original")
            self.assertEqual(main(["html",str(p),"--out",str(out)]),2);self.assertEqual(out.read_text(),"original")

class CiTests(unittest.TestCase):
    def setUp(self):
        self.run={"id":123,"head_branch":"main","path":WORKFLOW,"name":"VCMI Mods Audit - Full","conclusion":"success","status":"completed","repository":{"full_name":REPO},"head_repository":{"full_name":REPO}}
        self.jobs={"total_count":2,"jobs":[{"name":"build-audit","conclusion":"success"},{"name":"Engine pin "+PIN,"conclusion":"success"}]}
        self.arts={"total_count":1,"artifacts":[{"id":456,"name":"VCMI-Mods-Audit-Full","expired":False,"workflow_run":{"id":123},"expires_at":"2030-01-01T00:00:00Z","digest":"sha256:"+"b"*64}]}
        self.now=datetime(2026,12,22,tzinfo=timezone.utc)
    def select(self):return select(self.run,self.jobs,self.arts,"123",self.now)
    def test_valid(self):self.assertEqual(self.select(),{"skip":"false","pin":PIN,"artifact_id":"456","digest":"b"*64})
    def test_wrong_branch(self):
        self.run["head_branch"]="dev"
        with self.assertRaises(ValueError):self.select()
    def test_wrong_repo(self):
        self.run["head_repository"]["full_name"]="other/repo"
        with self.assertRaises(ValueError):self.select()
    def test_wrong_pin(self):
        self.jobs["jobs"][1]["conclusion"]="failure"
        with self.assertRaises(ValueError):self.select()
    def test_wrong_artifact_run(self):
        self.arts["artifacts"][0]["workflow_run"]["id"]=987
        with self.assertRaises(ValueError):self.select()
    def test_expired(self):
        self.arts["artifacts"][0]["expires_at"]="2020-01-01T00:00:00Z"
        with self.assertRaises(ValueError):self.select()
    def test_truncated(self):
        self.jobs["total_count"]=3
        with self.assertRaises(ValueError):self.select()
    def test_preflight(self):
        self.jobs["jobs"]=[{"name":"build-audit","conclusion":"skipped"},{"name":"preflight-only","conclusion":"success"}]
        self.assertEqual(self.select(),{"skip":"true"})

if __name__=="__main__":unittest.main()
