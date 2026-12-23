import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from qa_runner.__main__ import main
from qa_runner.saves import attach, probe


def snapshot(key="elf", path="units", scope=""):
    files = {"mod.json": b"{}"}
    files[scope+"mod.json"] = json.dumps({"creatures":[path]}).encode()
    files[scope+"Content/"+path+".json"] = json.dumps({key:{}}).encode()
    return files


def check(old, new):
    report = dict(status="STATIC_ONLY", findings=[], checks={})
    attach(report, old, new, "town")
    return report["save_compatibility"]


class Migration(unittest.TestCase):
    def test_move(self):
        self.assertEqual(check(snapshot(), snapshot(path="new"))["status"], "NO_STATIC_SIGNAL")

    def test_scope(self):
        self.assertIn("SAVE_SCOPE", check(snapshot(), snapshot(scope="Mods/Modern/"))["counts"])

    def test_rename(self):
        self.assertIn("SAVE_ID_REMOVED", check(snapshot(), snapshot("archer"))["counts"])

    def test_broken(self):
        self.assertEqual(check(snapshot(), {"mod.json":b"{"})["status"], "INCOMPLETE")

    def test_nested(self):
        old = {"mod.json":b'{factions:["f"],objects:["o"]}',
               "Content/f.json":b'{town:{town:{buildings:{hall:{id:5}}}}}',
               "Content/o.json":b'{bank:{types:{crypt:{}}}}'}
        new = dict(old)
        new["Content/f.json"] = old["Content/f.json"].replace(b"5", b"6")
        new["Content/o.json"] = b'{bank:{}}'
        self.assertEqual(check(old, new)["counts"]["SAVE_ID_REMOVED"], 2)

    def test_lua_and_submod(self):
        old = {**snapshot(), "Mods/A/mod.json":b"{}", "Content/a.lua":b"old"}
        self.assertEqual(check(old, snapshot())["counts"], {"SAVE_LUA_REVIEW":1,"SAVE_SUBMOD_REMOVED":1})

    def test_zip_strict(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, files in [("old",snapshot()),("new",snapshot("changed"))]:
                with zipfile.ZipFile(root/name, "w") as archive:
                    for path, data in files.items():
                        archive.writestr(path, data)
            args = ["scan",str(root/"new"),"--save-from",str(root/"old"),"--out",str(root/"result")]
            self.assertEqual(main(args+["--strict-saves"]), 1)
            self.assertEqual(json.loads((root/"result").read_text())["save_compatibility"]["runtime"], "NOT_RUN")

    @unittest.skipUnless(os.name=="posix", "shell fixture")
    def test_probe(self):
        with tempfile.TemporaryDirectory() as d:
            driver, save = Path(d)/"adapter", Path(d)/"old"
            save.write_bytes(b"fixture")
            for cmd, outcome in [('echo PASS', 'FAIL'), ('echo PASS SAVE_LOADED $(sha256sum "$1" | cut -d" " -f1)', 'PASS')]:
                driver.write_text("#!/bin/sh\n"+cmd+'\nrm "$1"\n')
                driver.chmod(0o700)
                r = dict(save_compatibility={}, checks={}, findings=[], finding_counts={})
                probe(r,driver,save,5)
                self.assertEqual(r["save_compatibility"]["runtime"], outcome)
                self.assertEqual(save.read_bytes(), b"fixture")
