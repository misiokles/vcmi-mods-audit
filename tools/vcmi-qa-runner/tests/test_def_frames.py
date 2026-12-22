import struct, unittest
from qa_runner.def_frames import groups
from qa_runner.static import scan

def fixture(frame):
    b=bytearray(784); struct.pack_into('<I',b,12,3)
    for g in (14,15,16):
        b+=struct.pack('<IIII',g,6,0,0)+bytes(78)+struct.pack('<6I',1200,1200,1200,1200,1200,1200)
    b+=bytes(1232-len(b))
    import json
    return {'mod.json':b'{"creatures":["config/c.json"]}', 'Content/config/c.json':json.dumps({'c':{'graphics':{'animation':'c','missile':{'attackClimaxFrame':frame}}}}).encode(),'Content/Sprites/c.def':bytes(b)}
class TestClimax(unittest.TestCase):
    def test_bad(self): self.assertEqual(scan(fixture(8),identity={})['checks']['RANGED_CLIMAX_FRAME']['FAIL'],3)
    def test_good(self): self.assertEqual(scan(fixture(6),identity={})['checks']['RANGED_CLIMAX_FRAME']['PASS'],3)
    def test_missing(self):
        f=fixture(6); f['Content/Sprites/c.def']=None
        self.assertEqual(scan(f,identity={})['checks']['RANGED_CLIMAX_FRAME']['NOT_RUN'],1)
    def test_truncated(self):
        with self.assertRaises(ValueError): groups(b'')
