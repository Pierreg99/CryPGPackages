import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import zipfile
import cpg_multi as cpg
class MultiCPGTests(unittest.TestCase):
    def test_signed_multiplatform_roundtrip(self):
        tool=os.environ.get("CPG_OPENSSL") or shutil.which("openssl")
        self.assertTrue(tool,"OpenSSL required")
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            key=root/"private.pem";pub=root/"public.pem"
            cpg.openssl(tool,"genpkey","-algorithm","ED25519","-out",key)
            cpg.openssl(tool,"pkey","-in",key,"-pubout","-out",pub)
            for name in ("portable","linux","windows"):
                (root/name).mkdir();(root/name/"demo.bin").write_bytes(name.encode())
            config=root/"config.json"
            config.write_text(json.dumps({"id":"crypg.demo","version":"1.0.0","variants":{target:{"source":source,"kind":"data","entry":None} for target,source in [("any-any","portable"),("linux-x86_64","linux"),("windows-x86_64","windows")]}}))
            unsigned=root/"demo.cpg.unsigned";final=root/"demo.cpg"
            cpg.pack(config,unsigned,tool,pub)
            m,raw,payload,_=cpg.read_package(unsigned,False)
            msg=root/"manifest";msg.write_bytes(raw);sig=root/"sig"
            cpg.openssl(tool,"pkeyutl","-sign","-inkey",key,"-rawin","-in",msg,"-out",sig)
            cpg.seal(unsigned,final,sig.read_bytes(),tool,pub)
            self.assertEqual(cpg.verified(final,tool,pub)[0],m)
            dest=root/"installed";receipt=cpg.install(final,dest,tool,pub)
            self.assertFalse(receipt["executed"])
            expected={"linux-x86_64":b"linux","windows-x86_64":b"windows"}.get(cpg.host(),b"portable")
            self.assertEqual((dest/"demo.bin").read_bytes(),expected)
            with self.assertRaises(FileExistsError):cpg.install(final,dest,tool,pub)
            bad=root/"bad.cpg";payload[next(iter(payload))]=b"tamper"
            cpg.write_package(bad,raw,payload,sig.read_bytes())
            with self.assertRaises(ValueError):cpg.verified(bad,tool,pub)
            forged=root/"forged.cpg";cpg.write_package(forged,raw,cpg.read_package(final,True)[2],b"\0"*64)
            with self.assertRaises(ValueError):cpg.verified(forged,tool,pub)
            with self.assertRaises(ValueError):cpg.verified(unsigned,tool,pub)
    def test_paths(self):
        for p in ("../escape","/absolute","a\\b","CON.txt","a/../b","x:stream","a."):
            with self.assertRaises(ValueError):cpg.portable(p)
if __name__=="__main__":unittest.main()
