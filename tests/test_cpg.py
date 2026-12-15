import pathlib
import shutil
import subprocess
import tempfile
import unittest
import zipfile
import cpg
class CPG(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);src=root/"src";src.mkdir();(src/"program.crypg").write_bytes(b"example");(src/"app.bin").write_bytes(b"compiled fixture")
            unsigned=root/"a.unsigned";manifest=root/"manifest";signed=root/"a.cpg";priv=root/"key";pub=root/"pub";sig=root/"sig"
            openssl=shutil.which("openssl")
            self.assertIsNotNone(openssl,"OpenSSL prerequisite required")
            cpg.pack(src,unsigned,"demo","1.0",cpg.host_target(),["app.bin"])
            cpg.manifest(unsigned,manifest)
            subprocess.run([openssl,"genpkey","-algorithm","ED25519","-out",str(priv)],check=True)
            subprocess.run([openssl,"pkey","-in",str(priv),"-pubout","-out",str(pub)],check=True)
            subprocess.run([openssl,"pkeyutl","-sign","-inkey",str(priv),"-rawin","-in",str(manifest),"-out",str(sig)],check=True)
            cpg.seal(unsigned,sig,pub,openssl,signed)
            self.assertEqual(cpg.verify(signed,pub,openssl)["package"],"demo")
            dest=root/"installed";cpg.install(signed,pub,openssl,dest)
            self.assertEqual((dest/"app.bin").read_bytes(),b"compiled fixture")
            with self.assertRaises(FileExistsError):cpg.install(signed,pub,openssl,dest)
            with self.assertRaises(ValueError):cpg.verify(unsigned,pub,openssl)
            bad=root/"bad.cpg"
            with zipfile.ZipFile(signed) as z,zipfile.ZipFile(bad,"x") as out:
                for n in z.namelist():cpg.write_member(out,n,b"X"*len(z.read(n)) if n=="payload/app.bin" else z.read(n))
            with self.assertRaises(ValueError):cpg.install(bad,pub,openssl,root/"bad-install")
            self.assertFalse((root/"bad-install").exists())
            wrong=root/"wrong";wrongpub=root/"wrongpub"
            subprocess.run([openssl,"genpkey","-algorithm","ED25519","-out",str(wrong)],check=True)
            subprocess.run([openssl,"pkey","-in",str(wrong),"-pubout","-out",str(wrongpub)],check=True)
            with self.assertRaises(ValueError):cpg.verify(signed,wrongpub,openssl)
    def test_paths(self):
        for name in ("../escape","a/../x","/root","C:/file","a\\b","CON.txt","a.","a//b"):
            with self.assertRaises(ValueError):cpg.safe_path(name)
        self.assertEqual(cpg.safe_path("bin/app.exe"),"bin/app.exe")
        with self.assertRaises(ValueError):cpg.valid_manifest(b'{"format":1,"format":1}')
if __name__=="__main__":unittest.main()
