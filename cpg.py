"""CPG v1: bounded signed program container and user-directory installer."""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

MAX_TOTAL=64*1024*1024
MAX_FILE=32*1024*1024
MAX_FILES=2048
MANIFEST="manifest.json"
SIGNATURE="signature.ed25519"
TARGETS={"windows-x86_64","windows-arm64","linux-x86_64","linux-arm64","macos-x86_64","macos-arm64","android-arm64","ios-arm64","wasm-any","any-any"}
RESERVED={"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}
def fail(message):raise ValueError(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def strict(raw):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out:fail("duplicate JSON key")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:fail("invalid number"))
def portable(name):
    if not isinstance(name,str) or not 1<=len(name)<=240:fail("path length")
    parts=name.split("/")
    for p in parts:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}",p) or p.endswith(".") or p.split(".")[0].upper() in RESERVED:fail("nonportable path: "+name)
    return name
def openssl(tool,*args):
    exe=pathlib.Path(tool)
    if not exe.is_absolute() or not exe.is_file():fail("explicit trusted OpenSSL executable required")
    r=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=10)
    if r.returncode:fail("OpenSSL operation failed")
    return r.stdout
def key_der(tool,key):
    der=openssl(tool,"pkey","-pubin","-in",key,"-outform","DER")
    if len(der)!=44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):fail("Ed25519 public key required")
    return der
def key_id(tool,key):return sha(key_der(tool,key))
def verify_signature(raw,sig,tool,key):
    if len(sig)!=64:fail("signature length")
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d);(p/"m").write_bytes(raw);(p/"s").write_bytes(sig)
        openssl(tool,"pkeyutl","-verify","-pubin","-inkey",key,"-rawin","-in",p/"m","-sigfile",p/"s")
def validate(m):
    if not isinstance(m,dict) or set(m)!={"format","id","version","key_id","variants"} or m["format"]!="CPG-1":fail("manifest schema")
    if not isinstance(m["id"],str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,95}",m["id"]):fail("package id")
    if not isinstance(m["version"],str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?",m["version"]):fail("version")
    if not isinstance(m["key_id"],str) or not re.fullmatch(r"[a-f0-9]{64}",m["key_id"]):fail("key id")
    variants=m["variants"]
    if not isinstance(variants,dict) or not 1<=len(variants)<=len(TARGETS):fail("variants")
    expected={};total=0
    for target,v in variants.items():
        if target not in TARGETS or not isinstance(v,dict) or set(v)!={"kind","entry","files"} or v["kind"] not in ("program","library","wasm","data","native-package"):fail("variant")
        if not isinstance(v["files"],list) or not v["files"]:fail("files")
        names=set(); folded=set()
        for item in v["files"]:
            if not isinstance(item,dict) or set(item)!={"path","bytes","sha256"}:fail("file schema")
            name=portable(item["path"])
            if name.casefold() in folded:fail("path collision")
            folded.add(name.casefold());names.add(name)
            n=item["bytes"]
            if type(n) is not int or not 0<=n<=MAX_FILE or not isinstance(item["sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",item["sha256"]):fail("file metadata")
            expected[f"payload/{target}/{name}"]=item;total+=n
        for name in folded:
            if any("/".join(name.split("/")[:i]) in folded for i in range(1,len(name.split("/")))):fail("file/directory collision")
        if v["entry"] is not None and (not isinstance(v["entry"],str) or v["entry"] not in names):fail("entrypoint")
        if v["kind"] in ("program","wasm","native-package") and v["entry"] is None:fail("entrypoint required")
    if len(expected)>MAX_FILES or total>MAX_TOTAL:fail("package capacity")
    return expected
def read_package(path,signed):
    if pathlib.Path(path).stat().st_size>MAX_TOTAL+4*1024*1024:fail("archive size")
    with zipfile.ZipFile(path) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        if len(infos)>MAX_FILES+2 or len(set(names))!=len(names):fail("archive members")
        for i in infos:
            if i.is_dir() or i.compress_type!=zipfile.ZIP_STORED or i.flag_bits&1 or stat.S_ISLNK(i.external_attr>>16):fail("unsupported ZIP member")
        if MANIFEST not in names or z.getinfo(MANIFEST).file_size>1024*1024:fail("manifest")
        raw=z.read(MANIFEST);m=strict(raw)
        if canonical(m)!=raw:fail("noncanonical manifest")
        expected=validate(m)
        wanted=set(expected)|{MANIFEST}|({SIGNATURE} if signed else set())
        if set(names)!=wanted:fail("unexpected archive members")
        if signed and z.getinfo(SIGNATURE).file_size!=64:fail("signature length")
        payload={}
        for name,item in expected.items():
            if z.getinfo(name).file_size!=item["bytes"]:fail("file size")
            data=z.read(name)
            if sha(data)!=item["sha256"]:fail("file digest")
            payload[name]=data
        return m,raw,payload,z.read(SIGNATURE) if signed else None
def write_package(out,raw,payload,sig=None):
    out=pathlib.Path(out)
    with out.open("xb") as stream:
        try:
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as z:
                for name,data in sorted({MANIFEST:raw,**payload,**({SIGNATURE:sig} if sig is not None else {})}.items()):
                    info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
                    z.writestr(info,data)
        except BaseException:
            stream.close();out.unlink(missing_ok=True);raise
def pack(config,out,tool,key):
    config=pathlib.Path(config).resolve(strict=True)
    spec=strict(config.read_bytes())
    if set(spec)!={"id","version","variants"}:fail("build config")
    m={"format":"CPG-1","id":spec["id"],"version":spec["version"],"key_id":key_id(tool,key),"variants":{}}
    payload={};total=0
    for target,v in spec["variants"].items():
        if target not in TARGETS or set(v)!={"source","kind","entry"}:fail("build variant")
        source=config.parent/v["source"]
        if source.is_symlink():fail("source symlink")
        source=source.resolve(strict=True);source.relative_to(config.parent)
        if not source.is_dir():fail("source directory")
        files=[]
        for p in sorted(source.rglob("*")):
            if p.is_symlink():fail("payload symlink")
            if p.is_dir():continue
            if not p.is_file():fail("payload type")
            name=portable(p.relative_to(source).as_posix())
            with p.open("rb") as stream:data=stream.read(MAX_FILE+1)
            total+=len(data)
            if len(data)>MAX_FILE or total>MAX_TOTAL or len(payload)>=MAX_FILES:fail("package capacity")
            files.append({"path":name,"bytes":len(data),"sha256":sha(data)})
            payload[f"payload/{target}/{name}"]=data
        m["variants"][target]={"kind":v["kind"],"entry":v["entry"],"files":files}
    validate(m);write_package(out,canonical(m),payload)
def seal(unsigned,out,sig,tool,key):
    m,raw,payload,_=read_package(unsigned,False)
    if m["key_id"]!=key_id(tool,key):fail("wrong publisher key")
    verify_signature(raw,sig,tool,key)
    write_package(out,raw,payload,sig)
def verified(path,tool,key):
    m,raw,payload,sig=read_package(path,True)
    if m["key_id"]!=key_id(tool,key):fail("wrong publisher key")
    verify_signature(raw,sig,tool,key)
    return m,payload
def host():
    osname={"Windows":"windows","Linux":"linux","Darwin":"macos"}.get(platform.system())
    arch={"amd64":"x86_64","x86_64":"x86_64","aarch64":"arm64","arm64":"arm64"}.get(platform.machine().lower())
    if not osname or not arch:fail("unsupported installation host")
    return osname+"-"+arch
def install(path,destination,tool,key):
    m,payload=verified(path,tool,key)
    target=host()
    if target not in m["variants"]:target="any-any"
    if target not in m["variants"]:fail("no compatible host variant")
    v=m["variants"][target]
    if v["kind"]=="native-package":fail("use authorized native OS installer separately")
    dest=pathlib.Path(destination)
    if not dest.is_absolute():fail("absolute destination required")
    dest.parent.resolve(strict=True)
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        for item in v["files"]:
            p=dest/item["path"];p.parent.mkdir(parents=True,exist_ok=True)
            with p.open("xb") as stream:stream.write(payload[f"payload/{target}/{item['path']}"])
            if os.name!="nt" and v["kind"]=="program" and item["path"]==v["entry"]:p.chmod(0o700)
    except BaseException:
        shutil.rmtree(dest);raise
    return {"id":m["id"],"version":m["version"],"target":target,"destination":str(dest),"entry":v["entry"],"executed":False}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl",required=True);parser.add_argument("--public-key",required=True)
    sub=parser.add_subparsers(dest="command",required=True)
    p=sub.add_parser("pack");p.add_argument("config");p.add_argument("out")
    p=sub.add_parser("verify");p.add_argument("package")
    p=sub.add_parser("install");p.add_argument("package");p.add_argument("destination")
    a=parser.parse_args()
    if a.command=="pack":pack(a.config,a.out,a.openssl,a.public_key);print("Unsigned package prepared")
    elif a.command=="verify":print(json.dumps(verified(a.package,a.openssl,a.public_key)[0],indent=2))
    else:print(json.dumps(install(a.package,a.destination,a.openssl,a.public_key),indent=2))
if __name__=="__main__":main()
