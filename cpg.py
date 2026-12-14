"""CPG v1: bounded signed program container and non-executing user installer.
Only trust explicitly supplied public keys. No system installation, hooks or auto-run.
"""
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

MAX_FILE=64*1024*1024
MAX_TOTAL=128*1024*1024
MAX_MANIFEST=65536
MAX_FILES=256
TARGETS={"any","linux-x86_64","linux-arm64","windows-x86_64","windows-arm64","macos-x86_64","macos-arm64","android-arm64","android-x86_64","ios-arm64","web-wasm32"}
MANIFEST="manifest.json"
SIGNATURE="signature.ed25519"
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate JSON key")
        out[k]=v
    return out
def safe_path(name):
    if not isinstance(name,str) or len(name)>240:raise ValueError("path")
    parts=name.split("/")
    for p in parts:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}",p) or p.endswith(".") or p.split(".")[0].upper() in {"CON","PRN","AUX","NUL",*[f"COM{i}" for i in range(1,10)],*[f"LPT{i}" for i in range(1,10)]}:
            raise ValueError("unsafe path: "+name)
    return name
def valid_manifest(raw):
    if len(raw)>MAX_MANIFEST:raise ValueError("manifest limit")
    m=json.loads(raw,object_pairs_hook=unique)
    if canonical(m)!=raw or type(m) is not dict or set(m)!={"format","package","version","target","files"} or type(m["format"]) is not int or m["format"]!=1:raise ValueError("manifest schema")
    for field in ("package","version"):
        if not isinstance(m[field],str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}",m[field]):raise ValueError(field)
    if m["target"] not in TARGETS:raise ValueError("target")
    entries=m["files"]
    if not isinstance(entries,list) or not 1<=len(entries)<=MAX_FILES:raise ValueError("file count")
    seen=set();total=0
    for e in entries:
        if type(e) is not dict or set(e)!={"path","bytes","sha256","executable"}:raise ValueError("entry schema")
        name=safe_path(e["path"]);fold=name.lower()
        if fold in seen or any(fold.startswith(x+"/") or x.startswith(fold+"/") for x in seen):raise ValueError("path collision")
        seen.add(fold)
        if type(e["bytes"]) is not int or not 0<=e["bytes"]<=MAX_FILE or type(e["executable"]) is not bool or not isinstance(e["sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",e["sha256"]):raise ValueError("entry metadata")
        total+=e["bytes"]
    if total>MAX_TOTAL or [e["path"] for e in entries]!=sorted(e["path"] for e in entries):raise ValueError("total/order")
    return m
def read_bounded(p,limit):
    with pathlib.Path(p).open("rb") as f:b=f.read(limit+1)
    if len(b)>limit:raise ValueError("file limit")
    return b
def openssl_path(path):
    p=pathlib.Path(path)
    if not p.is_absolute() or not p.is_file():raise ValueError("absolute trusted OpenSSL executable required")
    return str(p.resolve())
def check_signature(raw,sig,key,openssl):
    if len(sig)!=64:raise ValueError("signature length")
    pub=read_bounded(key,4096)
    cmd=openssl_path(openssl)
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d);(p/"key").write_bytes(pub);(p/"manifest").write_bytes(raw);(p/"sig").write_bytes(sig)
        der=subprocess.run([cmd,"pkey","-pubin","-in",str(p/"key"),"-outform","DER"],capture_output=True,timeout=10)
        if der.returncode or len(der.stdout)!=44 or not der.stdout.startswith(bytes.fromhex("302a300506032b6570032100")):raise ValueError("Ed25519 public key required")
        result=subprocess.run([cmd,"pkeyutl","-verify","-pubin","-inkey",str(p/"key"),"-rawin","-in",str(p/"manifest"),"-sigfile",str(p/"sig")],capture_output=True,timeout=10)
        if result.returncode:raise ValueError("signature invalid")
def archive_members(z,signed):
    infos=z.infolist()
    if not 2<=len(infos)<=MAX_FILES+2:raise ValueError("archive count")
    names=set()
    for i in infos:
        if i.filename in names or i.is_dir() or i.flag_bits&1 or i.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError("archive member")
        if stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG):raise ValueError("nonregular archive member")
        names.add(i.filename)
        limit=MAX_MANIFEST if i.filename==MANIFEST else 64 if i.filename==SIGNATURE else MAX_FILE
        if not 0<=i.file_size<=limit:raise ValueError("member limit")
    if MANIFEST not in names or (SIGNATURE in names)!=signed:raise ValueError("signature state")
    raw=z.read(MANIFEST);m=valid_manifest(raw)
    expected={MANIFEST}|({"signature.ed25519"} if signed else set())|{"payload/"+e["path"] for e in m["files"]}
    if names!=expected:raise ValueError("unexpected archive members")
    for e in m["files"]:
        if z.getinfo("payload/"+e["path"]).file_size!=e["bytes"]:raise ValueError("size mismatch")
    return raw,m
def payload(z,e,dest=None):
    h=hashlib.sha256();n=0
    with z.open("payload/"+e["path"]) as source:
        while True:
            b=source.read(65536)
            if not b:break
            n+=len(b)
            if n>e["bytes"]:raise ValueError("payload size")
            h.update(b)
            if dest is not None:dest.write(b)
    if n!=e["bytes"] or h.hexdigest()!=e["sha256"]:raise ValueError("payload hash mismatch")
def open_archive(path):
    if pathlib.Path(path).stat().st_size>MAX_TOTAL+MAX_MANIFEST+1024*1024:raise ValueError("archive size limit")
    return zipfile.ZipFile(path)
def write_member(z,name,data):
    i=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16
    z.writestr(i,data,compress_type=zipfile.ZIP_DEFLATED)
def pack(source,out,package,version,target,executables=()):
    root=pathlib.Path(source).resolve(strict=True)
    if not root.is_dir():raise ValueError("source directory")
    entries=[];blobs={};total=0
    for p in sorted(root.rglob("*")):
        if p.is_symlink():raise ValueError("source symlink")
        if p.is_dir():continue
        if not p.is_file():raise ValueError("source not regular")
        name=safe_path(p.relative_to(root).as_posix());b=read_bounded(p,MAX_FILE)
        total+=len(b)
        if len(entries)>=MAX_FILES or total>MAX_TOTAL:raise ValueError("package limit")
        entries.append({"path":name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"executable":name in executables});blobs[name]=b
    entries.sort(key=lambda e:e["path"])
    if not set(executables)<=set(blobs):raise ValueError("unknown executable")
    raw=canonical({"format":1,"package":package,"version":version,"target":target,"files":entries})
    valid_manifest(raw)
    with zipfile.ZipFile(out,"x") as z:
        write_member(z,MANIFEST,raw)
        for e in entries:write_member(z,"payload/"+e["path"],blobs[e["path"]])
def manifest(source,out):
    with open_archive(source) as z:
        raw,m=archive_members(z,False)
        for e in m["files"]:payload(z,e)
    with pathlib.Path(out).open("xb") as f:f.write(raw)
def seal(source,signature,key,openssl,out):
    sig=read_bounded(signature,64)
    with open_archive(source) as z:
        raw,m=archive_members(z,False);check_signature(raw,sig,key,openssl)
        for e in m["files"]:payload(z,e)
        with zipfile.ZipFile(out,"x") as dest:
            write_member(dest,MANIFEST,raw);write_member(dest,SIGNATURE,sig)
            for e in m["files"]:write_member(dest,"payload/"+e["path"],z.read("payload/"+e["path"]))
def verify(source,key,openssl):
    with open_archive(source) as z:
        raw,m=archive_members(z,True);check_signature(raw,z.read(SIGNATURE),key,openssl)
        for e in m["files"]:payload(z,e)
    return m
def host_target():
    os_name={"Linux":"linux","Windows":"windows","Darwin":"macos"}.get(platform.system())
    arch={"x86_64":"x86_64","amd64":"x86_64","aarch64":"arm64","arm64":"arm64"}.get(platform.machine().lower())
    if not os_name or not arch:raise ValueError("unsupported installer host")
    return os_name+"-"+arch
def install(source,key,openssl,destination):
    # The caller owns a trusted parent directory. No elevated/system path install.
    dest=pathlib.Path(destination)
    parent=dest.parent.resolve(strict=True)
    dest=parent/dest.name
    with open_archive(source) as z:
        raw,m=archive_members(z,True);check_signature(raw,z.read(SIGNATURE),key,openssl)
        if m["target"] not in ("any",host_target()):raise ValueError("wrong host target")
        for e in m["files"]:payload(z,e)
        dest.mkdir(mode=0o700,exist_ok=False)
        try:
            for e in m["files"]:
                p=dest/e["path"];p.parent.mkdir(parents=True,exist_ok=True)
                with p.open("xb") as f:payload(z,e,f)
                if os.name!="nt":p.chmod(0o700 if e["executable"] else 0o600)
        except BaseException:
            shutil.rmtree(dest);raise
    return m
def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="cmd",required=True)
    a=s.add_parser("pack");a.add_argument("source");a.add_argument("out");a.add_argument("--package",required=True);a.add_argument("--version",required=True);a.add_argument("--target",choices=sorted(TARGETS),required=True);a.add_argument("--executable",action="append",default=[])
    a=s.add_parser("manifest");a.add_argument("source");a.add_argument("out")
    for name in ("seal","verify","install"):
        a=s.add_parser(name);a.add_argument("source");a.add_argument("--public-key",required=True);a.add_argument("--openssl",required=True)
        if name=="seal":a.add_argument("--signature",required=True);a.add_argument("out")
        if name=="install":a.add_argument("destination")
    a=p.parse_args()
    if a.cmd=="pack":pack(a.source,a.out,a.package,a.version,a.target,a.executable)
    elif a.cmd=="manifest":manifest(a.source,a.out)
    elif a.cmd=="seal":seal(a.source,a.signature,a.public_key,a.openssl,a.out)
    elif a.cmd=="verify":print(json.dumps(verify(a.source,a.public_key,a.openssl)))
    else:print(json.dumps(install(a.source,a.public_key,a.openssl,a.destination)))
if __name__=="__main__":main()
