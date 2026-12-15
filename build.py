from pathlib import Path
import io,tarfile
import argparse,ipaddress,subprocess,tempfile,shutil
source=Path(__file__).resolve().parent
cli=argparse.ArgumentParser()
cli.add_argument('--portal',required=True,type=ipaddress.IPv4Address)
cli.add_argument('--lan',required=True,type=ipaddress.IPv4Network)
args=cli.parse_args()
if args.lan.prefixlen!=24:cli.error('LAN must be /24')
parts=str(args.lan.network_address).split('.')[:3]
workspace=tempfile.TemporaryDirectory(dir=source)
base=Path(workspace.name)
shutil.copytree(source/'root',base/'root')
(base/'portal').mkdir()
for name in ['runner.cjs','bundle.cjs']:
    shutil.copyfile(source/'portal'/name,base/'portal'/name)
for f in list((base/'root').rglob('*'))+[base/'portal'/'runner.cjs']:
    if not f.is_file():continue
    text=f.read_text(encoding='utf8').replace('192.0.2.1',str(args.portal))
    text=text.replace('198%.51%.100%.','%.'.join(parts)+'%.')
    text=text.replace('$1==198 && $2==51 && $3==100',' && '.join('$%d==%s'%(i+1,n) for i,n in enumerate(parts)))
    f.write_bytes(text.encode())
import os
env=dict(os.environ,NODE_PATH=str(source/'portal'/'node_modules'))
subprocess.run(['node',str(base/'portal'/'bundle.cjs')],env=env,check=True)
def pack(files):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w:gz',format=tarfile.GNU_FORMAT) as tar:
        for name,data,mode in files:
            info=tarfile.TarInfo('./'+name)
            if name.endswith("/"):info.type=tarfile.DIRTYPE
            info.size=len(data)
            info.mode=mode
            tar.addfile(info,io.BytesIO(data))
    return buf.getvalue()
control=b"""Package: luci-app-campusnet
Version: 0.10.1-1
Architecture: x86_64
Depends: luci-base, luci-compat, curl, mwan3, jsonfilter, ubus, python3, node, luci-lib-jsonc, luci-lib-nixio, kmod-macvlan, ca-bundle, kmod-ifb, kmod-sched-core, kmod-sched-cake, iptables-mod-extra, tc-tiny
Section: luci
Maintainer: Local
Description: CQUPT CampusNet - LuCI multi-WAN manager for 1 to 20 lines
"""
root=base/'root'
files=[(p.relative_to(root).as_posix(),p.read_bytes().replace(b'\r\n',b'\n'),0o755 if p.name=="campusnet" else 0o644) for p in sorted(root.rglob('*')) if p.is_file()]
assert len(files)==10
out=base.parent/'luci-app-campusnet_0.10.1-1_x86_64.ipk'
out.write_bytes(pack([('debian-binary',b'2.0\n',0o644),('control.tar.gz',pack([('control',control,0o644)]),0o644),('data.tar.gz',pack([("usr/lib/campusnet/",b"",0o755)]+files),0o644)]))
with tarfile.open(out) as pkg:
    with tarfile.open(fileobj=pkg.extractfile('./data.tar.gz')) as data:
        for name,raw,mode in files:
            assert data.extractfile('./'+name).read()==raw and data.getmember('./'+name).mode==mode
workspace.cleanup()
print(out.name,'verified')
