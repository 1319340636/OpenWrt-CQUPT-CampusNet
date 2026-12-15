"""BleachWrt IPv4 download shaping. Own only cnq0..19 and CN_BALANCE."""
import json,ipaddress,re,time,signal,os,threading
from pathlib import Path
from virtual import command as run, replace
flag=Path('/etc/campusnet-private/balanced')
base=Path('/var/run/campusnet-traffic')
state=base/'status'
sfe=base/'restore-sfe'
ingress=base/'ingress'
chain='CN_BALANCE'
default='-A mwan3_rules -m mark --mark 0x0/0x3f00 -j mwan3_policy_balanced'
jump='mwan3_rules -i br-lan -p tcp --syn -m mark --mark 0x0/0x3f00 -j '+chain
stop=threading.Event()
def status():
    try:
        x=json.loads(state.read_text())
        if time.time()-state.stat().st_mtime>18:x={'phase':'stale'}
    except Exception:x={'phase':'waiting'}
    return dict(x,enabled=flag.exists())

def plan(policy,addresses,names):
    ips={}
    for row in addresses.splitlines():
        a=row.split()
        if len(a)>3 and a[2]=='inet':ips.setdefault(a[1].split('@')[0],a[3].split('/')[0])
    result={}
    for line in policy.splitlines():
        if not line.startswith('-A mwan3_policy_balanced '):continue
        m=re.search(r'--comment "(wan(?:_vth((?:[0-9]|1[0-8])))?) \d+ \d+".*--set-xmark (0x[0-9a-f]+)/0x3f00$',line)
        if not m or m[1] not in names:raise ValueError('policy')
        i=int(m[2])+1 if m[2] else 0
        addr=ips.get('vth'+m[2] if i else 'eth2')
        mark=int(m[3],16)
        if not addr or not 0<mark<0x3d00 or mark%256 or i in result:raise ValueError('mapping')
        result[i]=(str(ipaddress.IPv4Address(addr)),m[3])
    if any(len(set(v))!=len(result) for v in zip(*result.values())):raise ValueError('duplicate')
    return dict(sorted(result.items()))

def rules(marks):
    out=[]
    for left,mark in zip(range(len(marks),0,-1),marks):
        nth=f' -m statistic --mode nth --every {left} --packet {left-1}' if left>1 else ''
        out.append(f'-A {chain} -m mark --mark 0x0/0x3f00{nth} -j MARK --set-xmark {mark}/0x3f00')
    return out

def dispatch(marks):
    table=run('iptables','-w','3','-t','mangle','-S').splitlines()
    links=[r for r in table if r.startswith('-A mwan3_rules ') and r.endswith(' -j '+chain)]
    found='-N '+chain in table
    ops=[]
    if marks:
        if [r for r in table if r.startswith('-A mwan3_rules ') and r not in links]!=[default]:
            raise ValueError('policy')
        desired=rules(marks)
        if links and table.index(links[0])<table.index(default) and [r for r in table if r.startswith('-A '+chain+' ')]==desired:return
        ops+=['-F '+chain if found else '-N '+chain]+desired
        if not links:ops+=['-I '+jump]
    elif found:
        ops=['-D'+r[2:] for r in links]+['-F '+chain,'-X '+chain]
    if ops:run('iptables-restore','-w','3','-n',text='\n'.join(['*mangle',*ops,'COMMIT','']))

def remove(i):
    tag=base/str(i)
    if not tag.exists():return
    dev='cnq'+str(i)
    filters=run('tc','filter','show','dev','eth2','parent','ffff:',optional=True)
    if f'pref {32000+i} ' in filters:
        run('tc','filter','del','dev','eth2','parent','ffff:','protocol','ip','pref',str(32000+i))
    if Path('/sys/class/net',dev).exists():run('ip','link','del',dev)
    tag.unlink()

def reset():
    failures=[]
    def attempt(fn,*args):
        try:fn(*args)
        except Exception:failures.append(1)
    attempt(dispatch,[])
    for i in range(20):attempt(remove,i)
    if ingress.exists() and not failures:
        if 'qdisc ingress' in run('tc','qdisc','show','dev','eth2',optional=True):
            if not run('tc','filter','show','dev','eth2','parent','ffff:'):
                attempt(run,'tc','qdisc','del','dev','eth2','ingress')
        if not failures:ingress.unlink()
    if sfe.exists():
        attempt(run,'modprobe','shortcut-fe-cm')
        if Path('/sys/module/shortcut_fe_cm').exists():sfe.unlink()
        else:failures.append(1)
    if failures:raise RuntimeError('cleanup')

def sync():
    names={s.split(':')[0] for s in Path('/etc/campusnet.lines').read_text().strip().split(',')}
    lines=plan(run('iptables','-w','3','-t','mangle','-S','mwan3_policy_balanced'),run('ip','-4','-o','addr'),names)
    if not lines:
        reset()
        return 0
    if 'qdisc ingress' not in run('tc','qdisc','show','dev','eth2'):
        run('tc','qdisc','add','dev','eth2','ingress')
        ingress.touch()
    elif not ingress.exists():raise ValueError('conflict')
    filters=run('tc','filter','show','dev','eth2','parent','ffff:')
    queues=run('tc','qdisc','show')
    for i in range(20):
        tag=base/str(i)
        dev='cnq'+str(i)
        if i not in lines:
            remove(i)
            continue
        addr=lines[i][0]
        if tag.exists():
            if tag.read_text()==addr and f'pref {32000+i} ' in filters and f'cake 1: dev {dev} ' in queues:continue
            remove(i)
        run('ip','link','add',dev,'type','ifb')
        tag.write_text(addr)
        run('ip','link','set',dev,'up')
        run('tc','qdisc','add','dev',dev,'root','handle','1:','cake',
            'bandwidth','50mbit','besteffort','nat','dual-dsthost')
        run('tc','filter','add','dev','eth2','parent','ffff:','protocol','ip','pref',str(32000+i),'u32','match','ip','dst',addr+'/32','action','mirred','egress','redirect','dev',dev)
    if Path('/sys/module/shortcut_fe_cm').exists():
        sfe.touch()
        run('rmmod','shortcut_fe_cm')
    dispatch([v[1] for v in lines.values()])
    return len(lines)

if __name__=='__main__':
    os.umask(0o077)
    base.mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    dirty=True
    while not stop.is_set():
        n=0
        try:
            if flag.exists():
                dirty=True
                n=sync()
                phase='active' if n else 'waiting'
            else:
                if dirty:reset()
                dirty=False
                phase='off'
        except Exception as e:
            phase='fallback'
            try:reset()
            except Exception:phase='cleanup'
            run('logger','-t','campusnet-traffic',phase+' '+str(e)[:40],optional=True)
        replace(state,json.dumps(dict(phase=phase,count=n)).encode())
        stop.wait(4 if phase!='fallback' else 12)
    if dirty:reset()
