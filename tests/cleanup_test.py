from unittest.mock import patch
from pathlib import Path
import sys,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/campusnet'))
import virtual as v
name='wan_vth18'
chain='mwan3_policy_wan_vth18_only'
table=f'-N {chain}\n-A {chain} -m mark --mark 0x0/0x3f00 -m comment --comment default -j MARK --set-xmark 0x3f00/0x3f00'
batch=v.policy_delete(name,table)
assert '-D '+chain in batch and '-X '+chain in batch and '-F' not in batch
for extra in ['-A test -j '+chain,'-A test -g '+chain,'-A '+chain+' -j RETURN']:
 assert not v.policy_delete(name,table+'\n'+extra)
assert not v.policy_delete('wan',table)
slot='mwan3.cn_slot18'
opts={slot:'interface',slot+'.enabled':'0',slot+'.reserved':name,slot+'.campusnet':'1'}
calls=[]
def mock(*a,**k):
 if a[0]=='iptables':return table
 if a[0]=='iptables-restore':
  calls.append(k['text'])
  raise RuntimeError('network')
 if a==('uci','show','mwan3'):return slot+".reserved='wan_vth18'"
 return ''
with tempfile.TemporaryDirectory() as tmp,patch.object(v,'SYS',Path(tmp)),patch.object(v,'command',mock),patch.object(v,'get',opts.get):
 v.sweep_policies()
 assert calls==[batch]
 opts[slot+'.enabled']='1'
 v.sweep_policies(name)
 opts[slot+'.enabled']='0'
 (Path(tmp)/'vth18').mkdir()
 v.sweep_policies()
 assert calls==[batch]
print('Cleanup tests passed')
