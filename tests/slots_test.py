# Exercise actual UCI plan generation without touching the host network.
from unittest.mock import patch
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/campusnet'))
import virtual as v
for idx in range(19):
    name='wan_vth'+str(idx)
    slot='mwan3.cn_slot'+str(idx)
    mw='mwan3.'+name
    opts={'network.wan.device':'eth2','mwan3.wan':'interface',
          'mwan3.default_rule.use_policy':'balanced','mwan3.balanced':'policy',
          'mwan3.balanced.use_member':'wan_m1_w3','firewall.campuswan.network':name,
          mw:'interface'}
    def command(*args,**kwargs):
        return 'firewall.campuswan=zone' if args==('uci','show','firewall') else ''
    with patch.object(v,'get',lambda k:opts.get(k,'')),patch.object(v,'command',command),patch.object(v,'managed',return_value=True),patch.object(v,'legacy',return_value=False):
        assert 'rename '+mw+'='+slot.split('.')[1] in v.plan(name,True)
for invalid in ['wan','wan_vth19','wan_vth00','wan_vth20','wan_vth-1']:
    try:v.plan(invalid)
    except RuntimeError as exc:assert str(exc)=='protected'
    else:raise AssertionError(invalid)
print('PASS main protection, invalid IDs, 19 unique reserved slots')