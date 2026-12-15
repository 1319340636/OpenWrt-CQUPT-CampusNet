import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/campusnet'))
import traffic as t
class Test(unittest.TestCase):
 def test_members(self):
  names=['wan']+['wan_vth'+str(i) for i in range(19)]
  devs=['eth2']+['vth'+str(i) for i in range(19)]
  policy=[f'-A mwan3_policy_balanced -m comment --comment "{name} 50 50" -j MARK --set-xmark 0x{i+1:x}00/0x3f00' for i,name in enumerate(names)]
  addr='\n'.join(f'{i}: {d}@eth2 inet 10.1.1.{i+1}/24' for i,d in enumerate(devs))
  for n in range(21):
   members=t.plan('\n'.join(reversed(policy[:n])),addr,names)
   self.assertEqual(list(members),list(range(n)))
   rules=t.rules([x[1] for x in members.values()])
   self.assertEqual(len(rules),n)
   if n:self.assertNotIn('nth',rules[-1])
  self.assertEqual(list(t.plan(policy[3],addr,names)),[3])
  self.assertEqual(t.plan(policy[2],addr.replace('10.1.1.3','10.1.1.77'),names)[2][0],'10.1.1.77')
  for bad in [policy[-1].replace("vth18","vth19"),policy[1].replace("vth0","vth00"),policy[0].replace('wan 50','vpn 50'),policy[0].replace('0x100','0x0'),policy[0]+'\n'+policy[0]]:
   with self.assertRaises(ValueError):t.plan(bad,addr,names)
if __name__=='__main__':unittest.main()
