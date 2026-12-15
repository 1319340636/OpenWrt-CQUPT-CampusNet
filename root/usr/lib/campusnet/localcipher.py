"""Use Node native OpenSSL on this OpenWrt build. Key and data travel over private pipes."""
import subprocess
JS="""
const crypto=require('crypto'),b=require('fs').readFileSync(0),enc=b[0]===1;
const key=b.subarray(1,33), iv=b.subarray(33,45), data=b.subarray(45);
const cipher=(enc?crypto.createCipheriv:crypto.createDecipheriv)('aes-256-gcm',key,iv);
cipher.setAAD(Buffer.from('campusnet-v1'));
if(!enc)cipher.setAuthTag(data.subarray(-16));
const result=Buffer.concat([cipher.update(enc?data:data.subarray(0,-16)),cipher.final()]);
process.stdout.write(enc?Buffer.concat([result,cipher.getAuthTag()]):result);
"""
class AESGCM:
    def __init__(self,key):
        if len(key)!=32: raise ValueError()
        self.key=key
    def transform(self,flag,nonce,data,aad):
        if len(nonce)!=12 or aad!=b"campusnet-v1": raise ValueError()
        return subprocess.run(['node','-e',JS],input=bytes([flag])+self.key+nonce+data,
            capture_output=True,check=True,timeout=6).stdout
    def encrypt(self,*args):return self.transform(1,*args)
    def decrypt(self,*args):return self.transform(0,*args)
