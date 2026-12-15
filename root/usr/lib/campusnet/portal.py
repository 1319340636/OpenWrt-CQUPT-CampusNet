"""Run the school's standard form in a temporary, offline DOM under an unprivileged UID."""
import base64, ctypes, gzip, http.client, ipaddress, json, os, pathlib, re, resource
import selectors, shutil, signal, socket, subprocess, sys, tempfile, time, urllib.parse
ROOT=pathlib.Path(__file__).resolve().parent
HOST="192.0.2.1"
ENTRY="/eportal/portal/index"
LIBS=["/lib/ld-musl-x86_64.so.1","/lib/libgcc_s.so.1","/usr/lib/libstdc++.so.6",
      "/usr/lib/libcares.so.2","/usr/lib/libnghttp2.so.14","/usr/lib/libz.so.1","/usr/bin/node"]
LOGOUT="http://"+HOST+":801/eportal/?c=ACSetting&a=Logout&ver=1.0&url=drappall"
def classify(data):
    # Only emit fixed categories. Never return raw portal data or URL parameters.
    text=data.decode("utf8","replace").strip()
    try:
        obj=json.loads(text[text.index("{"):text.rindex("}")+1])
        if str(obj.get("result"))=="1":return "submitted"
        msg=str(obj.get("msg",""))+" "+str(obj.get("message",""))
        if "验证码" in msg:return "captcha"
        if "密码" in msg:return "credentials"
        if any(x in msg for x in ("终端数","在线数","设备数","达到上限","已在线")):return "session_limit"
        if "result" in obj:return "rejected"
    except (ValueError,AttributeError):
        pass
    return "response_unknown"

class Portal:
    def __init__(self,dev,ip,inspect=False,trace=False):
        self.dev,self.ip=dev,str(ipaddress.IPv4Address(ip))
        if not re.fullmatch(r'eth2|vth(?:[0-9]|1[0-8])',dev):
            raise ValueError()
        self.inspect,self.trace=inspect,trace
        self.remaining=12582912
        self.verified=False
        self.sent=False
        self.reply=None
        self.mobile=False
        self.cookies={}
    def fetch(self,url,submitted):
        u=urllib.parse.urlsplit(url)
        if (len(url)>16384 or u.scheme!="http" or u.hostname!=HOST or u.username or
            u.port not in (803,801,80,None) or re.search(r'[^a-zA-Z0-9_./-]',u.path) or '..' in u.path):
            return b''
        path=u.path
        if self.trace and self.inspect: print(path[:130],flush=True)
        if path=="/" and self.verified:
            return b''
        allowed=(path in ("/","/a41.js","/a40.js",ENTRY,"/drcom/chkstatus","/eportal/portal/lang","/eportal/portal/online_list","/eportal/portal/page/loadConfig")
                or (path.startswith("/eportal/") and path.endswith((".js",".properties"))))
        if re.fullmatch(r"/a[0-9]{2}\.js",path):allowed=True
        if getattr(self,"_self_logout",False):
            self._self_logout=False
            if not self.inspect or not self.verified or not submitted or self.sent or url!=LOGOUT:
                raise RuntimeError("manual")
            self.sent=True
        elif not allowed:
            if (self.inspect or not self.verified or not submitted or self.sent or
                path!="/eportal/portal/login" or u.port!=803):
                return b""
            self.sent=True
        elif submitted or self.sent:
            return b""
        if self.remaining<=0:raise ValueError()
        c=http.client.HTTPConnection(HOST,u.port or 80,timeout=5)
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            sock.settimeout(5)
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,self.dev.encode()+b'\0')
            sock.bind((self.ip,0))
            sock.connect((HOST,u.port or 80))
            c.sock=sock
            c.request("GET",path+("?"+u.query if u.query else ""),headers={
                 "User-Agent":"Mozilla/5.0 (Linux; Android 13; Pixel 10) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36" if self.mobile else "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
                 "Accept-Encoding":"identity","Referer":"http://"+HOST+":803"+ENTRY,
                 "Cookie":"; ".join(k+"="+v for k,v in self.cookies.items())})
            r=c.getresponse()
            if self.trace:print("status",r.status,flush=True)
            if r.status!=200:
                if self.sent:self.reply="response_http"
                elif r.status>=500:raise RuntimeError("portal_busy")
                elif path=="/":raise RuntimeError("page_http")
                return b""
            for k,v in r.getheaders():
                if k.lower()=="set-cookie" and "=" in v:
                    key,val=v.partition(";")[0].split("=",1)
                    self.cookies[key]=val
            data=r.read(2500000)
            if data.startswith(b'\x1f\x8b'):
                import io
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:data=gz.read(4000000)
            self.remaining-=len(data)
            if path=="/":
                if not self.inspect and b"Dr.COMWebLoginID_0.htm-->" not in data:
                    raise RuntimeError("manual")
                ips=re.findall(rb"(?:v46ip|v4ip)\s*=\s*'([0-9.]+)'",data)
                if self.ip.encode() not in ips:
                    raise RuntimeError("wrong_path")
                self.verified=True

            try:data.decode('utf-8')
            except UnicodeError:data=data.decode("gb18030","replace").encode()
            if path=="/eportal/portal/login" and self.sent:
                self.reply=classify(data)
            return data
        finally:
            c.close()
            sock.close()
    def identity(self):
        if not self.inspect:
            raise RuntimeError("manual")
        data=self.fetch("http://"+HOST+"/",False)
        if not self.verified:
            raise RuntimeError("unknown")
        online=b"Dr.COMWebLoginID_1.htm-->" in data
        offline=b"Dr.COMWebLoginID_0.htm-->" in data
        if online==offline:
            raise RuntimeError("unknown")
        if offline:
            return None
        users=re.findall(rb"\buid\s*=\s*'([^']+)'",data)
        if len(users)!=1:
            raise RuntimeError("unknown")
        self._logout_enabled=all(x in data for x in (
            b"authlogouttype=1;",b"authlogoutIP=''",b"authlogoutport=801;",
            b"authlogoutpath='/eportal/?c=ACSetting&a=Logout&ver=1.0'",
            b"authlogoutparam='url=drappall'",b"authlogoutpost=''"))
        return users[0].decode().removeprefix(",0,")

    def logout_current(self,expected):
        if not expected or self.identity()!=expected or not self._logout_enabled:
            raise RuntimeError("changed")
        self._self_logout=True
        self.fetch(LOGOUT,True)

    def run(self,profile):
        self.mobile=profile.get("terminal")=="mobile"
        if shutil.disk_usage("/tmp").free<160*1024**2:raise RuntimeError("memory")
        with tempfile.TemporaryDirectory(prefix="campus-dom-",dir="/tmp") as folder:
            root=pathlib.Path(folder)
            for path in LIBS:
                dst=root/path[1:]
                dst.parent.mkdir(parents=True,exist_ok=True)
                # The service uses umask 077. Permit traversal only inside this
                # disposable chroot after dropping privileges to uid 65534.
                for parent in dst.parents:
                    if parent==root:break
                    parent.chmod(0o711)
                shutil.copyfile(path,dst)
                dst.chmod(0o555)
            shutil.copyfile(ROOT/"runner.js",root/"runner.js")
            (root/"runner.js").chmod(0o444)
            root.chmod(0o711)
            proc=subprocess.Popen([sys.executable,"-B",__file__,"child",folder],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env={"PATH":"/usr/bin:/bin"})
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout,selectors.EVENT_READ)
                    payload={k:profile[k] for k in ('account','password','type','consent') if k in profile}
                    payload["mobile"]=self.mobile
                    payload["inspect"]=self.inspect
                    end=time.monotonic()+28
                    for _ in range(85):
                        proc.stdin.write(json.dumps(payload).encode()+b'\n')
                        proc.stdin.flush()
                        if not selector.select(max(0,end-time.monotonic())):break
                        raw=proc.stdout.readline(32768)
                        if not raw:
                            if self.sent:return self.reply or "response_unknown"
                            rc=proc.wait(timeout=2)
                            return "runner_permission" if rc==126 else "runner_exit"
                        event=json.loads(raw)
                        if "done" in event:
                            if self.inspect and event["done"] in ("online","form"):return event["done"]
                            if self.sent:return self.reply or "submitted"
                            return event["done"] if event["done"] in ("changed","captcha","form_missing","portal_consent") else "not_sent"
                        data=self.fetch(event["url"],event.get("submitted") is True)
                        payload={"b64":base64.b64encode(data).decode()}
                return (self.reply or "response_unknown") if self.sent else "runner_timeout"
            finally:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait()
                proc.stdin.close()
                proc.stdout.close()

def child(folder):
    libc=ctypes.CDLL(None)
    if libc.unshare(0x40000000)!=0 or libc.prctl(38,1,0,0,0)!=0:
        raise RuntimeError("isolation")
    os.chroot(folder)
    os.chdir("/")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    for key,limit in [(resource.RLIMIT_CPU,14),(resource.RLIMIT_CORE,0),(resource.RLIMIT_NOFILE,64),
                      (resource.RLIMIT_NPROC,24),(resource.RLIMIT_FSIZE,0),(resource.RLIMIT_AS,700*1024**2)]:
        resource.setrlimit(key,(limit,limit))
    os.execve("/usr/bin/node",["node","--max-old-space-size=80","--no-addons","/runner.js"],{"LANG":"C","HOME":"/"})

if __name__=="__main__" and sys.argv[1]=="child":
    try:child(sys.argv[2])
    except PermissionError:sys.exit(126)
