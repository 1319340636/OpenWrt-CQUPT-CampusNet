// Isolated DOM only. No sockets, persistent browser profile or console output.
const fs=require('fs');
const {JSDOM,ResourceLoader,VirtualConsole}=require('jsdom');
let input='', submitted=false,failed=0;
function read(){
 const buf=Buffer.alloc(32768);
 while(!input.includes('\n')){
  const n=fs.readSync(0,buf,0,buf.length,null);
  if(n===0)process.exit(2);
  input+=buf.subarray(0,n).toString('ascii');
 }
 const i=input.indexOf('\n'),line=input.slice(0,i);input=input.slice(i+1);
 return JSON.parse(line);
}
function send(value){fs.writeSync(1,JSON.stringify(value)+'\n')}
function finish(done){send({done});process.exit(0)}
const job=read();
function resource(url){
 send({url,submitted});
 const resp=read();
 return Buffer.from(resp.b64||'', 'base64');
}
class PortalResources extends ResourceLoader {
 fetch(url,opts){
  if(opts.element?.localName!=='script')return null;
  const data=resource(url);
  const promise=Promise.resolve(data);
  promise.abort=()=>{};
  return promise;
 }
}
const vc=new VirtualConsole();
vc.on('jsdomError',()=>failed++);
const start='http://192.0.2.1/';
const dom=new JSDOM(resource(start),{
 url:start,contentType:'text/html; charset=utf-8',runScripts:'dangerously',
 resources:new PortalResources(),pretendToBeVisual:true,virtualConsole:vc,
 beforeParse(w){
  if(job.mobile){
   Object.defineProperty(w.navigator,"userAgent",{value:"Mozilla/5.0 (Linux; Android 13; Pixel 10) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36"});
   Object.defineProperty(w,"innerWidth",{value:390});
   Object.defineProperty(w,"innerHeight",{value:844});
  }
  Object.defineProperty(w.navigator,"language",{value:"zh-CN"});
  w.alert=()=>{};w.confirm=()=>false;
  w.open=()=>null;
  const proto=w.XMLHttpRequest.prototype,open=proto.open,sendXHR=proto.send;
  proto.open=function(method,url,...args){
   this.asset=new URL(url,w.location.href).href;
   return open.call(this,method,url,...args)
  };
  proto.send=function(...args){
   if(!this.asset?.split('?')[0].endsWith('.properties'))return sendXHR.apply(this,args);
   const value=resource(this.asset).toString();
   for(const [k,v] of Object.entries({responseText:value,response:value,status:200,readyState:4,statusText:'OK'}))
    Object.defineProperty(this,k,{value:v,configurable:true});
   this.dispatchEvent(new w.Event('readystatechange'));
   this.dispatchEvent(new w.Event('load'));
  };
 }
});
const w=dom.window,d=w.document;
function visible(el){
 for(let n=el;n&&n.nodeType===1;n=n.parentElement){
  if(n.hidden||n.style.display==='none'||n.style.visibility==='hidden')return false;
 }
 return !el.disabled;
}
function elements(selector){return Array.from(d.querySelectorAll(selector)).filter(visible)}
function entry(){
 for(const form of d.forms){
  if(['f0','f1','form1'].includes(form.name)&&!(form.name in d))d[form.name]=form;
  for(const field of form.elements){
   if(field.name&&!(field.name in form))form[field.name]=form.elements.namedItem(field.name);
  }
 }
 const users=elements('input[name=DDDDD][type=text]'),passes=elements('input[name=upass][type=password]');
 const buttons=elements('input[type=submit][value="登录"]');
 if(users.length!==1||passes.length!==1||buttons.length!==1)return false;
 if(elements('input[name=captcha]').length)finish('captcha');
 if(elements('input[name=C1]').some(x=>!x.checked))finish('portal_consent');
 const match={'1':['@telecom','电信'],'2':['@cmcc','移动'],'3':['@unicom','联通'],'5':['@xyw','教师'],'6':['@xyw','临时']}[job.type];
 if(!match)finish('changed');
 const radios=elements('input[name=network][type=radio]').filter(x=>x.value===match[0]&&x.parentElement.textContent.includes(match[1]));
 if(radios.length!==1)finish('changed');
 if(job.inspect)finish('form');
 if(!job.consent||submitted||d.documentElement.innerHTML.includes('Dr.COMWebLoginID_1.htm-->'))finish('manual');
 radios[0].click();
 for(const [el,val] of [[users[0],job.account],[passes[0],job.password]]){
  if(!val||val.length>30)finish('manual');
  el.focus();el.value=val;
  for(const kind of ['input','change'])el.dispatchEvent(new w.Event(kind,{bubbles:true}));
  el.blur();
 }
 if(elements('input[name=captcha]').length)finish('captcha');
 if(!radios[0].checked)finish('changed');
 submitted=true;
 buttons[0].click();
 setTimeout(()=>finish('submitted'),2300);
 return true;
}
if(job.inspect&&d.documentElement.innerHTML.includes('Dr.COMWebLoginID_1.htm-->'))finish('online');
const readyAt=Date.now()+3300;
const tick=setInterval(()=>{
 if(submitted||Date.now()<readyAt||d.readyState!=='complete')return;
 if(entry())clearInterval(tick);
 else if(d.body&&d.body.textContent.includes('注销'))finish('online');
},400);
setTimeout(()=>{if(!submitted)finish(failed?'changed':'form_missing')},8500);
