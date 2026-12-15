const fs=require("node:fs"),assert=require("node:assert/strict"),path=require("node:path");
for(const file of ["preview.html","root/usr/lib/lua/luci/view/campusnet.htm"]){
 const p=path.resolve(__dirname,"..",file);
 if(!fs.existsSync(p)&&file.startsWith("../"))continue;
 const js=fs.readFileSync(p,"utf8").split("<script>")[1].split("</script>")[0];
 new Function(js.replace(/<%.*?%>/g,"test"));
 const format=new Function(js.slice(js.indexOf(" const suffixes="),js.indexOf("const notes="))+"return accountFor")();
 for(const [type,suffix] of Object.entries({1:"@telecom",2:"@cmcc",3:"@unicom",5:"@xyw",6:"@xyw"})){
  assert.equal(new Function(js.slice(js.indexOf(" const suffixes="),js.indexOf(" function accountFor"))+"return suffixes")()[type],suffix);
  for(const input of ["001"," 001 ","001"+suffix,"001@CMCC@telecom","001@xyw"]){
   assert.deepEqual(format(input,type),{value:"001",error:""});
  }
  assert.equal(format(" ",type).value,"");
  for(const invalid of ["@cmcc","a b","a@unknown"]){
   assert.ok(format(invalid,type).error);
   assert.equal(format(invalid,type).value,invalid);
  }
 }
 assert.equal(format("001","0").value,"001");
 console.log("PASS",file);
}
