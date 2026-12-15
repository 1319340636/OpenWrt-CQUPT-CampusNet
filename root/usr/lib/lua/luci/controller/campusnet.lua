module("luci.controller.campusnet", package.seeall)

function index()
 entry({"admin","services","campusnet"},template("campusnet"),"重邮校园网聚合",60).dependent=false
 entry({"admin","services","campusnet","api"},post("action_api")).leaf=true
end

local function valid_name(s)
 return type(s)=="string" and #s<=63 and s:match("^[a-zA-Z0-9_]+$")
end

local function valid_config(s,legacy)
 if type(s)~="string" or #s>720 then return false end
 local seen, count={},0
 for row in (s..","):gmatch("([^,]*),") do
  local name,provider=row:match("^([a-zA-Z0-9_]+):([0-6])$")
  if not valid_name(name) or seen[name] or not provider or (provider=="4" and not legacy) then return false end
  count=count+1
  seen[name]=true
 end
 return count>=1 and count<=20 and (seen.wan or legacy)
end

function action_api()
 local h=require "luci.http"
 local fs=require "nixio.fs"
 local op=h.formvalue("op")
 local t=h.formvalue("line")
 local addr=h.getenv("REMOTE_ADDR") or ""
 local path="/etc/campusnet.lines"
 local cmd="/usr/libexec/campusnet "
 local function reply(output,config)
  h.prepare_content("application/json")
  h.write_json({client=addr,output=output,config=config})
 end
 local allowed={traffic=true,edit=true,reveal=true,provider=true,summary=true,saveprofile=true,signin=true,forget=true,create=true,destroy=true}
 if allowed[op] then
  if h.getenv("HTTPS")~="on" and h.getenv("HTTPS")~="1" then
   h.prepare_content("application/json")
   h.write_json({ok=false,code="https"})
   return
  end
  local json=require "luci.jsonc"
  local sock=require("nixio").socket("unix","stream")
  h.header("Cache-Control","no-store")
  h.prepare_content("application/json")
  if not sock or not sock:connect("/var/run/campusnet.sock") then
   if sock then sock:close() end
   h.write_json({ok=false,code="service"})
   return
  end
  local data={action=op,name=t,account=h.formvalue("account"),password=h.formvalue("password"),
   confirm=h.formvalue("confirm")=="true",terminal=h.formvalue("terminal"),type=h.formvalue("type"),auto=h.formvalue("auto")=="true",consent=h.formvalue("consent")=="true"}
  sock:setopt("socket","rcvtimeo",120)
  local payload=json.stringify(data).."\n"
  local offset=0
  while offset<#payload do
   local sent=sock:send(payload:sub(offset+1))
   if not sent or sent==0 then
    sock:close()
    h.write_json({ok=false,code="service"})
    return
   end
   offset=offset+sent
  end
  local raw=""
  while #raw<32768 do
   local chunk=sock:recv(4096)
   if not chunk or #chunk==0 then break end
   raw=raw..chunk
   if raw:find("\n",1,true) then break end
  end
  sock:close()
  h.write_json(json.parse(raw) or {ok=false,code="service"})
  return
 end

 if op=="save" and valid_config(t) then
  local tmp=path.."."..tostring(require("nixio").getpid())
  if not fs.writefile(tmp,t) or not fs.rename(tmp,path) then
   fs.unlink(tmp)
   return reply("failed")
  end
  return reply("ok",t)
 elseif op=="status" then
  local saved=fs.readfile(path)
  return reply(require("luci.sys").exec(cmd.."status"),valid_config(saved,true) and saved or "")
 elseif op=="probe" and valid_name(t) then cmd=cmd.."probe "..t
 elseif addr:match("^198%.51%.100%.%d+$") and (op=="clear" or (op=="select" and valid_name(t))) then
  cmd=cmd..op.." "..addr..(op=="select" and " "..t or "")
 else h.status(400,"Bad Request"); return end
 reply(require("luci.sys").exec(cmd))
end
