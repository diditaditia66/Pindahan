const fs = require("fs");
const path = require("path");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const { spawn, exec } = require("child_process");
const { EventEmitter } = require("events");

// ===== Konfigurasi =====
const PORT = process.env.PORT ? Number(process.env.PORT) : 8080;
const SESSION_SECRET = process.env.SESSION_SECRET || "dev_secret_ubah_dengan_ENV";
const PRICE_ADD = 5000;
const APP_DIR   = __dirname;
const DATA_FILE = path.join(APP_DIR, "users.json");
const PUBLIC_DIR= path.join(APP_DIR, "public");

// ====== Riwayat per user (JSONL) ======
const LOG_DIR = path.join(APP_DIR, "data");
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });
const userLogFile = (u) => path.join(LOG_DIR, `${u}.jsonl`);
function appendHistory(username, entry) {
  try { fs.appendFileSync(userLogFile(username), JSON.stringify(entry)+"\n"); } catch {}
}
function readHistory(username, limit=300) {
  try {
    const p = userLogFile(username);
    if (!fs.existsSync(p)) return [];
    const lines = fs.readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean);
    const out = [];
    for (let i=lines.length-1; i>=0 && out.length<limit; i--) {
      try { out.push(JSON.parse(lines[i])); } catch {}
    }
    return out.reverse();
  } catch { return []; }
}

// ===== Users =====
function ensureUsers() {
  if (!fs.existsSync(DATA_FILE)) {
    const passhash = bcrypt.hashSync("ganti_password", 12);
    fs.writeFileSync(DATA_FILE, JSON.stringify([{ username:"admin", passhash, role:"admin", balance:0, lastTrialDate:null }], null, 2));
    console.log("[init] users.json dibuat. admin/ganti_password");
  }
}
function readUsers(){ try { return JSON.parse(fs.readFileSync(DATA_FILE,"utf8")); } catch { return []; } }
function writeUsers(a){ fs.writeFileSync(DATA_FILE, JSON.stringify(a,null,2)); }
function getUser(u){ return readUsers().find(x=>x.username===u); }
function saveUser(u){ const a=readUsers(); const i=a.findIndex(x=>x.username===u.username); if(i>=0)a[i]=u; else a.push(u); writeUsers(a); }

// ===== App =====
const app = express();
app.set("trust proxy", 1);
app.use((req,res,next)=>{
  res.setHeader("Strict-Transport-Security","max-age=31536000; includeSubDomains; preload");
  res.setHeader("Content-Security-Policy","upgrade-insecure-requests");
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("X-Frame-Options","DENY");
  res.setHeader("Referrer-Policy","strict-origin-when-cross-origin");
  next();
});
app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:true}));
app.use(session({
  name:"cartenz.sid", secret:SESSION_SECRET, resave:false, saveUninitialized:false,
  cookie:{ httpOnly:true, sameSite:"lax", maxAge:7*24*60*60*1000, secure:true },
}));
if (fs.existsSync(PUBLIC_DIR)) app.use(express.static(PUBLIC_DIR,{maxAge:0}));

// ===== Auth =====
function authRequired(req,res,next){ if(req.session?.user) return next(); res.status(401).json({error:"unauthorized"}); }
function adminRequired(req,res,next){ if(req.session?.user?.role==="admin") return next(); res.status(403).json({error:"forbidden"}); }
app.post("/api/login",(req,res)=>{
  const {username="",password=""}=req.body||{};
  const u=readUsers().find(x=>x.username===username);
  if(!u) return res.status(400).json({error:"Invalid credentials"});
  if(!bcrypt.compareSync(password,u.passhash)) return res.status(400).json({error:"Invalid credentials"});
  req.session.user={username:u.username, role:u.role||"admin"};
  res.json({ok:true, user:{username:u.username, role:u.role||"admin", balance:u.balance||0}});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",(req,res)=>{
  if(!req.session?.user) return res.json({user:null});
  const u=getUser(req.session.user.username);
  res.json({user:u?{username:u.username,role:u.role||"admin",balance:u.balance||0}:null});
});
app.post("/api/change-password", authRequired, (req,res)=>{
  const {oldPassword="",newPassword=""}=req.body||{};
  if(!newPassword || newPassword.length<6) return res.status(400).json({error:"Password baru minimal 6 karakter"});
  const users=readUsers(); const i=users.findIndex(x=>x.username===req.session.user.username);
  if(i<0) return res.status(400).json({error:"User tidak ditemukan"});
  if(!bcrypt.compareSync(oldPassword, users[i].passhash)) return res.status(400).json({error:"Password lama salah"});
  users[i].passhash=bcrypt.hashSync(newPassword,12); writeUsers(users); res.json({ok:true});
});

// ===== Shell helpers / filter =====
const ANSI_REGEX=/\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b[@-Z\\-_]|\r/g;
const stripAnsi=(s="")=>s.replace(ANSI_REGEX,"");
const DROP_PATTERNS=[
  /^OS:/i,/^Host:/i,/^Kernel:/i,/^Uptime:/i,/^Packages:/i,/^Shell:/i,/^Resolution:/i,
  /^Terminal:/i,/^CPU:/i,/^GPU:/i,/^Memory:/i,/^Type 'menu' to display/i,/^Ping Host/i,
  /^Create Akun/i,/^Setting Password/i,
  /^[ :.+\-=_]{6,}:[ :.+\-=_]{0,}$/ // ASCII art
]; // << penting: ditutup
const KEEP_TITLES=new RegExp('^\\s*(?:'+[
  'CartenzVPN\\s+—\\s+ADD\\s+(SSH|VMESS|VLESS|TROJAN|SHADOWSOCKS)',
  'CartenzVPN\\s+—\\s+TRIAL\\s+(SSH|VMESS|VLESS|TROJAN|SHADOWSOCKS)',
  'SSH\\s+Account','TRIAL\\s+SSH','Vmess\\s+Account','Trial\\s+Mmess',
  'Vless\\s+Account','Trial\\s+Vless','TROJAN\\s+ACCOUNT','TRIAL\\s+TROJAN',
  'Payload\\s+WSS','Payload\\s+WS','Shadowsocks\\s+Account','VMESS','VLESS','TROJAN','SHADOWSOCKS'
].join('|')+')\\s*$','i');
const KEEP_RULE=/^[-=━]{10,}\s*$/;
const KEEP_LABELS_COLON=new RegExp('^\\s*(?:'+[
  'Username','Password','Expired\\s*On','Expired','IP','Host','Host\\/IP',
  'OpenSSH','Dropbear','SSH\\s+WS','SSH\\s+SSL\\s+WS','SSL\\/TLS','UDPGW',
  'Remarks','Domain','Wildcard','Port\\s+TLS','Port\\s+none\\s+TLS','Port\\s+gRPC',
  'id','ID','alterId','Security','Encryption','Network','Path','ServiceName','Ciphers','Key',
  'Link\\s+TLS','Link\\s+none\\s+TLS','Link\\s+gRPC'
].join('|')+')\\s*:','i');
const KEEP_HTTP_LINE=/^\s*(?:GET|POST)\s+\S+\s+HTTP\/\d\.\d/i;
const KEEP_HAS_CRLF=/\[crlf\]/i;
function shouldDrop(l){return DROP_PATTERNS.some(re=>re.test(l));}
function shouldKeep(l){ if(shouldDrop(l))return false; if(KEEP_RULE.test(l))return true; if(KEEP_TITLES.test(l))return true; if(KEEP_LABELS_COLON.test(l))return true; if(KEEP_HTTP_LINE.test(l))return true; if(KEEP_HAS_CRLF.test(l))return true; return false; }

function sh(cmd,{timeout=120000}={}) {
  return new Promise((resolve,reject)=>{
    exec(cmd,{shell:"/bin/bash",timeout,maxBuffer:5*1024*1024,env:{...process.env,TERM:"dumb",LC_ALL:"C",COLUMNS:"120",LINES:"40",NONINTERACTIVE:"1"}},(err,stdout,stderr)=>{
      const raw=`${stdout||""}${stderr||""}`; const cleaned=stripAnsi(raw).trim();
      if(err) return reject(new Error(cleaned||err.message));
      resolve(cleaned||"(no output)");
    });
  });
}

// ==== STREAM dgn anti-duplikat kuat + watchdog ====
function shStream(cmd, onLine) {
  return new Promise((resolve,reject)=>{
    const child=spawn("/bin/bash",["-lc",cmd],{env:{...process.env,TERM:"dumb",LC_ALL:"C",COLUMNS:"120",LINES:"40",NONINTERACTIVE:"1"}});
    let bufOut="", bufErr="";
    let lastEmit="", recent=new Set(), recentQueue=[]; // simpan 50 baris terakhir
    let lastTick=Date.now(); const QUIET_MS=8000; const MAX_MS=180000;
    const flush=buf=>{
      const s=stripAnsi(buf); s.split(/\n/).forEach(line=>{
        const l=line.trimEnd(); if(!l) return;
        if(!shouldKeep(l)) return;
        if(l===lastEmit) return;
        if(recent.has(l)) return;
        onLine(l); lastEmit=l; lastTick=Date.now();
        recent.add(l); recentQueue.push(l); if(recentQueue.length>50){ const x=recentQueue.shift(); recent.delete(x); }
      });
    };
    const wd=setInterval(()=>{
      const now=Date.now();
      if(now-lastTick>QUIET_MS && child.killed) { clearInterval(wd); resolve(); }
      if(now-lastTick>MAX_MS) { try{child.kill("SIGKILL");}catch{} clearInterval(wd); resolve(); }
    },1000);
    child.stdout.on("data",c=>{bufOut+=c.toString(); const parts=bufOut.split(/\n/); bufOut=parts.pop(); parts.forEach(flush);});
    child.stderr.on("data",c=>{bufErr+=c.toString(); const parts=bufErr.split(/\n/); bufErr=parts.pop(); parts.forEach(flush);});
    child.on("error",e=>{clearInterval(wd); reject(e);});
    child.on("close",()=>{ if(bufOut) flush(bufOut); if(bufErr) flush(bufErr); clearInterval(wd); resolve(); });
  });
}

// ===== Pricing =====
function normalizeDaysFromPreset(d){const allow=[7,14,21,30,60,90];const x=Number(d)||30;return allow.includes(x)?x:30;}
function roundUp500(n){n=Math.ceil(Number(n)||0);const r=n%500;return r===0?n:n+(500-r);}
const BASE_MONTHLY=10000, ADDON_PER_IP_PER_30D=3000;
function durationMultiplier(d){switch(d){case 7:return 1.15;case 14:return 1.10;case 21:return 1.05;case 30:return 1.00;case 60:return 0.95;case 90:return 0.90;default:return 1.00;}}
function priceFor(kind,days,limitIP=1){const d=normalizeDaysFromPreset(days);const mult=durationMultiplier(d);const base=BASE_MONTHLY*(d/30)*mult;const baseRounded=roundUp500(base); if(kind!=='ssh') return baseRounded; const extra=Math.max(0,Number(limitIP||1)-1); const months30=Math.max(1,Math.ceil(d/30)); const addon=extra*months30*ADDON_PER_IP_PER_30D; return baseRounded+addon; }

// ===== Peta perintah =====
const TRIAL_MAP={ssh:"/usr/bin/trial", vmess:"/usr/bin/trialvmess", vless:"/usr/bin/trialvless", trojan:"/usr/bin/trialtrojan", ss:"/usr/bin/trialssws"};
const ADD_MAP={
  vmess:{feed:(r,d)=>`printf '%s\n%s\n' '${r}' '${d}' | /usr/bin/add-ws`},
  vless:{feed:(r,d)=>`printf '%s\n%s\n' '${r}' '${d}' | /usr/bin/add-vless`},
  trojan:{feed:(r,d)=>`printf '%s\n%s\n' '${r}' '${d}' | /usr/bin/add-tr`},
  ss:{feed:(r,d)=>`printf '%s\n%s\n' '${r}' '${d}' | /usr/bin/add-ssws`},
};

// ===== Jobs =====
const jobs=new Map();
function newJob(){const id=Date.now().toString(36)+Math.random().toString(36).slice(2,8); const em=new EventEmitter(); jobs.set(id,{em,done:false,buf:[]}); return {id,em};}
function finishJob(id){const j=jobs.get(id); if(j){j.done=true; j.em.emit("done",{}); j.buf.push({type:"done"}); setTimeout(()=>jobs.delete(id),5*60*1000);} }
function pushBuf(id,evt){const j=jobs.get(id); if(j) j.buf.push(evt);}
function emitLine(id,line){const j=jobs.get(id); if(!j) return; j.em.emit("line",line); pushBuf(id,{type:"line",data:line});}
function emitBalance(id,amount){const j=jobs.get(id); if(!j) return; j.em.emit("balance",amount); pushBuf(id,{type:"balance",amount});}

const BRAND_LINE="━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
function emitHeader(id,title,sub){emitLine(id,BRAND_LINE); emitLine(id,`CartenzVPN — ${title}`); if(sub)emitLine(id,sub); emitLine(id,BRAND_LINE);}
function emitFooter(id,note="Selesai."){emitLine(id,BRAND_LINE); emitLine(id,note); emitLine(id,BRAND_LINE);}

// ===== Price API =====
app.post("/api/price", authRequired, (req,res)=>{
  const {kind="",days=30,limit=1}=req.body||{}; const d=normalizeDaysFromPreset(days); const amt=priceFor(String(kind||"").toLowerCase(), d, Number(limit||1)); res.json({ok:true, amount:amt, days:d});
});

// ===== Stream endpoint (tahan 5s kalau job belum ada) =====
app.get("/api/stream/job/:id", authRequired, async (req,res)=>{
  const id=req.params.id;
  let job=jobs.get(id), tries=0;
  while(!job && tries<25){ await new Promise(r=>setTimeout(r,200)); job=jobs.get(id); tries++; }
  if(!job) return res.status(404).end("no such job");
  res.setHeader("Content-Type","text/event-stream");
  res.setHeader("Cache-Control","no-cache");
  res.setHeader("Connection","keep-alive");
  res.flushHeaders?.();
  const send=obj=>res.write(`data: ${JSON.stringify(obj)}\n\n`);
  const sendType=(t,extra={})=>send({type:t,...extra});
  for(const evt of job.buf) send(evt);
  const onLine=s=>sendType("line",{data:s});
  const onBal=amt=>sendType("balance",{amount:amt});
  const onDone=()=>sendType("done");
  job.em.on("line",onLine); job.em.on("balance",onBal); job.em.on("done",onDone);
  const hb=setInterval(()=>res.write(": ping\n\n"),15000);
  if(job.done) sendType("done");
  req.on("close",()=>{job.em.off("line",onLine); job.em.off("balance",onBal); job.em.off("done",onDone); clearInterval(hb);});
});

// ===== ADD (SSE) =====
app.post("/api/sse/add/:kind", authRequired, async (req,res)=>{
  const sessUname=req.session.user.username;
  const sessUser=getUser(sessUname)||{username:sessUname,role:"user",balance:0};
  const kind=String(req.params.kind||"").toLowerCase();
  const {id}=newJob(); res.json({jobId:id});
  emitHeader(id,`ADD ${kind.toUpperCase()}`); emitLine(id,"Menjalankan skrip …");
  const raw=[]; const cap=s=>raw.push(s);

  (async ()=>{
    try{
      const fresh=getUser(sessUname)||sessUser;
      if((fresh.role||"user")!=="admin"){
        const saldo=Number(fresh.balance||0);
        if(saldo<PRICE_ADD){ const m=`❌   Saldo tidak cukup (Rp ${saldo.toLocaleString("id-ID")}). Minimal Rp ${PRICE_ADD.toLocaleString("id-ID")}.`; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
      }

      let cmd="", days=30, limit=1;
      if(kind==="ssh"){
        const b=req.body||{}; const sshUser=(b.username||b.remarks||"").trim(); const passRaw=(b.password||"").toString();
        days=parseInt(b.days,10)||30; limit=Number.isFinite(parseInt(b.limit,10))?parseInt(b.limit,10):1;
        if(!/^[a-zA-Z0-9_][a-zA-Z0-9_\-]{1,31}$/.test(sshUser)){ const m="username invalid"; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
        if(days<1 || days>3650){ const m="days out of range"; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
        const pass=passRaw||randPass(); const safePass=pass.replace(/'/g,"'\\''");
        cmd=`printf '%s\n%s\n%s\n%s\n' '${sshUser}' '${safePass}' '${days}' '${limit}' | /usr/bin/usernew`;
      }else{
        const cfg=ADD_MAP[kind]; if(!cfg){ const m="Unsupported kind"; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
        const b=req.body||{}; const remarks=(b.remarks||"").trim(); days=parseInt(b.days,10)||30;
        if(!remarks){ const m="remarks is required"; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
        if(days<1 || days>3650){ const m="days out of range"; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); return; }
        cmd=cfg.feed(remarks,days);
      }

      await shStream(cmd,(line)=>{ const c=line.trim(); if(shouldKeep(c)){ emitLine(id,c); cap(c); } });

      if((fresh.role||"user")!=="admin"){
        let after=Number(fresh.balance||0)-PRICE_ADD; if(after<0) after=0;
        fresh.balance=after; saveUser(fresh); emitBalance(id,after);
        const m=`💰 Saldo dipotong Rp ${PRICE_ADD.toLocaleString("id-ID")}. Sisa saldo: Rp ${after.toLocaleString("id-ID")}`;
        emitLine(id,m); cap(m);
      }

      emitFooter(id); finishJob(id);

      appendHistory(sessUname,{
        ts:Date.now(), kind, days, limit,
        summary: extractSummary(raw),
        links: extractLinks(raw),
        raw
      });

    }catch(e){ const m=`ERROR: ${e.message}`; emitLine(id,m); cap(m); emitFooter(id); finishJob(id); }
  })();
});

// ===== TRIAL (SSE) =====
const trialBusy=new Set();
function todayJakarta(){ return new Date().toLocaleDateString("en-CA",{timeZone:"Asia/Jakarta"}); }
app.post("/api/sse/trial/:kind", authRequired, async (req,res)=>{
  const sessUname=req.session.user.username;
  const kind=String(req.params.kind||"").toLowerCase();
  const {id}=newJob(); res.json({jobId:id});
  emitHeader(id,`TRIAL ${kind.toUpperCase()}`);
  const raw=[]; const say=s=>{emitLine(id,s); raw.push(s);};

  (async ()=>{
    try{
      const u=getUser(sessUname)||{username:sessUname,role:"user",balance:0,lastTrialDate:null};
      const isAdmin=(u.role||"user")==="admin";
      const script=TRIAL_MAP[kind]; if(!script){ say("Unsupported kind"); emitFooter(id); finishJob(id); return; }

      if(isAdmin){
        say("👑 Mode admin: trial tidak dibatasi harian."); say("Membuat trial …");
        await shStream(script,(l)=>say(l)); emitFooter(id); finishJob(id);
        appendHistory(sessUname,{ts:Date.now(),kind,days:1,limit:1,summary:extractSummary(raw),links:extractLinks(raw),raw,trial:true});
        return;
      }

      if(trialBusy.has(sessUname)){ say("❗ ️ Trial sedang diproses, tunggu sampai selesai."); emitFooter(id); finishJob(id); return; }
      trialBusy.add(sessUname);
      try{
        const today=todayJakarta();
        if(u.lastTrialDate===today){ say("❌  Trial hari ini sudah digunakan. Coba lagi besok."); emitFooter(id); finishJob(id); return; }
        u.lastTrialDate=today; saveUser(u);
        say("Membuat trial …");
        await shStream(script,(l)=>say(l));
        say("✅  Trial berhasil. Anda hanya bisa membuat 1 trial per hari.");
        emitFooter(id); finishJob(id);
        appendHistory(sessUname,{ts:Date.now(),kind,days:1,limit:1,summary:extractSummary(raw),links:extractLinks(raw),raw,trial:true});
      } finally { trialBusy.delete(sessUname); }
    }catch(e){ say(`ERROR: ${e.message}`); emitFooter(id); finishJob(id); }
  })();
});

// ===== Ekstraksi sederhana =====
function extractSummary(lines=[]){
  const pick=re=>{const m=lines.map(l=>l.match(re)).find(Boolean); return m?m[1]:undefined;};
  const username=pick(/^\s*Username\s*:\s*(\S+)/i) || pick(/^\s*Remarks\s*:\s*(\S+)/i);
  const expired =pick(/^\s*Expired(?:\s*On)?\s*:\s*(.+)$/i);
  const host    =pick(/^\s*(?:IP|Host|Host\/IP)\s*:\s*(\S+)/i);
  const pass    =pick(/^\s*Password\s*:\s*(\S+)/i);
  return { username, remarks: username, expired, host, password: pass };
}
function extractLinks(lines=[]){
  const links=[]; for(const l of lines){ const m=l.match(/\b(vmess|vless|trojan|ss):\/\/\S+/i); if(m) links.push(m[0]); }
  return links;
}

// ===== Accounts (tetap) & Admin =====
async function listSSHAccounts(){
  const cmd=`awk -F: '($3>=1000)&&($7=="/bin/false"||$7=="/usr/sbin/nologin"){print $1}' /etc/passwd | while read u; do exp=$(chage -l "$u" | awk -F": " "/Account expires/{print \\$2}"); echo "$u|$exp"; done`;
  const out=await sh(cmd).catch(()=> ""); const rows=(out||"").split("\n").filter(Boolean);
  return rows.map(r=>{const [user,exp]=r.split("|"); return {user,exp:(exp||"").trim()};});
}
function fileExists(p){ try{fs.accessSync(p,fs.constants.X_OK);return true;}catch{return false;} }
function parseXrayAccounts(){ const r={vmess:[],vless:[],trojan:[],ss:[]}; let txt=""; try{txt=fs.readFileSync("/etc/xray/config.json","utf8");}catch{return r;} /* (pars sederhana dibiarkan) */ return r; }

app.get("/api/accounts", authRequired, async (req,res)=>{ try{ const ssh=await listSSHAccounts().catch(()=>[]); res.json({ssh,vmess:[],vless:[],trojan:[],ss:[]}); }catch(e){ res.status(500).json({error:e.message}); }});
app.delete("/api/accounts/:kind/:name", authRequired, async (req,res)=>{ try{ const kind=String(req.params.kind||"").toLowerCase(); const name=String(req.params.name||"").trim(); if(!name) return res.status(400).json({error:"name required"}); if(kind==="ssh"){ const out=await sh(`pkill -KILL -u '${name}' 2>/dev/null || true; userdel -f '${name}' && echo "deleted"`); return res.json({ok:true,output:out}); } const DEL={"/usr/bin/del-ws":0}; return res.status(501).json({error:"delete-script not found"}); }catch(e){ res.status(500).json({error:e.message}); }});

app.get("/api/admin/users", authRequired, adminRequired, (req,res)=>{ const users=readUsers().map(u=>({username:u.username,role:u.role||"user",balance:u.balance||0,lastTrialDate:u.lastTrialDate||null})); res.json({users}); });
app.post("/api/admin/create-user", authRequired, adminRequired, (req,res)=>{ const {username="",password="",role="user",balance=0}=req.body||{}; if(!/^[a-zA-Z0-9_][a-zA-Z0-9_\-]{1,31}$/.test(username)) return res.status(400).json({error:"username invalid"}); const users=readUsers(); if(users.some(u=>u.username===username)) return res.status(400).json({error:"username exists"}); const passhash=bcrypt.hashSync(password||"changeme123",12); users.push({username,passhash,role,balance:Number(balance)||0,lastTrialDate:null}); writeUsers(users); res.json({ok:true}); });
app.post("/api/admin/add-balance", authRequired, adminRequired, (req,res)=>{ const {username="",amount=0}=req.body||{}; const users=readUsers(); const i=users.findIndex(u=>u.username===username); if(i<0) return res.status(404).json({error:"user not found"}); users[i].balance=Number(users[i].balance||0)+Math.max(0,Number(amount)||0); writeUsers(users); res.json({ok:true,balance:users[i].balance}); });

// ===== Riwayat untuk my.html =====
app.get("/api/my-accounts", authRequired, (req,res)=>{ const items=readHistory(req.session.user.username, 400); res.json({items}); });

// ===== Health & start =====
app.get("/api/ping",(_req,res)=>res.json({ok:true}));
ensureUsers();
app.listen(PORT,()=>console.log(`[panel] listening on :${PORT}`));
