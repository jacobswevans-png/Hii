require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = Number(process.env.PORT || 3000);
app.set("trust proxy", 1);

const useSupabase = !!(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
const supabase = useSupabase
  ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    })
  : null;

const sqlite = useSupabase ? null : new Database(path.join(__dirname, "nexus.sqlite"));
if (sqlite) {
  sqlite.pragma("journal_mode = WAL");
  sqlite.exec(\`
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, instructions TEXT NOT NULL, model TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, key_hash TEXT NOT NULL, prefix TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, revoked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS usage (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, endpoint TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS conversations (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, agent_id TEXT, messages TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
  \`);
}

const storage = {
  async hasUsers() {
    if (supabase) { const r = await supabase.from("users").select("id").limit(1); if (r.error) throw r.error; return r.data.length > 0; }
    return !!sqlite.prepare("SELECT id FROM users LIMIT 1").get();
  },
  async createUser(email, passwordHash) {
    if (supabase) { const r = await supabase.from("users").insert({email, password_hash:passwordHash}).select("id").single(); if (r.error) throw r.error; return r.data; }
    const r = sqlite.prepare("INSERT INTO users(email,password_hash) VALUES(?,?)").run(email,passwordHash); return {id:r.lastInsertRowid};
  },
  async getUserByEmail(email) {
    if (supabase) { const r = await supabase.from("users").select("*").eq("email",email).maybeSingle(); if (r.error) throw r.error; return r.data; }
    return sqlite.prepare("SELECT * FROM users WHERE email=?").get(email);
  },
  async createSession(tokenHash,userId,expiresAt) {
    if (supabase) { const r = await supabase.from("sessions").insert({token_hash:tokenHash,user_id:userId,expires_at:expiresAt}); if (r.error) throw r.error; return; }
    sqlite.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").run(tokenHash,userId,expiresAt);
  },
  async getSession(tokenHash,now) {
    if (supabase) { const r = await supabase.from("sessions").select("user_id,users(id,email)").eq("token_hash",tokenHash).gt("expires_at",now).maybeSingle(); if (r.error) throw r.error; return r.data ? {id:r.data.users.id,email:r.data.users.email} : null; }
    return sqlite.prepare("SELECT users.id, users.email FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?").get(tokenHash,now);
  },
  async deleteSession(tokenHash) {
    if (supabase) { const r = await supabase.from("sessions").delete().eq("token_hash",tokenHash); if (r.error) throw r.error; return; }
    sqlite.prepare("DELETE FROM sessions WHERE token_hash=?").run(tokenHash);
  },
  async count(table, filters = {}) {
    if (supabase) {
      let q = supabase.from(table).select("id",{count:"exact",head:true});
      for (const [k,v] of Object.entries(filters)) q = q.eq(k,v);
      const r = await q; if (r.error) throw r.error; return r.count || 0;
    }
    const where = Object.keys(filters).map(k=>k+"=?").join(" AND ");
    const vals = Object.values(filters);
    return sqlite.prepare("SELECT COUNT(*) n FROM "+table+(where?" WHERE "+where:"")).get(...vals).n;
  },
  async listAgents(userId) {
    if (supabase) { const r = await supabase.from("agents").select("id,name,instructions,model,created_at").eq("user_id",userId).order("created_at",{ascending:false}); if (r.error) throw r.error; return r.data; }
    return sqlite.prepare("SELECT id,name,instructions,model,created_at FROM agents WHERE user_id=? ORDER BY created_at DESC").all(userId);
  },
  async getAgent(id,userId) {
    if (supabase) { const r = await supabase.from("agents").select("*").eq("id",id).eq("user_id",userId).maybeSingle(); if (r.error) throw r.error; return r.data; }
    return sqlite.prepare("SELECT * FROM agents WHERE id=? AND user_id=?").get(id,userId);
  },
  async insertAgent(agent) {
    if (supabase) { const r = await supabase.from("agents").insert(agent); if (r.error) throw r.error; return; }
    sqlite.prepare("INSERT INTO agents(id,user_id,name,instructions,model) VALUES(@id,@user_id,@name,@instructions,@model)").run(agent);
  },
  async deleteAgent(id,userId) {
    if (supabase) { const r = await supabase.from("agents").delete().eq("id",id).eq("user_id",userId); if (r.error) throw r.error; return; }
    sqlite.prepare("DELETE FROM agents WHERE id=? AND user_id=?").run(id,userId);
  },
  async listKeys(userId) {
    if (supabase) { const r = await supabase.from("api_keys").select("id,name,prefix,created_at,revoked").eq("user_id",userId).order("created_at",{ascending:false}); if (r.error) throw r.error; return r.data; }
    return sqlite.prepare("SELECT id,name,prefix,created_at,revoked FROM api_keys WHERE user_id=? ORDER BY created_at DESC").all(userId);
  },
  async insertKey(key) {
    if (supabase) { const r = await supabase.from("api_keys").insert(key); if (r.error) throw r.error; return; }
    sqlite.prepare("INSERT INTO api_keys(id,user_id,name,key_hash,prefix) VALUES(@id,@user_id,@name,@key_hash,@prefix)").run(key);
  },
  async findKey(prefix) {
    if (supabase) { const r = await supabase.from("api_keys").select("*").eq("prefix",prefix).eq("revoked",false).maybeSingle(); if (r.error) throw r.error; return r.data; }
    return sqlite.prepare("SELECT * FROM api_keys WHERE prefix=? AND revoked=0").get(prefix);
  },
  async revokeKey(id,userId) {
    if (supabase) { const r = await supabase.from("api_keys").update({revoked:true}).eq("id",id).eq("user_id",userId); if (r.error) throw r.error; return; }
    sqlite.prepare("UPDATE api_keys SET revoked=1 WHERE id=? AND user_id=?").run(id,userId);
  },
  async addUsage(userId,endpoint) {
    if (supabase) { const r = await supabase.from("usage").insert({user_id:userId,endpoint}); if (r.error) throw r.error; return; }
    sqlite.prepare("INSERT INTO usage(user_id,endpoint) VALUES(?,?)").run(userId,endpoint);
  }
};

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"1mb"}));
app.use(express.static(path.join(__dirname,"public")));
app.use("/v1",rateLimit({windowMs:60000,max:60,standardHeaders:true,legacyHeaders:false}));
app.use("/api",rateLimit({windowMs:60000,max:120,standardHeaders:true,legacyHeaders:false}));

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const random = n => crypto.randomBytes(n).toString("hex");
const cookieOptions = {httpOnly:true,sameSite:"strict",secure:process.env.COOKIE_SECURE==="true",path:"/"};

async function userSession(req,res,next) {
  try {
    const token=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("nexus_session="))?.slice(14);
    if(!token) return res.status(401).json({error:"Sign in required"});
    const row=await storage.getSession(sha(decodeURIComponent(token)),Date.now());
    if(!row) return res.status(401).json({error:"Session expired"});
    req.user=row; next();
  } catch(e) { next(e); }
}
async function apiAuth(req,res,next) {
  try {
    const token=(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
    if(!token) return res.status(401).json({error:{message:"Missing bearer API key",type:"authentication_error"}});
    const row=await storage.findKey(token.slice(0,12));
    if(!row || !crypto.timingSafeEqual(Buffer.from(row.key_hash,"hex"),Buffer.from(sha(token),"hex")))
      return res.status(401).json({error:{message:"Invalid API key",type:"authentication_error"}});
    req.apiUser={id:row.user_id}; next();
  } catch(e) { next(e); }
}
async function createSession(userId,res) {
  const token=random(32);
  await storage.createSession(sha(token),userId,Date.now()+7*86400000);
  res.cookie("nexus_session",token,{...cookieOptions,maxAge:7*86400000});
}
async function callModel(messages,model) {
  const key=process.env.AI_API_KEY;
  if(!key) {
    const last=messages.filter(m=>m.role==="user").at(-1)?.content||"your message";
    return {content:\`Nexus AI demo mode is active. I received: "\${String(last).slice(0,500)}"\\n\\nConnect an OpenAI-compatible provider by setting AI_BASE_URL, AI_API_KEY and AI_MODEL in your environment, then restart the server.\`,model:"nexus-demo"};
  }
  const base=(process.env.AI_BASE_URL||"https://api.openai.com/v1").replace(/\/$/,"");
  const response=await fetch(base+"/chat/completions",{method:"POST",headers:{"Authorization":\`Bearer \${key}\`,"Content-Type":"application/json"},body:JSON.stringify({model:model||process.env.AI_MODEL||"gpt-4o-mini",messages,temperature:0.7})});
  const data=await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error?.message||\`Provider returned \${response.status}\`);
  return {content:data.choices?.[0]?.message?.content||"No response returned.",model:data.model||model};
}

app.get("/api/status",(req,res)=>res.json({configured:!!process.env.AI_API_KEY,provider:process.env.AI_API_KEY?(process.env.AI_BASE_URL||"OpenAI-compatible provider"):"Demo mode",model:process.env.AI_MODEL||"gpt-4o-mini",storage:useSupabase?"supabase":"sqlite"}));
app.get("/api/setup-status",async(req,res,next)=>{try{res.json({setup:await storage.hasUsers()});}catch(e){next(e);}});
app.post("/api/setup",async(req,res,next)=>{
  try {
    if(await storage.hasUsers()) return res.status(403).json({error:"Initial setup has already been completed"});
    const {email,password}=req.body||{};
    if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email||"")||typeof password!=="string"||password.length<10)
      return res.status(400).json({error:"Enter a valid email and a password of at least 10 characters"});
    const user=await storage.createUser(email.toLowerCase(),await bcrypt.hash(password,12));
    await createSession(user.id,res); res.json({ok:true});
  } catch(e) { next(e); }
});
app.post("/api/login",async(req,res,next)=>{
  try {
    const {email,password}=req.body||{};
    const u=await storage.getUserByEmail(String(email||"").toLowerCase());
    if(!u||!await bcrypt.compare(password||"",u.password_hash)) return res.status(401).json({error:"Incorrect email or password"});
    await createSession(u.id,res); res.json({ok:true});
  } catch(e) { next(e); }
});
app.post("/api/logout",async(req,res,next)=>{
  try {
    const t=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("nexus_session="))?.slice(14);
    if(t) await storage.deleteSession(sha(decodeURIComponent(t)));
    res.clearCookie("nexus_session",cookieOptions); res.json({ok:true});
  } catch(e) { next(e); }
});
app.get("/api/me",userSession,(req,res)=>res.json({id:req.user.id,email:req.user.email}));
app.get("/api/dashboard",userSession,async(req,res,next)=>{
  try {
    const [agents,keys,requests]=await Promise.all([
      storage.count("agents",{user_id:req.user.id}),
      storage.count("api_keys",{user_id:req.user.id,revoked:false}),
      storage.count("usage",{user_id:req.user.id})
    ]);
    res.json({agents,keys,requests,mode:process.env.AI_API_KEY?"live":"demo",model:process.env.AI_MODEL||"gpt-4o-mini"});
  } catch(e) { next(e); }
});
app.get("/api/agents",userSession,async(req,res,next)=>{try{res.json(await storage.listAgents(req.user.id));}catch(e){next(e);}});
app.post("/api/agents",userSession,async(req,res,next)=>{
  try {
    const {name,instructions,model}=req.body||{};
    if(!name?.trim()||!instructions?.trim()) return res.status(400).json({error:"Name and instructions are required"});
    const id=random(12);
    await storage.insertAgent({id,user_id:req.user.id,name:name.trim().slice(0,60),instructions:instructions.trim().slice(0,8000),model:model||process.env.AI_MODEL||"gpt-4o-mini"});
    res.json({id});
  } catch(e) { next(e); }
});
app.delete("/api/agents/:id",userSession,async(req,res,next)=>{try{await storage.deleteAgent(req.params.id,req.user.id);res.json({ok:true});}catch(e){next(e);}});
app.post("/api/agent-chat",userSession,async(req,res)=>{
  try {
    const {agentId,message}=req.body||{};
    if(!message?.trim()) return res.status(400).json({error:"Message required"});
    const a=await storage.getAgent(agentId,req.user.id);
    if(!a) return res.status(404).json({error:"Agent not found"});
    const out=await callModel([{role:"system",content:a.instructions},{role:"user",content:message.slice(0,12000)}],a.model);
    await storage.addUsage(req.user.id,"agent-chat"); res.json(out);
  } catch(e) { res.status(502).json({error:e.message}); }
});
app.get("/api/keys",userSession,async(req,res,next)=>{try{res.json(await storage.listKeys(req.user.id));}catch(e){next(e);}});
app.post("/api/keys",userSession,async(req,res,next)=>{
  try {
    const name=String(req.body?.name||"My API key").slice(0,60),key="nxt_"+random(28),id=random(10);
    await storage.insertKey({id,user_id:req.user.id,name,key_hash:sha(key),prefix:key.slice(0,12)});
    res.json({id,key});
  } catch(e) { next(e); }
});
app.delete("/api/keys/:id",userSession,async(req,res,next)=>{try{await storage.revokeKey(req.params.id,req.user.id);res.json({ok:true});}catch(e){next(e);}});

app.get("/v1/models",apiAuth,async(req,res,next)=>{
  try { await storage.addUsage(req.apiUser.id,"GET /v1/models"); res.json({object:"list",data:[{id:process.env.AI_MODEL||"gpt-4o-mini",object:"model",owned_by:"nexus-ai"},{id:"nexus-demo",object:"model",owned_by:"nexus-ai"}]}); }
  catch(e) { next(e); }
});
app.post("/v1/chat/completions",apiAuth,async(req,res)=>{
  try {
    const {messages,model}=req.body||{};
    if(!Array.isArray(messages)||!messages.length) return res.status(400).json({error:{message:"messages must be a non-empty array",type:"invalid_request_error"}});
    const safe=messages.slice(-30).map(m=>({role:["system","user","assistant"].includes(m.role)?m.role:"user",content:String(m.content||"").slice(0,12000)}));
    const out=await callModel(safe,model); await storage.addUsage(req.apiUser.id,"POST /v1/chat/completions");
    res.json({id:"chatcmpl_"+random(12),object:"chat.completion",created:Math.floor(Date.now()/1000),model:out.model,choices:[{index:0,message:{role:"assistant",content:out.content},finish_reason:"stop"}]});
  } catch(e) { res.status(502).json({error:{message:e.message,type:"provider_error"}}); }
});
app.get("/api/docs",(req,res)=>res.json({base:"/v1",models:"GET /v1/models",chat:"POST /v1/chat/completions"}));
app.use((err,req,res,next)=>{console.error("Nexus API error:",err);res.status(500).json({error:"Internal server error"});});

app.listen(PORT,()=>console.log(\`Nexus AI running on port \${PORT} using \${useSupabase?"Supabase":"SQLite"} storage\`));
