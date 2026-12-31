require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const db = new Database(path.join(__dirname, "nexus.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, instructions TEXT NOT NULL, model TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, key_hash TEXT NOT NULL, prefix TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS usage (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, endpoint TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS conversations (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, agent_id TEXT, messages TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/v1", rateLimit({windowMs: 60_000, max: 60, standardHeaders: true, legacyHeaders: false}));
app.use("/api", rateLimit({windowMs: 60_000, max: 120, standardHeaders: true, legacyHeaders: false}));

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const random = n => crypto.randomBytes(n).toString("hex");
const cookieOptions = {httpOnly:true, sameSite:"strict", secure:process.env.COOKIE_SECURE==="true", path:"/"};
function userSession(req, res, next) {
  const token = (req.headers.cookie || "").split(";").map(x=>x.trim()).find(x=>x.startsWith("nexus_session="))?.slice(14);
  if (!token) return res.status(401).json({error:"Sign in required"});
  const row = db.prepare("SELECT users.id, users.email FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?").get(sha(decodeURIComponent(token)), Date.now());
  if (!row) return res.status(401).json({error:"Session expired"});
  req.user=row; next();
}
function apiAuth(req,res,next) {
  const token=(req.headers.authorization||"").replace(/^Bearer\\s+/i,"");
  if(!token) return res.status(401).json({error:{message:"Missing bearer API key",type:"authentication_error"}});
  const rows=db.prepare("SELECT * FROM api_keys WHERE revoked=0").all();
  const found=rows.find(r=>crypto.timingSafeEqual(Buffer.from(r.key_hash,"hex"),Buffer.from(sha(token),"hex")));
  if(!found) return res.status(401).json({error:{message:"Invalid API key",type:"authentication_error"}});
  req.apiUser={id:found.user_id}; next();
}
async function callModel(messages, model) {
  const key=process.env.AI_API_KEY;
  if(!key) {
    const last=messages.filter(m=>m.role==="user").at(-1)?.content || "your message";
    return {content:`Nexus AI demo mode is active. I received: "${String(last).slice(0,500)}"\n\nConnect an OpenAI-compatible provider by setting AI_BASE_URL, AI_API_KEY and AI_MODEL in your environment, then restart the server.`, model:"nexus-demo"};
  }
  const base=(process.env.AI_BASE_URL||"https://api.openai.com/v1").replace(/\\/$/,"");
  const response=await fetch(base+"/chat/completions",{method:"POST",headers:{"Authorization":`Bearer ${key}`,"Content-Type":"application/json"},body:JSON.stringify({model:model||process.env.AI_MODEL||"gpt-4o-mini",messages,temperature:0.7})});
  const data=await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error?.message || `Provider returned ${response.status}`);
  return {content:data.choices?.[0]?.message?.content || "No response returned.",model:data.model||model};
}
app.get("/api/status",(req,res)=>res.json({configured:!!process.env.AI_API_KEY,provider:process.env.AI_API_KEY?(process.env.AI_BASE_URL||"OpenAI-compatible provider"):"Demo mode",model:process.env.AI_MODEL||"gpt-4o-mini"}));
app.get("/api/setup-status",(req,res)=>res.json({setup:!!db.prepare("SELECT id FROM users LIMIT 1").get()}));
app.post("/api/setup",async(req,res)=>{
  if(db.prepare("SELECT id FROM users LIMIT 1").get()) return res.status(403).json({error:"Initial setup has already been completed"});
  const {email,password}=req.body||{};
  if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email||"")||typeof password!=="string"||password.length<10) return res.status(400).json({error:"Enter a valid email and a password of at least 10 characters"});
  const info=db.prepare("INSERT INTO users(email,password_hash) VALUES(?,?)").run(email.toLowerCase(),await bcrypt.hash(password,12));
  createSession(info.lastInsertRowid,res); res.json({ok:true});
});
function createSession(userId,res){const token=random(32);db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").run(sha(token),userId,Date.now()+7*86400000);res.cookie("nexus_session",token,{...cookieOptions,maxAge:7*86400000});}
app.post("/api/login",async(req,res)=>{
 const {email,password}=req.body||{}; const u=db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").toLowerCase());
 if(!u||!await bcrypt.compare(password||"",u.password_hash)) return res.status(401).json({error:"Incorrect email or password"});
 createSession(u.id,res);res.json({ok:true});
});
app.post("/api/logout",(req,res)=>{const t=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("nexus_session="))?.slice(14);if(t)db.prepare("DELETE FROM sessions WHERE token_hash=?").run(sha(decodeURIComponent(t)));res.clearCookie("nexus_session",cookieOptions);res.json({ok:true});});
app.get("/api/me",userSession,(req,res)=>res.json({id:req.user.id,email:req.user.email}));
app.get("/api/dashboard",userSession,(req,res)=>{
 const agents=db.prepare("SELECT COUNT(*) n FROM agents WHERE user_id=?").get(req.user.id).n;
 const keys=db.prepare("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND revoked=0").get(req.user.id).n;
 const requests=db.prepare("SELECT COUNT(*) n FROM usage WHERE user_id=?").get(req.user.id).n;
 res.json({agents,keys,requests,mode:process.env.AI_API_KEY?"live":"demo",model:process.env.AI_MODEL||"gpt-4o-mini"});
});
app.get("/api/agents",userSession,(req,res)=>res.json(db.prepare("SELECT id,name,instructions,model,created_at FROM agents WHERE user_id=? ORDER BY created_at DESC").all(req.user.id)));
app.post("/api/agents",userSession,(req,res)=>{
 const {name,instructions,model}=req.body||{}; if(!name?.trim()||!instructions?.trim())return res.status(400).json({error:"Name and instructions are required"});
 const id=random(12);db.prepare("INSERT INTO agents(id,user_id,name,instructions,model) VALUES(?,?,?,?,?)").run(id,req.user.id,name.trim().slice(0,60),instructions.trim().slice(0,8000),model||process.env.AI_MODEL||"gpt-4o-mini");res.json({id});
});
app.delete("/api/agents/:id",userSession,(req,res)=>{db.prepare("DELETE FROM agents WHERE id=? AND user_id=?").run(req.params.id,req.user.id);res.json({ok:true});});
app.post("/api/agent-chat",userSession,async(req,res)=>{
 try{const {agentId,message}=req.body||{};if(!message?.trim())return res.status(400).json({error:"Message required"});
 const a=db.prepare("SELECT * FROM agents WHERE id=? AND user_id=?").get(agentId,req.user.id);if(!a)return res.status(404).json({error:"Agent not found"});
 const messages=[{role:"system",content:a.instructions},{role:"user",content:message.slice(0,12000)}];const out=await callModel(messages,a.model);
 db.prepare("INSERT INTO usage(user_id,endpoint) VALUES(?,?)").run(req.user.id,"agent-chat");res.json(out);
 }catch(e){res.status(502).json({error:e.message});}
});
app.get("/api/keys",userSession,(req,res)=>res.json(db.prepare("SELECT id,name,prefix,created_at,revoked FROM api_keys WHERE user_id=? ORDER BY created_at DESC").all(req.user.id)));
app.post("/api/keys",userSession,(req,res)=>{
 const name=String(req.body?.name||"My API key").slice(0,60), key="nxt_"+random(28), id=random(10);
 db.prepare("INSERT INTO api_keys(id,user_id,name,key_hash,prefix) VALUES(?,?,?,?,?)").run(id,req.user.id,name,sha(key),key.slice(0,12));res.json({id,key});
});
app.delete("/api/keys/:id",userSession,(req,res)=>{db.prepare("UPDATE api_keys SET revoked=1 WHERE id=? AND user_id=?").run(req.params.id,req.user.id);res.json({ok:true});});

// OpenAI-compatible public API
app.get("/v1/models",apiAuth,(req,res)=>{db.prepare("INSERT INTO usage(user_id,endpoint) VALUES(?,?)").run(req.apiUser.id,"GET /v1/models");res.json({object:"list",data:[{id:process.env.AI_MODEL||"gpt-4o-mini",object:"model",owned_by:"nexus-ai"},{id:"nexus-demo",object:"model",owned_by:"nexus-ai"}]});});
app.post("/v1/chat/completions",apiAuth,async(req,res)=>{
 try{const {messages,model}=req.body||{};if(!Array.isArray(messages)||!messages.length)return res.status(400).json({error:{message:"messages must be a non-empty array",type:"invalid_request_error"}});
 const safe=messages.slice(-30).map(m=>({role:["system","user","assistant"].includes(m.role)?m.role:"user",content:String(m.content||"").slice(0,12000)}));
 const out=await callModel(safe,model);db.prepare("INSERT INTO usage(user_id,endpoint) VALUES(?,?)").run(req.apiUser.id,"POST /v1/chat/completions");
 res.json({id:"chatcmpl_"+random(12),object:"chat.completion",created:Math.floor(Date.now()/1000),model:out.model,choices:[{index:0,message:{role:"assistant",content:out.content},finish_reason:"stop"}]});
 }catch(e){res.status(502).json({error:{message:e.message,type:"provider_error"}});}
});
app.get("/api/docs",(req,res)=>res.json({base:"/v1",models:"GET /v1/models",chat:"POST /v1/chat/completions"}));
app.listen(PORT,()=>console.log(`Nexus AI running on http://localhost:${PORT}`));
