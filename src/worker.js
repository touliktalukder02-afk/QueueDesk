import { scrypt as nodeScrypt } from 'node:crypto';
import QRCode from '../vendor/QRCode/index.js';
import QRLevel from '../vendor/QRCode/QRErrorCorrectLevel.js';

const enc = new TextEncoder();
const now = () => Date.now();
const fail = (status, message) => Object.assign(new Error(message), {status});
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2,'0')).join('');
const randomHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const token = () => randomHex(24);
const code = () => randomHex(4).toUpperCase();
async function digest(v) { return hex(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(v)))); }
// Cloudflare production limits WebCrypto PBKDF2 to 100,000 iterations.
// Use the native, memory-hard Node-compatible scrypt implementation for new hashes.
// Preserve verification of older PBKDF2 records for backwards compatibility.
const SCRYPT_OPTIONS = {N: 16384, r: 8, p: 1, maxmem: 32 * 1024 * 1024};
function deriveScrypt(value,salt){
 return new Promise((resolve,reject)=>{
  nodeScrypt(value, salt, 32, SCRYPT_OPTIONS,(error,key)=>error?reject(error):resolve(new Uint8Array(key)));
 });
}
async function passwordHash(value){
 const salt = randomHex(16);
 return 'sc1:'+salt+':'+hex(await deriveScrypt(value,salt));
}
function equalHex(actual,stored){
 if(!/^[a-f0-9]{64}$/.test(stored))return false;
 const expected=stored.match(/../g).map(h=>parseInt(h,16));
 let difference=0;for(let i=0;i<32;i++)difference|=actual[i]^expected[i];
 return difference===0;
}
async function verify(value,stored){
 if(typeof value!=='string'||value.length>128||typeof stored!=='string')return false;
 const parts=stored.split(':');
 if(parts.length!==3||!/^[a-f0-9]{32}$/.test(parts[1]))return false;
 if(parts[0]==='sc1')return equalHex(await deriveScrypt(value,parts[1]),parts[2]);
 if(parts[0]==='p2'){
  // Legacy verification: these hashes predate the Cloudflare production fix.
  // If Cloudflare refuses the iteration count, fail closed.
  try {
   const key=await crypto.subtle.importKey('raw',enc.encode(value),'PBKDF2',false,['deriveBits']);
   const result=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(parts[1]),iterations:210000,hash:'SHA-256'},key,256));
   return equalHex(result,parts[2]);
  }catch{return false;}
 }
 return false;
}
const sel=(db,sql,...p)=>db.prepare(sql).bind(...p).first();
const rows=async(db,sql,...p)=>(await db.prepare(sql).bind(...p).all()).results;
const exec=(db,sql,...p)=>db.prepare(sql).bind(...p).run();
const checkName = name=>{if(typeof name!=='string'||!name.trim()||name.trim().length>50)throw fail(400,'Enter a name up to 50 characters.');return name.trim();};
const contact = b => {
 const phone=b.phone==null?'':String(b.phone).trim(),email=b.email==null?'':String(b.email).trim().toLowerCase();
 if(phone&&!/^\+?[0-9 ()-]{7,22}$/.test(phone))throw fail(400,'Enter a valid phone number.');
 if(email&&(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>120))throw fail(400,'Enter a valid email address.');
 return {phone,email};
};
const headers = {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",'Permissions-Policy':'camera=(), microphone=(), geolocation=()'};
function response(data,status=200,ct='application/json') {return new Response(ct==='application/json'?JSON.stringify(data):data,{status,headers:{...headers,'Content-Type':ct}});}
async function body(req){const len=Number(req.headers.get('content-length')||0);if(len>8192)throw fail(413,'Request too large.');const raw=await req.text();if(enc.encode(raw).length>8192)throw fail(413,'Request too large.');try{const v=JSON.parse(raw||'{}');if(!v||Array.isArray(v)||typeof v!=='object')throw 0;return v;}catch{throw fail(400,'Invalid JSON object.');}}
async function limit(db,ip,scope,max,windowMs=60000){
 // Atomic SQL counter: shared by all Worker instances, not an in-memory Map.
 const key=await digest(`${ip}:${scope}`), t=now(), start=t-(t%windowMs);
 const result=await sel(db,`INSERT INTO rate_limits(rate_key,window_start,count) VALUES(?,?,1)
 ON CONFLICT(rate_key) DO UPDATE SET window_start=excluded.window_start,
 count=CASE WHEN rate_limits.window_start=excluded.window_start THEN rate_limits.count+1 ELSE 1 END
 RETURNING count`,key,start);
 if(result.count>max)throw fail(429,'Too many requests. Try again shortly.');
}
async function getQueue(db,id){const q=await sel(db,'SELECT * FROM queues WHERE id=?',id);if(!q)throw fail(404,'Queue not found.');return q;}
async function issue(db,id){const secret=token(),expiresAt=now()+1800000;await exec(db,'INSERT INTO organizer_sessions(token_hash,queue_id,expires_at) VALUES(?,?,?)',await digest(secret),id,expiresAt);return {secret,expiresAt};}
async function authorized(db,id,secret){if(!/^[a-f0-9]{48}$/.test(secret||''))return false;return !!await sel(db,'SELECT 1 FROM organizer_sessions WHERE token_hash=? AND queue_id=? AND expires_at>?',await digest(secret),id,now());}
async function state(db,q,admin,ticket){
 const people=await rows(db,'SELECT * FROM tickets WHERE queue=? ORDER BY number',q.id);
 const waiting=people.filter(t=>t.status==='waiting').sort((a,b)=>a.rank-b.rank||a.number-b.number);
 const current=people.find(t=>t.status==='serving'),done=people.filter(t=>t.status==='done');
 const finished=done.filter(t=>t.started!=null&&t.ended!=null&&t.ended>=t.started);
 const average=finished.length?Math.max(1,Math.round(finished.reduce((s,t)=>s+(t.ended-t.started)/60000,0)/finished.length)):q.minutes;
 const own=people.find(t=>t.id===ticket),position=own?.status==='waiting'?waiting.findIndex(t=>t.id===ticket)+1:null;
 const ahead=position==null?0:position-1+(current?1:0);
 return {id:q.id,name:q.name,minutes:q.minutes,revision:q.revision,accepting:!!q.accepting,waiting:waiting.length,served:done.length,skipped:people.filter(t=>t.status==='skipped').length,current:current?.number||null,average,own:own?{number:own.number,status:own.status,position,ahead,estimate:ahead*average}:null,...(admin?{tickets:[...waiting,...people.filter(t=>t.status!=='waiting')].map(({id,number,name,status,created,started,ended,phone,email,source,contacted})=>({id,number,name,status,created,started,ended,phone,email,source,contacted}))}:{})};
}
async function allocate(db,q,values,source){
 const name=checkName(values.name),{phone,email}=contact(values),id=token();
 // Both counter updates and INSERT are committed atomically in a D1 batch.
 // If the queue is closed, first statement does not increment and validation below fails.
 const batch=await db.batch([
  db.prepare('UPDATE queues SET next_number=next_number+1,next_rank=next_rank+1,revision=revision+1 WHERE id=? AND accepting=1 RETURNING next_number-1 AS number,next_rank-1 AS rank').bind(q.id),
  db.prepare(`INSERT INTO tickets(id,queue,number,name,status,created,rank,phone,email,source)
 SELECT ?,id,next_number-1,?,'waiting',?,next_rank-1,?,?,? FROM queues WHERE id=? AND accepting=1`).bind(id,name,now(),phone,email,source,q.id)
 ]);
 if(!batch[0].results.length||!batch[1].meta?.changes)throw fail(409,'Queue is closed to new visitors.');
 return id;
}
async function reorder(db,q,b){
 if(typeof b.ticketId!=='string'||!Number.isInteger(b.position)||!Number.isInteger(b.revision)||b.position<1)throw fail(400,'Enter a valid ticket and queue position.');
 if(b.revision!==q.revision)throw fail(409,'Queue changed. Refresh and try again.');
 const waiting=await rows(db,"SELECT id FROM tickets WHERE queue=? AND status='waiting' ORDER BY rank,number",q.id);
 const old=waiting.findIndex(t=>t.id===b.ticketId);
 if(old<0)throw fail(409,'Only waiting tickets can be moved.');
 if(b.position>waiting.length)throw fail(400,'Position is outside the waiting queue.');
 if(old===b.position-1)return;
 const [moved]=waiting.splice(old,1);waiting.splice(b.position-1,0,moved);
 // Conditional bump rejects stale client revisions. Rank update is a batch.
 const bump=await exec(db,'UPDATE queues SET revision=revision+1 WHERE id=? AND revision=?',q.id,b.revision);
 if(!bump.meta.changes)throw fail(409,'Queue changed. Refresh and try again.');
 await db.batch(waiting.map((t,i)=>db.prepare("UPDATE tickets SET rank=? WHERE queue=? AND id=? AND status='waiting'").bind(i+1,q.id,t.id)));
}
async function action(db,q,b){
 const a=b.action,first=await sel(db,"SELECT * FROM tickets WHERE queue=? AND status='waiting' ORDER BY rank,number LIMIT 1",q.id),
 serving=await sel(db,"SELECT * FROM tickets WHERE queue=? AND status='serving'",q.id),stamp=now();
 if(a==='add')return allocate(db,q,b,'walk-in');
 if(a==='reorder')return reorder(db,q,b);
 if(a==='edit'||a==='contact'||a==='restore'){
  const ticket=await sel(db,'SELECT * FROM tickets WHERE id=? AND queue=?',b.ticketId,q.id);
  if(!ticket)throw fail(404,'Ticket not found.');
  if(a==='edit'){
   const name=checkName(b.name),{phone,email}=contact(b);
   await exec(db,'UPDATE tickets SET name=?,phone=?,email=? WHERE id=?',name,phone,email,ticket.id);
  }else if(a==='contact'){
   if(!['called','unreachable','returned','none'].includes(b.outcome))throw fail(400,'Invalid contact outcome.');
   await exec(db,'UPDATE tickets SET contacted=? WHERE id=?',b.outcome==='none'?null:b.outcome,ticket.id);
  }else{
   if(ticket.status!=='skipped')throw fail(409,'Only skipped tickets can return.');
   await db.batch([db.prepare('UPDATE queues SET next_rank=next_rank+1 WHERE id=?').bind(q.id),db.prepare("UPDATE tickets SET status='waiting',rank=(SELECT next_rank-1 FROM queues WHERE id=?),started=NULL,ended=NULL WHERE id=?").bind(q.id,ticket.id)]);
  }
  await exec(db,'UPDATE queues SET revision=revision+1 WHERE id=?',q.id);return;
 }
 if(a==='next'){
  if(serving)throw fail(409,'Complete or skip the current ticket first.');if(!first)throw fail(409,'No waiting tickets.');
  const r=await exec(db,"UPDATE tickets SET status='serving',started=? WHERE id=? AND status='waiting' AND NOT EXISTS(SELECT 1 FROM tickets WHERE queue=? AND status='serving')",stamp,first.id,q.id);
  if(!r.meta.changes)throw fail(409,'Queue changed. Refresh and try again.');
 }else if(a==='done'||a==='skip'){
  if(!serving)throw fail(409,'No ticket is being served.');
  const r=await exec(db,"UPDATE tickets SET status=?,ended=? WHERE id=? AND status='serving'",a==='done'?'done':'skipped',stamp,serving.id);
  if(!r.meta.changes)throw fail(409,'Queue changed. Refresh and try again.');
 }else if(a==='toggle'){await exec(db,'UPDATE queues SET accepting=1-accepting,revision=revision+1 WHERE id=?',q.id);return;}
 else throw fail(400,'Unknown action.');
 await exec(db,'UPDATE queues SET revision=revision+1 WHERE id=?',q.id);
}
export default {
 async scheduled(event,env){
  const cutoff=Date.now()-2*86400000;
  await env.DB.batch([env.DB.prepare("DELETE FROM rate_limits WHERE window_start<?").bind(cutoff),env.DB.prepare("DELETE FROM organizer_sessions WHERE expires_at<?").bind(Date.now())]);
 },
 async fetch(request,env){
  try{
   const u=new URL(request.url),p=u.pathname,method=request.method,db=env.DB;
   if(p==='/health'&&method==='GET')return response({ok:true});
   if(p==='/api/qr'&&method==='GET'){
    const value=u.searchParams.get('value')||'';
    if(value.length>250||!/^https?:\/\//.test(value))throw fail(400,'Invalid QR URL.');
    const qr=new QRCode(-1,QRLevel.L);qr.addData(value);qr.make();const n=qr.getModuleCount();let rect='';
    for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(qr.isDark(y,x))rect+=`M${x+4},${y+4}h1v1h-1z`;
    return response(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n+8} ${n+8}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path d="${rect}" fill="black"/></svg>`,200,'image/svg+xml');
   }
   if(!p.startsWith('/api/'))return env.ASSETS.fetch(request);
   if(method==='POST'){
    // A database-backed limiter prevents bypass via Worker instance changes.
    const ip=request.headers.get('CF-Connecting-IP')||'unknown';
    await limit(db,ip,'post',100);
   }
   if(p==='/api/queues'&&method==='POST'){
    const ip=request.headers.get('CF-Connecting-IP')||'unknown';await limit(db,ip,'create',5,3600000);
    const b=await body(request),name=typeof b.name==='string'?b.name.trim():'',minutes=b.minutes,password=b.password;
    if(!name||name.length>80||!Number.isInteger(minutes)||minutes<1||minutes>60)throw fail(400,'Enter a queue name and 1–60 minutes.');
    if(typeof password!=='string'||password.length<10||password.length>128)throw fail(400,'Organizer password must be 10–128 characters.');
    const recovery=randomHex(16).toUpperCase(),pw=await passwordHash(password),rh=await passwordHash(recovery);
    let id;for(let i=0;i<5;i++){id=code();try{await exec(db,'INSERT INTO queues(id,name,minutes,created,password_hash,recovery_hash) VALUES(?,?,?,?,?,?)',id,name,minutes,now(),pw,rh);break;}catch(err){if(i===4)throw err;}}
    const session=await issue(db,id);return response({id,...session,recovery},201);
   }
   const m=p.match(/^\/api\/queues\/([A-F0-9]{8})(?:\/(join|action|login|recover|logout))?$/);
   if(!m)throw fail(404,'Not found.');
   const q=await getQueue(db,m[1]),endpoint=m[2],adminKey=request.headers.get('x-admin-key'),ticket=request.headers.get('x-ticket-key');
   const ip=request.headers.get('CF-Connecting-IP')||'unknown';
   if(method==='POST'&&(endpoint==='login'||endpoint==='recover')){
    await limit(db,ip,`auth:${q.id}`,8,60000);
    await limit(db,ip,`auth-hour:${q.id}`,40,3600000);
   }
   if(method==='POST'&&endpoint==='login'){
    const b=await body(request);if(!await verify(b.password,q.password_hash))throw fail(403,'Invalid organizer password.');
    return response(await issue(db,q.id));
   }
   if(method==='POST'&&endpoint==='recover'){
    const b=await body(request);if(typeof b.password!=='string'||b.password.length<10||b.password.length>128)throw fail(400,'Choose a password of 10–128 characters.');
    if(!await verify(String(b.recovery||'').trim().toUpperCase(),q.recovery_hash))throw fail(403,'Invalid recovery code.');
    const recovery=randomHex(16).toUpperCase(),pw=await passwordHash(b.password),rh=await passwordHash(recovery);
    await db.batch([db.prepare('UPDATE queues SET password_hash=?,recovery_hash=? WHERE id=?').bind(pw,rh,q.id),db.prepare('DELETE FROM organizer_sessions WHERE queue_id=?').bind(q.id)]);
    return response({...await issue(db,q.id),recovery});
   }
   if(method==='POST'&&endpoint==='logout'){
    await body(request);if(/^[a-f0-9]{48}$/.test(adminKey||''))await exec(db,'DELETE FROM organizer_sessions WHERE token_hash=? AND queue_id=?',await digest(adminKey),q.id);
    return response({ok:true});
   }
   if(method==='GET'&&!endpoint)return response(await state(db,q,await authorized(db,q.id,adminKey),ticket));
   if(method==='POST'&&endpoint==='join'){
    await limit(db,ip,`join:${q.id}`,12,60000);
    if(ticket&&await sel(db,"SELECT id FROM tickets WHERE queue=? AND id=? AND status IN ('waiting','serving')",q.id,ticket))throw fail(409,'You already have an active ticket.');
    const id=await allocate(db,q,await body(request),'online');return response({ticket:id},201);
   }
   if(method==='POST'&&endpoint==='action'){
    if(!await authorized(db,q.id,adminKey))throw fail(403,'Organizer session expired or access denied. Sign in again.');
    await limit(db,ip,`action:${q.id}`,60,60000);
    const b=await body(request);await action(db,q,b);
    return response(await state(db,await getQueue(db,q.id),true,ticket));
   }
   throw fail(405,'Method not allowed.');
  }catch(error){if(!error.status)console.error('QueueDesk worker error',error);return response({error:error.status?error.message:'Server error.'},error.status||500);}
 }
};
