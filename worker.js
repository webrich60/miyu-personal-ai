// MIYU v1.8: LINE webhook verification bridge only. No private data or credentials in source.
// Secrets: LINE_CHANNEL_SECRET, GAS_WEB_APP_URL. Both are set in Workers settings.
const enc = new TextEncoder();
function out(status, text) { return new Response(text, {status, headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}}); }
export default { async fetch(request, env) {
  const u = new URL(request.url);
  if (u.pathname !== '/webhook') return out(404,'Not found');
  if (request.method !== 'POST') return out(405,'Method not allowed');
  if (!/^[a-fA-F0-9]{32}$/.test(env.LINE_CHANNEL_SECRET || '') || !/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(env.GAS_WEB_APP_URL || '')) return out(503,'Not configured');
  try {
    const length=Number(request.headers.get('content-length')||0); if(length>200000)return out(413,'Too large');
    const reader=request.body?.getReader(); if(!reader)return out(400,'Invalid body'); const chunks=[];let size=0;while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>200000){await reader.cancel();return out(413,'Too large');}chunks.push(value);}const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    const signature=request.headers.get('x-line-signature')||'';
    if(!/^[A-Za-z0-9+/]{43}=$/.test(signature))return out(401,'Unauthorized');
    const key=await crypto.subtle.importKey('raw',enc.encode(env.LINE_CHANNEL_SECRET),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    const sig=Uint8Array.from(atob(signature),x=>x.charCodeAt(0));
    if(!await crypto.subtle.verify('HMAC',key,sig,bytes))return out(401,'Unauthorized');
    const payload=JSON.parse(raw); if(!Array.isArray(payload.events)||payload.events.length>20)return out(400,'Invalid event');
    const response=await fetch(env.GAS_WEB_APP_URL,{method:'POST',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify({action:'lineQuestionWebhook',raw,signature}),redirect:'follow'});
    if(!response.ok)return out(503,'Upstream unavailable');
    const result=await response.json(); return result.ok===true?out(200,'OK'):out(503,'Upstream rejected');
  } catch (_) { return out(503,'Unavailable'); }
}};
