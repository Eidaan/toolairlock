"""The approval console page. One file, no build step, no external requests."""

CONSOLE_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>toolairlock console</title>
<style>
:root{--bg:#f5f6f7;--panel:#fff;--ink:#14171a;--dim:#5d6670;--line:#e3e6ea;--ok:#127a4a;--warn:#a86200;--bad:#b4232c;
--accent:#2346d8;--chip:#eef1f4;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0e1013;--panel:#16191d;--ink:#e8eaed;--dim:#98a1ab;--line:#262b31;
--ok:#45c08a;--warn:#e0a040;--bad:#ef5f66;--accent:#7b93ff;--chip:#20252b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:14px/1.45 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{position:sticky;top:0;z-index:2;background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(10px);
border-bottom:1px solid var(--line);padding:14px 20px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
h1{font-size:16px;margin:0;letter-spacing:.2px}h1 span{color:var(--dim);font-weight:500}
main{max-width:1080px;margin:0 auto;padding:20px;display:grid;gap:18px}
section{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:16px 18px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);margin:0 0 12px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;background:var(--chip);font-size:12px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok)}.dot.warn{background:var(--warn)}.dot.bad{background:var(--bad)}
.card{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:10px;animation:in .25s ease}
@keyframes in{from{opacity:0;transform:translateY(4px)}to{opacity:1}}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.grow{flex:1}
pre{margin:8px 0 0;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;
background:var(--chip);border-radius:10px;padding:10px;max-height:260px;overflow:auto}
button{font:inherit;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:999px;padding:6px 14px;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{color:var(--bad)}
button:disabled{opacity:.5;cursor:default}
input{font:inherit;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:999px;padding:6px 12px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-weight:500}.muted{color:var(--dim)}.e-read{color:var(--ok)}.e-write{color:var(--accent)}
.e-external{color:var(--warn)}.e-destructive{color:var(--bad)}.log{font:12px/1.6 ui-monospace,Menlo,monospace;max-height:300px;overflow:auto}
.empty{color:var(--dim);padding:6px 0}#gate{max-width:420px;margin:12vh auto;text-align:center}
</style>
</head>
<body>
<div id="gate" hidden><h1>toolairlock console</h1><p class="muted">Paste the console key (printed by the gateway and saved in its runtime file).</p>
<div class="row" style="justify-content:center"><input id="keyin" type="password" placeholder="console key" size="30"><button class="primary" id="keybtn">Open</button></div></div>
<div id="app" hidden>
<header><h1>toolairlock <span>gateway console</span></h1><span id="mode" class="pill"></span><span id="servers" class="muted"></span>
<span class="grow"></span><label class="muted">Approving as <input id="who" size="12"></label><button id="kill" class="danger"></button></header>
<main>
<section><h2>Waiting for approval</h2><div id="pending"></div></section>
<section><h2>Needs review</h2><div id="review"></div></section>
<section><h2>Tools</h2><table><thead><tr><th>Tool</th><th>Effect</th><th>Approval</th><th>Status</th></tr></thead><tbody id="tools"></tbody></table></section>
<section><h2>Recent activity</h2><div id="log" class="log"></div></section>
</main></div>
<script>
const $=s=>document.querySelector(s);let KEY=sessionStorage.getItem("airlock-key")||"";
const h=location.hash.match(/k=([^&]+)/);if(h){KEY=decodeURIComponent(h[1]);sessionStorage.setItem("airlock-key",KEY);history.replaceState(null,"",location.pathname)}
$("#who").value=localStorage.getItem("airlock-who")||"";$("#who").onchange=e=>localStorage.setItem("airlock-who",e.target.value);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,body){const r=await fetch(path,{method:body?"POST":"GET",headers:{"X-Airlock-Key":KEY,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
if(r.status===401){gate();throw new Error("key")}const j=await r.json();if(!r.ok)alert(j.error||r.status);return j}
function gate(){$("#app").hidden=true;$("#gate").hidden=false}
$("#keybtn").onclick=()=>{KEY=$("#keyin").value.trim();sessionStorage.setItem("airlock-key",KEY);$("#gate").hidden=true;tick()};
const who=()=>$("#who").value.trim()||"console-user";
async function decide(ref,approve){const reason=approve?"":prompt("Reason for rejecting (optional)")||"";await api("/api/decide",{ref,approve,approver:who(),reason});tick()}
async function accept(tool){if(!confirm("Accept the current definition of "+tool+"? Read it first."))return;await api("/api/accept-tool",{tool,approver:who()});tick()}
async function untaint(actor){await api("/api/untaint",{actor,approver:who()});tick()}
let S=null;$("#kill").onclick=async()=>{const on=!S.kill_switch;if(on&&!confirm("Stop every action with side effects?"))return;await api("/api/kill",{engage:on,reason:"console: "+who()});tick()};
function render(s){S=s;$("#app").hidden=false;$("#gate").hidden=true;
const dot=s.kill_switch?"bad":s.mode==="live"?"":"warn";$("#mode").innerHTML=`<span class="dot ${dot}"></span>${s.kill_switch?"kill switch on":esc(s.mode)}`;
$("#kill").textContent=s.kill_switch?"Release kill switch":"Kill switch";
$("#servers").textContent=s.servers.map(x=>x.name+(x.ready?"":" (down)")).join(" · ");
$("#pending").innerHTML=s.pending.length?s.pending.map(p=>{const ok=p.approvals.filter(a=>a.approved).map(a=>a.approver);
return `<div class="card"><div class="row"><b>${esc(p.tool)}</b><span class="pill e-${esc(p.effect)}">${esc(p.effect)}</span><span class="pill">${esc(p.approval)} · ${ok.length}/${p.required}</span>
<span class="muted">by ${esc(p.actor)} · ref ${esc(p.ref)} · expires in ${p.expires_in_seconds}s</span><span class="grow"></span>
<button class="primary" onclick="decide('${esc(p.ref)}',true)">Approve</button><button class="danger" onclick="decide('${esc(p.ref)}',false)">Reject</button></div>
${ok.length?`<div class="muted">approved by ${esc(ok.join(", "))}</div>`:""}<pre>${esc(JSON.stringify(p.summary,null,2))}</pre></div>`}).join(""):`<div class="empty">Nothing is waiting.</div>`;
const rev=s.tools.filter(t=>["changed","quarantined","unpinned"].includes(t.status));
const taint=s.tainted.map(a=>`<div class="card"><div class="row"><b>${esc(a)}</b><span class="pill e-destructive">tainted</span><span class="muted">read content that looked like an injection; its writes now need a person</span><span class="grow"></span><button onclick="untaint('${esc(a)}')">Clear</button></div></div>`).join("");
$("#review").innerHTML=(rev.map(t=>`<div class="card"><div class="row"><b>${esc(t.name)}</b><span class="pill e-destructive">${esc(t.status)}</span><span class="muted">${esc(t.reason)}</span><span class="grow"></span><button onclick="accept('${esc(t.name)}')">Accept</button></div>
<pre>${esc(t.description)}${t.findings.length?"\n\n"+esc(t.findings.map(f=>f.kind+": "+f.detail).join("\n")):""}</pre></div>`).join("")+taint)||`<div class="empty">Nothing to review.</div>`;
$("#tools").innerHTML=s.tools.map(t=>`<tr><td>${esc(t.name)}<div class="muted">${esc(t.server)}</div></td><td class="e-${esc(t.effect)}">${esc(t.effect)}</td><td>${esc(t.approval||"default")}</td><td>${esc(t.status)}</td></tr>`).join("");
$("#log").innerHTML=s.recent.slice().reverse().map(r=>`<div><span class="muted">${new Date(r.ts*1000).toLocaleTimeString()}</span> ${esc(r.event)} ${esc(r.tool||"")} ${esc(r.approver||"")} ${esc(r.code||r.status||"")}</div>`).join("")}
async function tick(){if(!KEY)return gate();try{render(await api("/api/state"))}catch(e){}}
tick();setInterval(tick,1500);
</script>
</body>
</html>
"""
