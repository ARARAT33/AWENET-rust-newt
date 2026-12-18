const view=document.getElementById("view"),title=document.getElementById("pageTitle"),navs=[...document.querySelectorAll(".nav")];
navs.forEach(n=>{const label=n.querySelector("span")?.textContent?.trim();if(label){n.title=label;n.setAttribute("aria-label",label)}});
const pages={dashboard:["Home","Everything important in one place"],browser:["Browser","Open AWE sites and the web in a separate browser view"],node:["My Node","Your identity, runtime and listening endpoint"],network:["NODESMAP","Public node identities and network links"],federation:["NODE Dashboard","Manage nodes, groups, servers and data centres"],storage:["Storage","Local and distributed data plane"],messenger:["Messenger","Peer-to-peer messaging"],communities:["Groups & Channels","Real peer communities over AWE transport"],store:["AWEStore","AWE modules and services"],security:["Security","Identity, transport and trust"],diagnostics:["Developer","Diagnostics, runtime inspection and verified packages"],settings:["Settings","Application configuration"],onecoin:["ONEBANK / ONECOIN","Network economy and contribution ledger"],awework:["AWEWORK","Connected productivity workspace"]};
let live={status:"starting",node_id:"loading",node_address:"loading",transport:"loading",ui:"connecting",peers:[],node:{},storage:{},security:{},passkeys:{},federation:{},manifests:null,storageHealth:null,verifierNet:null,gossipMetrics:null,topology:null,resourceLimits:null,identityPeers:null,policy:null,lastUpdated:null};

function apiBase(){
 const tauriRuntime=!!(window.__TAURI_INTERNALS__||window.__TAURI__)||
  location.protocol==="tauri:"||location.hostname==="tauri.localhost";
 if(tauriRuntime)return "http://127.0.0.1:41800";
 if(location.protocol==="http:"||location.protocol==="https:")return location.origin;
 return "http://127.0.0.1:41800";
}
// Shared runtime bridge: every desktop module uses the same local-node origin and request contract.
window.AWEUI = window.AWEUI || {};
window.AWEUI.apiBase = apiBase;
window.AWEUI.request = async function(path, options={}) {
 const method=String(options.method||"GET").toUpperCase();
 const retryable=method==="GET";
 const controller=new AbortController();
 const timer=setTimeout(()=>controller.abort(),12000);
 let lastError=null;
 try {
  for(let attempt=0;attempt<(retryable?7:1);attempt++){
   try{
    const response=await fetch(apiBase()+path,{...options,signal:controller.signal,cache:"no-store"});
    const body=await response.text();
    if(!response.ok){const error=new Error(body||("HTTP "+response.status));error.status=response.status;throw error;}
    try{return JSON.parse(body)}catch(_){throw new Error("Invalid API response")}
   }catch(error){
    lastError=error;
    if(error.name==="AbortError")throw new Error("AWENET node request timed out");
    if(!retryable||attempt===6||error.status||error instanceof SyntaxError)throw error;
    await new Promise(resolve=>setTimeout(resolve,350));
   }
  }
  throw lastError||new Error("AWENET node is unavailable");
 } finally {clearTimeout(timer)}
}
async function api(path,options={}){
 return window.AWEUI.request(path,options);
}
const call={pc:null,id:null,remote:null,last:0,seen:new Set(),active:false};
let activeBrowserObjectUrl=null;
async function sendCallSignal(type,data){
 if(!call.remote||!call.id)return;
 await api("/api/call/signal",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({recipient:call.remote,call_id:call.id,signal_type:type,data:JSON.stringify(data)})});
}
async function startCall(kind){
 const remote=document.getElementById("callRecipient")?.value.trim();
 if(!remote)return toast("Enter the recipient AWE ID");
 if(!window.RTCPeerConnection||!navigator.mediaDevices?.getUserMedia)return toast("This runtime does not provide WebRTC media");
 await stopCall(); call.id=crypto.randomUUID();call.remote=remote;call.active=true;
 const status=document.getElementById("callStatus");if(status)status.textContent="Starting "+kind+" call…";
 const pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});call.pc=pc;
 pc.onicecandidate=e=>{if(e.candidate)sendCallSignal("ice",e.candidate).catch(()=>{})};
  pc.ontrack=e=>{if(e.streams[0]){const v=document.getElementById("remoteVideo"),a=document.getElementById("remoteAudio");if(e.track.kind==="video"&&v){v.srcObject=e.streams[0];v.style.display="block"}else if(a)a.srcObject=e.streams[0]}};
 pc.onconnectionstatechange=()=>{if(status)status.textContent="Call: "+pc.connectionState};
 const stream=await navigator.mediaDevices.getUserMedia({audio:true,video:kind==="video"});
 stream.getTracks().forEach(t=>pc.addTrack(t,stream));const lv=document.getElementById("localVideo");if(lv&&kind==="video"){lv.srcObject=stream;lv.style.display="block"}
 const offer=await pc.createOffer();await pc.setLocalDescription(offer);
 await sendCallSignal("offer",{sdp:offer.sdp,type:offer.type,media:kind});
 if(status)status.textContent="Calling…";
}
async function acceptCall(signal){
 await stopCall();call.id=signal.call_id;call.remote=signal.sender;call.active=true;
 const status=document.getElementById("callStatus");if(status)status.textContent="Incoming "+(signal.data.media||"voice")+" call…";
 const pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});call.pc=pc;
 pc.onicecandidate=e=>{if(e.candidate)sendCallSignal("ice",e.candidate).catch(()=>{})};
 pc.ontrack=e=>{const audio=document.getElementById("remoteAudio");if(audio&&e.streams[0])audio.srcObject=e.streams[0]};
 pc.onconnectionstatechange=()=>{if(status)status.textContent="Call: "+pc.connectionState};
 const stream=await navigator.mediaDevices.getUserMedia({audio:true,video:signal.data.media==="video"});
 stream.getTracks().forEach(t=>pc.addTrack(t,stream));
 await pc.setRemoteDescription(signal.data);
 const answer=await pc.createAnswer();await pc.setLocalDescription(answer);
 await sendCallSignal("answer",{sdp:answer.sdp,type:answer.type});
}
async function stopCall(){
 if(call.active&&call.remote&&call.id){try{await sendCallSignal("hangup",{})}catch(_){}}
 if(call.pc){call.pc.getSenders().forEach(s=>s.track?.stop());call.pc.close()}
 call.pc=null;call.id=null;call.remote=null;call.active=false;
 const audio=document.getElementById("remoteAudio");if(audio)audio.srcObject=null;const lv=document.getElementById("localVideo");if(lv){lv.srcObject=null;lv.style.display="none"}const rv=document.getElementById("remoteVideo");if(rv){rv.srcObject=null;rv.style.display="none"}
 const status=document.getElementById("callStatus");if(status)status.textContent="No active call";
}
async function pollCallSignals(){
 try{
  const r=await api("/api/call/signals?since="+encodeURIComponent(call.last));
  for(const s of (r.signals||[])){
   if(call.seen.has(s.id))continue;call.seen.add(s.id);call.last=Math.max(call.last,Number(s.timestamp)||0);
   let data={};try{data=JSON.parse(s.data||"{}")}catch(_){}
   if(s.signal_type==="offer"&&!call.active){await acceptCall({...s,data})}
   else if(call.pc&&s.call_id===call.id&&s.signal_type==="answer"){await call.pc.setRemoteDescription(data)}
   else if(call.pc&&s.call_id===call.id&&s.signal_type==="ice"){try{await call.pc.addIceCandidate(data)}catch(_){}}
   else if(call.active&&s.call_id===call.id&&s.signal_type==="hangup"){await stopCall()}
  }
 }catch(_){}
}
async function loadMessenger(){
 try{
  const d=await api("/api/messenger");
  const box=document.getElementById("messageList");
  if(box)box.innerHTML=d.messages?.length?d.messages.map(m=>'<div class="list-row"><span>'+esc(m.recipient||m.sender)+'</span><b>'+esc(m.state)+(m.e2e?' · E2E'+(m.forward_secrecy?' · forward-secret':''):'')+'</b><span>'+esc(m.text)+'</span></div>').join(""):'<div class="empty">No messages yet.</div>';
  const e2eState=document.getElementById("msgE2eState");
  if(e2eState)e2eState.textContent=d.e2e?.enabled?("End-to-end encryption: on ("+d.e2e.scheme+"). "+d.e2e.note):"End-to-end encryption: unavailable on this node.";
  const pk=document.getElementById("msgPrekeyState");
  const prekeys=d.e2e?.prekeys?.prekeys;
  if(pk)pk.textContent=prekeys?("Forward-secrecy prekeys: signed prekey #"+prekeys.signed_prekey_id+", "+prekeys.one_time_prekeys_available+" one-time prekeys available"+(prekeys.one_time_prekeys_low?" (LOW — replenish and republish so new DMs keep forward secrecy)":"")+", bundles known for "+prekeys.peer_bundles_known+" peer(s). "+prekeys.note):"Forward-secrecy prekeys: unavailable on this node (not connected or endpoint error).";
 }catch(e){
  const box=document.getElementById("messageList");
  if(box)box.innerHTML='<div class="empty">Messenger is unavailable: '+esc(e.message)+'</div>';
 }
}
function siteT(k,a){return typeof window!=="undefined"&&window.AWEI18N?window.AWEI18N.t(k,a):k}
function hexBytes(v){if(!Array.isArray(v)||!v.length||v.some(b=>!Number.isInteger(b)||b<0||b>255))return null;return v.map(b=>b.toString(16).padStart(2,"0")).join("")}
function summarizePrekeyBundle(resp){
 const b=resp?.bundle;
 if(!b||typeof b!=="object")return null;
 const owner=hexBytes(b.owner);
 if(!owner||owner.length!==64||!Number.isFinite(Number(b.signed_prekey_id))||!Array.isArray(b.one_time_prekeys)||!Array.isArray(b.signature))return null;
 const peers=Array.isArray(resp.peer_bundles_known_for)?resp.peer_bundles_known_for.filter(p=>/^[0-9a-f]{64}$/i.test(String(p))).map(p=>String(p).toLowerCase()):[];
 const pk=resp.e2e?.prekeys||{};
 return {owner,signedPrekeyId:Number(b.signed_prekey_id),oneTimeInBundle:b.one_time_prekeys.length,
  publishedAt:Number(b.published_at)||0,signatureBytes:b.signature.length,peers,
  oneTimeAvailable:Number.isFinite(Number(pk.one_time_prekeys_available))?Number(pk.one_time_prekeys_available):null,
  oneTimeLow:pk.one_time_prekeys_low===true};
}
function renderPrekeyBundle(resp){
 const s=summarizePrekeyBundle(resp);
 if(!s)return '<div class="empty">'+esc(siteT("pk_bundle_unavailable",{message:"GET /api/messenger/prekeys"}))+'</div>';
 const row=(a,b)=>'<div class="list-row"><span>'+esc(a)+'</span><b>'+esc(b)+'</b></div>';
 const when=s.publishedAt?new Date(s.publishedAt*1000).toISOString():"—";
 const peerRows=s.peers.length?s.peers.map(p=>row(siteT("pk_bundle_peer"),p)).join(""):'<div class="empty">'+esc(siteT("pk_bundle_no_peers"))+'</div>';
 return '<div class="list">'+
  row(siteT("pk_bundle_owner"),s.owner)+
  row(siteT("pk_bundle_signed_id"),"#"+s.signedPrekeyId)+
  row(siteT("pk_bundle_one_time"),s.oneTimeInBundle+(s.oneTimeLow?" · "+siteT("pk_bundle_low"):""))+
  row(siteT("pk_bundle_published"),when)+
  row(siteT("pk_bundle_peers"),s.peers.length)+
  '</div><div class="list" style="margin-top:10px">'+peerRows+'</div>'+
  '<div class="notice" style="margin-top:10px">'+esc(siteT("pk_bundle_notice"))+'</div>';
}
async function loadPrekeyBundle(){
 const box=document.getElementById("prekeyBundleState"),share=document.getElementById("prekeyBundleJson");
 if(!box)return;
 try{
  const r=await api("/api/messenger/prekeys");
  box.innerHTML=renderPrekeyBundle(r);
  if(share)share.value=summarizePrekeyBundle(r)?JSON.stringify(r.bundle):"";
 }catch(e){
  box.innerHTML='<div class="empty">'+esc(siteT("pk_bundle_unavailable",{message:e.message}))+'</div>';
  if(share)share.value="";
 }
}
function renderNatState(d){
 const box=document.getElementById("natState");if(!box)return;
 const n=d?.nat;
 if(!n){box.textContent="NAT status unavailable: the node did not return it (not connected or endpoint error).";return}
 const lines=["State: "+n.state,"NAT kind: "+n.nat_kind,
  "Reflexive address: "+(n.reflexive_address||"not discovered"),
  "Second observation: "+(n.second_reflexive_address||"none (cone vs symmetric needs two STUN servers)"),
  "STUN server: "+(n.stun_server||d.configured_stun_server||"not configured"),
  "Punch peer: "+(n.punch_peer||"none")];
 if(n.last_error)lines.push("Last error: "+n.last_error);
 const tp=d.transport_punch;
 if(tp)lines.push("Transport hole punch: "+tp.status+(tp.peer?" to "+tp.peer:"")+" (attempts "+tp.attempts+", fallback "+tp.fallback+")"+(tp.last_error?" — "+tp.last_error:""));
 else lines.push("Transport hole punch: not reported by this node");
 box.textContent=lines.join(" · ")+" — "+(n.note||"");
 const stun=document.getElementById("natStunServer");
 if(stun&&!stun.value&&d.configured_stun_server)stun.value=d.configured_stun_server;
 const stun2=document.getElementById("natStunServer2");
 if(stun2&&!stun2.value&&d.configured_second_stun_server)stun2.value=d.configured_second_stun_server;
}
async function loadNat(){
 try{renderNatState(await api("/api/network/nat"))}
 catch(e){const box=document.getElementById("natState");if(box)box.textContent="NAT status unavailable: "+e.message}
}
async function refresh(){
 const results=await Promise.allSettled([
  api("/api/status"),api("/api/node"),api("/api/storage"),api("/api/security"),api("/api/federation"),api("/api/security/passkeys"),api("/api/storage/manifests"),api("/api/storage/health"),api("/api/identity/gossip/metrics"),api("/api/network/topology"),api("/api/resources/limits"),api("/api/identity/peers"),api("/api/policy"),api("/api/verifier/net"),api("/api/users")
 ]);
 const [status,node,storage,security,federation,passkeys,manifests,storageHealth,gossipMetrics,topology,resourceLimits,identityPeers,policy,verifierNet,users]=results.map(x=>x.status==="fulfilled"?x.value:null);
 if(status||node){
  live={
   ...live,
   ...(status||{}),
   node:node||live.node,
   storage:storage||live.storage,
   security:security||live.security,
   federation:federation||live.federation,
   passkeys:passkeys||live.passkeys,
   manifests:manifests,
   storageHealth:storageHealth,
   gossipMetrics:gossipMetrics,
   topology:topology,
   resourceLimits:resourceLimits,
   identityPeers:identityPeers,
   policy:policy,
   verifierNet:verifierNet,
   users:users
  };
  if(!status)live.status=live.status||"online";
  live.lastUpdated=new Date();
  setConnection(true);
 }else{
  live={...live,status:"offline",ui:"disconnected",peers:[],gossipMetrics:null,storageHealth:null,topology:null,resourceLimits:null,identityPeers:null,policy:null,verifierNet:null,users:null};
  setConnection(false);
 }
}
function setConnection(on){
 const dot=document.getElementById("sideDot"),state=document.getElementById("sideState"),transport=document.getElementById("sideTransport"),badge=document.getElementById("apiBadge"),updated=document.getElementById("lastUpdated");
 dot.classList.toggle("online",on);state.textContent=on?"Node online":"Disconnected";transport.textContent=on?live.transport:"API unavailable";badge.textContent="API · "+(on?live.ui:"offline");badge.classList.toggle("offline",!on);badge.classList.toggle("syncing",on&&live.ui!=="ready");
 if(updated)updated.textContent=on&&live.lastUpdated?"Synced "+live.lastUpdated.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"}):"Waiting for node";
}
function esc(x){return String(x??"").replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;","\"":"&quot;"}[c]))}
function card(a,b,c="Live runtime"){return '<div class="card"><div class="metric-label">'+a+'</div><div class="metric">'+esc(b)+'</div><div class="muted">'+c+'</div></div>'}
function panel(h,body,extra=""){return '<div class="section panel"><div class="section-head"><h2>'+h+'</h2>'+extra+'</div>'+body+'</div>'}
function peerRows(){return live.peers.length?live.peers.map(p=>'<tr><td><div class="peer"><i class="peer-dot"></i><b>'+esc(p.id)+'</b></div></td><td>'+esc(p.address)+'</td><td>'+esc(p.last_seen)+'</td><td><span class="status"><i></i>Discovered</span></td></tr>').join(""):'<tr><td colspan="4" class="empty">No peers are currently known to this node.</td></tr>'}
function gossipMetricsPanel(){
 const m=live.gossipMetrics;
 if(!m||typeof m!=="object")return panel("Peer gossip relay (stream 206)",'<div class="empty">Gossip relay metrics unavailable: the node did not return metrics (not connected or endpoint error). Nothing is shown rather than invented.</div>');
 const row=(a,b)=>'<div class="list-row"><span>'+a+'</span><b>'+esc(b??0)+'</b></div>';
 return panel("Peer gossip relay (stream 206)",'<div class="list">'+
  row("Ack keys settled (this run)",m.ack_keys_settled_total)+
  row("Ack keys unmatched (this run)",m.ack_keys_unmatched_total)+
  row("Sent keys (this run)",m.sent_keys_total)+
  row("Keys pending / delivered / skipped",String(m.keys_pending??0)+" / "+String(m.keys_delivered??0)+" / "+String(m.keys_skipped??0))+
  row("Peers tracked / in backoff",String(m.peers_tracked??0)+" / "+String(m.peers_in_backoff??0))+
  row("Send failures (this run)",m.send_failures_total)+
  '</div><div class="notice" style="margin-top:10px">Live counters from GET /api/identity/gossip/metrics. Unmatched acks settled nothing (never sent, duplicate, or untracked peer). Counters reset on node restart.</div>');
}
function summarizeStorageHealth(resp){
 if(!resp||typeof resp!=="object")return null;
 const num=v=>Number.isFinite(Number(v))?Number(v):0;
 return {files:num(resp.files),healthy:num(resp.healthy_files),degraded:num(resp.degraded_files),knownNodes:num(resp.known_nodes)};
}
function storageHealthPanel(){
 const h=summarizeStorageHealth(live.storageHealth);
 if(!h)return panel("Storage health (replica placement)",'<div class="empty">Storage health unavailable: the node did not return GET /api/storage/health (not connected or endpoint error). Nothing is shown rather than invented.</div>');
 const row=(a,b)=>'<div class="list-row"><span>'+esc(a)+'</span><b>'+esc(b)+'</b></div>';
 return panel("Storage health (replica placement)",'<div class="list">'+
  row("Stored files (manifests)",h.files)+
  row("Healthy files",h.healthy)+
  row("Degraded files",h.degraded)+
  row("Known nodes",h.knownNodes)+
  '</div><div class="notice" style="margin-top:10px">Live counts from GET /api/storage/health. A file is healthy only when a confirmed shard placement holder is still a known node; known nodes are routing-table entries, not proof a peer is online or holds a shard.</div>');
}
function summarizeVerifierNet(resp){
 if(!resp||typeof resp!=="object"||!Array.isArray(resp.verifiers)||!Array.isArray(resp.windows))return null;
 const num=v=>Number.isFinite(Number(v))?Number(v):0;
 const windows=resp.windows.filter(w=>w&&typeof w==="object");
 return {activeVerifiers:num(resp.active_verifiers),enrolledVerifiers:resp.verifiers.length,
  windows:windows.length,openWindows:windows.filter(w=>!w.closed).length,
  consensusWindows:windows.filter(w=>w.has_consensus).length,
  reports:windows.reduce((n,w)=>n+num(w.reports),0),
  rows:windows.map(w=>({node:String(w.node||"unknown"),periodStart:num(w.period_start_unix),
   periodEnd:num(w.period_end_unix),closed:!!w.closed,reports:num(w.reports),consensus:!!w.has_consensus}))};
}
function verifierNetPanel(){
 const s=summarizeVerifierNet(live.verifierNet);
 if(!s)return panel("Verifier network (contribution attestation)",'<div class="empty">Verifier network unavailable: the node did not return GET /api/verifier/net (not connected or endpoint error). Nothing is shown rather than invented.</div>');
 const row=(a,b)=>'<div class="list-row"><span>'+esc(a)+'</span><b>'+esc(b)+'</b></div>';
 const when=ts=>ts?new Date(ts*1000).toISOString().slice(0,10):"unknown";
 return panel("Verifier network (contribution attestation)",'<div class="list">'+
  row("Active verifiers",s.activeVerifiers)+
  row("Enrolled verifier certificates",s.enrolledVerifiers)+
  row("Attestation windows (open / total)",s.openWindows+" / "+s.windows)+
  row("Windows with consensus",s.consensusWindows)+
  row("Signed usage reports collected",s.reports)+
  s.rows.map(w=>row("Window "+w.node.slice(0,12)+"… "+when(w.periodStart)+" → "+when(w.periodEnd),
   w.reports+" report(s), "+(w.consensus?"consensus reached":"no consensus yet")+", "+(w.closed?"closed":"open"))).join("")+
  '</div><div class="notice" style="margin-top:10px">Live founder-signed verifier roster and attestation windows from GET /api/verifier/net. Consensus here is what contribution settlement reads; viewing this panel mints or credits no COIN, and a window without consensus settles nothing.</div>');
}
function summarizeTopology(resp){
 const t=resp&&typeof resp==="object"?resp.topology:null;
 if(!t||typeof t!=="object")return null;
 const centres=t.centres&&typeof t.centres==="object"?Object.entries(t.centres):[];
 let nodes=0,alive=0,links=0;
 const rows=centres.map(([id,c])=>{
  const ns=c&&c.nodes&&typeof c.nodes==="object"?Object.values(c.nodes):[];
  const a=ns.filter(n=>n&&n.alive).length;
  const ls=c&&Array.isArray(c.links)?c.links:[];
  nodes+=ns.length;alive+=a;links+=ls.length;
  return {id,nodes:ns.length,alive:a,links:ls};
 }).sort((x,y)=>x.id<y.id?-1:1);
 return {centres:rows.length,nodes,alive,offline:nodes-alive,links,
  groups:t.data_groups&&typeof t.data_groups==="object"?Object.keys(t.data_groups).length:0,
  centreGroups:t.centre_groups&&typeof t.centre_groups==="object"?Object.keys(t.centre_groups).length:0,
  sequence:resp.sequence??null,founder:resp.founder_awe_id||null,rows};
}
function topologyPanel(){
 const s=summarizeTopology(live.topology);
 if(!s)return panel("Network topology",'<div class="empty">Topology unavailable: the node did not return GET /api/network/topology (not connected or endpoint error). Nothing is drawn rather than invented.</div>');
 if(!s.centres)return panel("Network topology",'<div class="empty">The founder-authoritative topology has no data centres yet (sequence '+esc(s.sequence??"unknown")+'). Known peers, if any, are listed separately and are not topology members until admitted.</div>');
 const row=(a,b)=>'<div class="list-row"><span>'+esc(a)+'</span><b>'+esc(b)+'</b></div>';
 return panel("Network topology",'<div class="list">'+
  row("Data centres",s.centres)+row("Nodes (alive / offline)",s.alive+" / "+s.offline)+
  row("Centre links",s.links)+row("Data groups / centre groups",s.groups+" / "+s.centreGroups)+
  row("Topology sequence",s.sequence??"unknown")+
  s.rows.map(r=>row("Centre "+r.id,r.nodes+" node(s), "+r.alive+" alive"+(r.links.length?", links: "+r.links.join(", "):", no links"))).join("")+
  '</div><div class="notice" style="margin-top:10px">Live founder-authoritative topology from GET /api/network/topology. This is admitted membership, not a map of discovered peers.</div>');
}
function summarizeResourceLimits(resp){
 const l=resp&&typeof resp==="object"?resp.limits:null;
 if(!l||typeof l!=="object")return null;
 const num=v=>Number.isFinite(Number(v))?Number(v):0;
 return {sharing:!!l.sharing_enabled,cpu:num(l.max_cpu_percent),ramMb:num(l.max_ram_mb),
  storageMb:num(l.max_storage_mb),bandwidthKbps:num(l.max_bandwidth_kbps)};
}
function parseResourceLimitsForm(v){
 const int=(x,name)=>{const n=Number(x);if(!Number.isInteger(n)||n<0)throw new Error(name+" must be a non-negative whole number");return n};
 const cpu=int(v.cpu,"Max CPU percent");
 if(cpu>100)throw new Error("Max CPU percent must be between 0 and 100");
 return {sharing_enabled:!!v.sharing,max_cpu_percent:cpu,max_ram_mb:int(v.ramMb,"Max RAM (MiB)"),
  max_storage_mb:int(v.storageMb,"Max storage (MiB)"),max_bandwidth_kbps:int(v.bandwidthKbps,"Max bandwidth (kbit/s)")};
}
function resourceLimitsPanel(){
 const s=summarizeResourceLimits(live.resourceLimits);
 if(!s)return panel("Resource sharing limits",'<div class="empty">Resource limits unavailable: the node did not return GET /api/resources/limits (not connected or endpoint error). No limits are shown or editable rather than invented.</div>');
 const field=(id,label,val,max)=>'<div class="list-row"><span>'+label+'</span><input id="'+id+'" type="number" min="0"'+(max?' max="'+max+'"':"")+' step="1" value="'+esc(val)+'"></div>';
 return panel("Resource sharing limits",
  '<div class="list">'+
  '<div class="list-row"><span>Sharing enabled (opt-in)</span><input id="rlSharing" type="checkbox"'+(s.sharing?" checked":"")+'></div>'+
  field("rlCpu","Max CPU (% of one core)",s.cpu,100)+
  field("rlRam","Max RAM (MiB)",s.ramMb)+
  field("rlStorage","Max storage offered (MiB)",s.storageMb)+
  field("rlBandwidth","Max bandwidth (kbit/s)",s.bandwidthKbps)+
  '</div><div style="margin-top:10px"><button class="primary" id="rlSave">Save limits</button></div>'+
  '<div id="rlResult" class="notice" style="margin-top:10px">Live owner caps from GET /api/resources/limits. Sharing is off unless you enable it; saving posts to the same endpoint and the node validates and persists the caps. '+(s.sharing?"Sharing is currently ENABLED with the caps above.":"Sharing is currently DISABLED — this node admits no remote resource requests.")+'</div>');
}
/* Resource admission check (POST /api/resources/admit): asks the node
   whether a hypothetical remote request fits the owner's current caps.
   The backend decision is pure — it reserves and starts nothing — and
   rejections come back as HTTP 403 with a JSON body, which api() throws
   as an Error whose message is that body; both shapes are summarised
   here so a rejection is shown as the node's real decision, never as a
   generic failure or a fake admission. */
function parseAdmissionForm(v){
 const int=(x,name)=>{const n=String(x??"").trim()===""?NaN:Number(x);if(!Number.isSafeInteger(n)||n<0)throw new Error(name+" must be a non-negative whole number");return n};
 return {cpu_percent:int(v.cpu,"Requested CPU percent"),ram_mb:int(v.ramMb,"Requested RAM (MiB)"),
  storage_mb:int(v.storageMb,"Requested storage (MiB)"),bandwidth_kbps:int(v.bandwidthKbps,"Requested bandwidth (kbit/s)")};
}
function summarizeAdmission(resp){
 if(!resp||typeof resp!=="object")return null;
 if(resp.admitted===true&&resp.status==="admitted")return {admitted:true,reason:"",dimension:""};
 if(resp.admitted===false&&resp.status==="rejected")
  return {admitted:false,reason:String(resp.reason??""),dimension:String(resp.dimension??"")};
 return null;
}
function summarizeAdmissionError(message){
 try{return summarizeAdmission(JSON.parse(String(message??"")))}catch(_){return null}
}
function renderAdmissionResult(s){
 if(!s)return '<div class="empty">'+esc(siteT("ra_unavailable"))+'</div>';
 if(s.admitted)return '<div class="notice">'+esc(siteT("ra_admitted"))+'</div>';
 if(s.reason==="sharing_disabled_by_owner")return '<div class="notice">'+esc(siteT("ra_rejected_disabled"))+'</div>';
 if(s.reason==="exceeds_owner_cap"){
  const dimKeys={cpu_percent:"ra_cpu",ram_mb:"ra_ram",storage_mb:"ra_storage",bandwidth_kbps:"ra_bandwidth"};
  const dim=dimKeys[s.dimension]?siteT(dimKeys[s.dimension]):s.dimension;
  return '<div class="notice">'+esc(siteT("ra_rejected_cap",{dimension:dim}))+'</div>';
 }
 return '<div class="notice">'+esc(siteT("ra_rejected_unknown",{reason:s.reason||"unknown"}))+'</div>';
}
function resourceAdmissionPanel(){
 const field=(id,labelKey)=>'<div class="list-row"><span>'+esc(siteT(labelKey))+'</span><input id="'+id+'" type="number" min="0" step="1" value="0"></div>';
 return panel(esc(siteT("ra_title")),
  '<div class="list">'+
  field("raCpu","ra_cpu")+
  field("raRam","ra_ram")+
  field("raStorage","ra_storage")+
  field("raBandwidth","ra_bandwidth")+
  '</div><div style="margin-top:10px"><button class="primary" id="raCheck">'+esc(siteT("ra_check"))+'</button></div>'+
  '<div id="raResult" class="notice" style="margin-top:10px">'+esc(siteT("ra_idle"))+'</div>'+
  '<div class="notice" style="margin-top:10px">'+esc(siteT("ra_notice"))+'</div>');
}
/* Registered users (GET /api/users): read-only view of the
   founder-authoritative user registry this node holds. Registration is
   founder-signed (POST /api/users/register) and is not offered here;
   listing an account proves registration only, not that the user is
   online or authenticated to this node. */
function summarizeUsers(resp){
 if(!resp||typeof resp!=="object"||resp.status!=="ok"||!Array.isArray(resp.users))return null;
 const num=v=>Number.isFinite(Number(v))?Number(v):null;
 const users=resp.users.filter(u=>u&&typeof u==="object").map(u=>({
  aweId:String(u.awe_id??"unknown"),username:String(u.username??"unknown"),
  role:String(u.role??"unknown"),status:String(u.status??"unknown"),
  createdAtUnix:num(u.created_at_unix),sequence:num(u.sequence)}));
 return {users,total:users.length,
  active:users.filter(u=>u.status==="active").length,
  suspended:users.filter(u=>u.status==="suspended").length,
  sequence:num(resp.sequence),founderAweId:String(resp.founder_awe_id??"")};
}
function usersPanel(){
 const s=summarizeUsers(live.users);
 if(!s)return panel(esc(siteT("ur_title")),'<div class="empty">'+esc(siteT("ur_unavailable"))+'</div>');
 if(!s.total)return panel(esc(siteT("ur_title")),'<div class="empty">'+esc(siteT("ur_empty",{sequence:s.sequence??"unknown"}))+'</div><div class="notice" style="margin-top:10px">'+esc(siteT("ur_notice"))+'</div>');
 const row=(a,b)=>'<div class="list-row"><span>'+esc(a)+'</span><b>'+esc(b)+'</b></div>';
 const when=ts=>ts?new Date(ts*1000).toISOString().slice(0,10):"unknown";
 return panel(esc(siteT("ur_title")),'<div class="list">'+
  row(siteT("ur_total"),s.total)+
  row(siteT("ur_active_suspended"),s.active+" / "+s.suspended)+
  row(siteT("ur_sequence"),s.sequence??"unknown")+
  s.users.map(u=>'<div class="list-row"><span>'+esc(u.username)+'<br><small>'+esc(u.aweId)+'</small></span><b>'+esc(u.role)+" · "+esc(u.status)+" · "+esc(siteT("ur_registered",{date:when(u.createdAtUnix)}))+'</b></div>').join("")+
  '</div><div class="notice" style="margin-top:10px">'+esc(siteT("ur_notice"))+'</div>');
}
function summarizeIdentityPeers(resp){
 const peers=resp&&typeof resp==="object"&&Array.isArray(resp.peers)?resp.peers:null;
 if(!peers)return null;
 return peers.map(e=>({identityId:String(e?.identityId??"unknown"),project:String(e?.project??"unknown"),
  subjectKind:String(e?.subjectKind??"unknown"),status:String(e?.status??"unknown"),
  capabilities:Array.isArray(e?.capabilities)?e.capabilities.map(String):[],
  expiresAtEpoch:Number.isFinite(Number(e?.expiresAtEpoch))?Number(e.expiresAtEpoch):null}));
}
function extractAnnouncementsForSync(parsed){
 if(parsed&&typeof parsed==="object"&&Array.isArray(parsed.announcements))return parsed.announcements;
 if(Array.isArray(parsed))return parsed;
 return [];
}
function summarizePeerSyncReport(resp){
 if(!resp||typeof resp!=="object"||resp.status!=="synced")return null;
 const rejected=Array.isArray(resp.rejected)?resp.rejected:[];
 return {recorded:Array.isArray(resp.recorded)?resp.recorded.length:(Number.isFinite(Number(resp.recorded))?Number(resp.recorded):0),
  rejected:rejected.length,
  firstError:rejected.length?String(rejected[0]?.error??"rejected"):""};
}
function identityPeersPanel(){
 const peers=summarizeIdentityPeers(live.identityPeers);
 const controls='<div style="margin-top:10px"><button class="primary" id="ipExport">Export announcements</button> '+
  '<label class="primary" style="cursor:pointer">Import / sync file<input id="ipImportFile" type="file" accept="application/json,.json" hidden></label></div>'+
  '<div id="ipSyncResult" class="notice" style="margin-top:10px">Export downloads this node\'s announcements from GET /api/identity/peers/export (own announcement first) in the closed {announcements:[...]} shape another node accepts at POST /api/identity/peers/sync. Import posts a chosen export file to that sync endpoint; the node re-verifies every entry and recorded announcements stay local-unapproved — relaying grants no trust.</div>';
 if(!peers)return panel("Peer identity announcements",'<div class="empty">Peer identities unavailable: the node did not return GET /api/identity/peers (not connected or endpoint error). No identities are listed rather than invented.</div>'+controls);
 if(!peers.length)return panel("Peer identity announcements",'<div class="empty">No peer identity announcements are recorded by this node yet. Announcements arrive via gossip sync and are key-possession proofs only. You can still export this node\'s own announcement or import a sync file below.</div>'+controls);
 const row=p=>'<div class="list-row"><span>'+esc(p.project)+' · '+esc(p.subjectKind)+'<br><small>'+esc(p.identityId)+'</small></span><b>'+esc(p.status)+(p.capabilities.length?" · "+esc(p.capabilities.join(", ")):"")+(p.expiresAtEpoch?" · expires "+esc(new Date(p.expiresAtEpoch*1000).toISOString().slice(0,10)):"")+'</b></div>';
 return panel("Peer identity announcements",'<div class="list">'+peers.map(row).join("")+
  '</div><div class="notice" style="margin-top:10px">Live registry from GET /api/identity/peers ('+peers.length+' announcement(s)). Status is local-unapproved: a recorded announcement proves key possession only and grants no trust or approval.</div>'+controls);
}
function summarizePolicy(resp){
 if(!resp||typeof resp!=="object"||resp.format!=="awenet-policy")return null;
 const num=v=>Number.isFinite(Number(v))?Number(v):null;
 const streams=Array.isArray(resp.allowed_streams)?[...new Set(resp.allowed_streams.map(Number).filter(Number.isInteger))]:[];
 return {version:num(resp.version),enabled:resp.enabled===true,
  requireAuthenticatedPeers:resp.require_authenticated_peers===true,
  maxUploadBytes:num(resp.max_upload_bytes),maxMessageBytes:num(resp.max_message_bytes),
  maxShardBytes:num(resp.max_shard_bytes),maxBootstrapPeers:num(resp.max_bootstrap_peers),
  allowedStreams:streams};
}
const POLICY_STREAM_LABELS={100:"Messenger",200:"Storage",201:"ONECOIN transfer",202:"Verifier transport",203:"Marketplace sync",204:"Network control sync",205:"User registry sync",206:"Peer identity gossip",207:"Receipt co-signing",208:"ONECOIN consensus"};
function policyPanel(){
 const p=summarizePolicy(live.policy);
 if(!p)return panel("Network policy (local, fail-closed)",'<div class="empty">Network policy unavailable: the node did not return GET /api/policy (not connected or endpoint error). No policy values are shown rather than invented.</div>');
 const fmt=n=>{if(n===null)return "not reported";if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KiB";if(n<1073741824)return (n/1048576).toFixed(1)+" MiB";return (n/1073741824).toFixed(2)+" GiB"};
 const row=(a,b)=>'<div class="list-row"><span>'+a+'</span><b>'+esc(b)+'</b></div>';
 const streamRows=p.allowedStreams.length?p.allowedStreams.map(id=>row("Stream "+id,POLICY_STREAM_LABELS[id]||"unknown stream (not in this UI build)")).join(""):'<div class="empty">No streams are allowed by this policy: policy-controlled operations are refused.</div>';
 return panel("Network policy (local, fail-closed)",'<div class="list">'+
  row("Policy format / version","awenet-policy v"+(p.version??"not reported"))+
  row("Policy enabled",p.enabled?"yes":"NO — policy-controlled operations are refused")+
  row("Authenticated peers required",p.requireAuthenticatedPeers?"yes":"no")+
  row("Max upload",fmt(p.maxUploadBytes))+
  row("Max message",fmt(p.maxMessageBytes))+
  row("Max shard",fmt(p.maxShardBytes))+
  row("Max bootstrap peers",p.maxBootstrapPeers??"not reported")+
  '</div><div class="list" style="margin-top:10px">'+streamRows+'</div>'+
  '<div class="notice" style="margin-top:10px">Live local policy from GET /api/policy ('+p.allowedStreams.length+' allowed stream(s)). Read-only here: the node enforces this policy fail-closed before accepting work, and it is changed only in the node policy file, never from this screen.</div>');
}
function render(k){
 const p=pages[k]||pages.dashboard;navs.forEach(n=>n.classList.toggle("active",n.dataset.view===k));title.textContent=p[0];
 let body="";
 if(k==="browser"){
  body=panel("Browser",'<div class="browser-bar"><input id="browserUrl" value="awe://home" placeholder="awe://fid-64hex, awe://site-id or https://example.com"><button class="primary" id="browserGo">Open</button><button class="secondary" id="browserExternal">↗ External</button></div><div class="browser-hint">AWE resources use native <b>awe://</b> IDs. Stored files can be opened as <b>awe://fid-&lt;64hex&gt;</b>.</div><iframe id="browserFrame" class="browser-frame" title="AWE Browser" referrerpolicy="no-referrer" src="about:blank"></iframe>');
 } else if(k==="dashboard"){
  body='<div class="grid">'+card("Node status",live.status.toUpperCase())+card("Data centre",live.node?.descriptor?"Node registered":"Local node","Live node descriptor")+card("Node ID",live.node_id,"AWE identity")+card("Connected peers",live.status?.active_connections||0,"Authenticated live connections")+card("Transport",live.transport,"Node transport")+'</div>'+
  '<div class="section two">'+topologyPanel()+
  panel("Runtime health",'<div class="big-status"><div class="big-orb">'+(live.status==="online"?"✓":"!")+'</div><div><b>'+esc(live.status==="online"?"Node operational":"Node unavailable")+'</b><div class="detail">'+esc(live.node_address)+'</div></div></div><div class="list section"><div class="list-row"><span>Core API</span><span class="status"><i></i>'+esc(live.ui)+'</span></div><div class="list-row"><span>Known peers</span><b>'+live.peers.length+'</b></div></div>')+'</div>'+
  panel("Known peers",'<table class="table"><thead><tr><th>Peer</th><th>Address</th><th>Last seen</th><th>State</th></tr></thead><tbody>'+peerRows()+'</tbody></table>','<button class="secondary" id="goNetwork">Manage</button>');
 } else if(k==="node"){
  body='<div class="grid">'+card("Status",live.status.toUpperCase())+card("Identity",live.node_id,"Public AWE identity")+card("Listen",live.node_address,"Local node endpoint")+card("Transport",live.transport,"Active protocol")+'</div>'+
  panel("Identity",'<div class="list"><div class="list-row"><span>AWE Node ID</span><b style="word-break:break-all">'+esc(live.node_id)+'</b></div><div class="list-row"><span>Listen address</span><b>'+esc(live.node_address)+'</b></div><div class="list-row"><span>Transport</span><b>'+esc(live.transport)+'</b></div><div class="list-row"><span>Known peers</span><b>'+live.peers.length+'</b></div></div>','<button class="secondary" id="copyNodeId">Copy AWE ID</button>')+
  panel("Runtime",'<div class="notice">This screen represents the actual local Rust node. Identity and endpoint values come from the running node API.</div>');
 } else if(k==="network"){
  body=panel("Connect to node",'<div class="peer-form"><input id="peerAddress" placeholder="127.0.0.1:41000"><button class="primary" id="connectBtn">Connect</button></div><div class="muted" style="margin-top:8px">Enter a reachable AWEp2P node address. The Rust node performs bootstrap/discovery.</div>')+
  panel("Known peers",'<table class="table"><thead><tr><th>Peer</th><th>Address</th><th>Last seen</th><th>State</th></tr></thead><tbody>'+peerRows()+'</tbody></table>','<button class="secondary" id="peerRefresh">Refresh</button>')+
  topologyPanel()+identityPeersPanel()+verifierNetPanel()+usersPanel()+
  panel("NAT traversal (STUN / hole punch)",'<div class="peer-form"><input id="natStunServer" placeholder="STUN server host:port (e.g. stun.example.org:3478)"><input id="natStunServer2" placeholder="Second STUN server (optional, for cone/symmetric)"><button class="primary" id="natDiscover">Discover reflexive address</button></div><div class="peer-form" style="margin-top:8px"><input id="natPunchPeer" placeholder="Peer reflexive ip:port"><button class="secondary" id="natPunch">Attempt hole punch</button></div><div id="natState" class="notice" style="margin-top:10px">Checking NAT status… unknown means not checked yet; no connectivity is claimed until a real STUN response or probe acknowledgement arrives.</div>');
 } else if(k==="federation"){
  body=panel("AWENET identity",'<div class="grid">'+card("Node",live.node_id,"Current local identity")+card("Data centre",live.federation?.data_centre_id||"Not joined","Current membership")+card("Data group",live.federation?.data_group_id||"Not joined","Current membership")+card("Centres",live.federation?.joined_data_centres?.length||0,"Imported .awenode/.awedc memberships")+card("Live links",live.status?.active_connections||0,"Authenticated transport connections")+card("Groups",live.federation?.joined_data_groups?.length||0,"Imported .dgc memberships")+'</div>')+
  panel("1 · Create .awenode",'<div class="peer-form"><input id="fedNodeName" placeholder="Data centre name"><input id="fedNodeDcId" placeholder="Existing Data centre ID (optional)"><input id="fedEndpoint" placeholder="'+esc(live.node_address)+'"><input id="fedBootstrap" placeholder="Owner endpoints: host:41000,host2:41000"><button class="primary" id="genNode">Generate</button></div><div class="muted" style="margin-top:8px">Install this configuration on another AWEp2P node and import it from this screen to join the same data centre.</div>')+
  panel("2 · Create .awedc",'<div class="peer-form"><input id="fedDcId" placeholder="Data centre ID"><input id="fedDcName" placeholder="Data centre name"><input id="fedEndpoints" placeholder="host:41000,host2:41000"><button class="primary" id="genDc">Generate</button></div><div class="muted" style="margin-top:8px">The data-centre package describes the owner, member nodes and reachable transport endpoints.</div>')+
  panel("3 · Create .dgc",'<div class="peer-form"><input id="fedOwnerDc" placeholder="Owner data centre ID"><input id="fedGroupName" placeholder="Data group name"><input id="fedCentres" placeholder="dc-1,dc-2,dc-3"><button class="primary" id="genDgc">Generate</button></div><div class="muted" style="margin-top:8px">A data group joins data centres into a higher-level AWENET group.</div>')+
  panel("Import configuration",'<div class="peer-form"><select id="fedKind"><option value="awenode">.awenode — Node → Data Centre</option><option value="awedc">.awedc — Data Centre → Data Centre</option><option value="dgc">.dgc — Data Group → Data Group</option></select><input type="file" id="fedFile" accept=".awenode,.awedc,.dgc,application/json"><button class="primary" id="importFed">Import & Join</button></div><div id="fedResult" class="notice" style="margin-top:10px">Choose a configuration file. The Rust core validates its format before accepting it.</div>');
 } else if(k==="storage"){
  const used=localStorage.getItem("aweStoragePath")||"Node-managed storage";
  const free=live.storage.free_bytes||0;
  const usedBytes=live.storage.used_bytes||0;
  const fmt=n=>{n=Number(n)||0;if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KB";if(n<1073741824)return (n/1048576).toFixed(1)+" MB";return (n/1073741824).toFixed(2)+" GB"};
  body='<div class="grid">'+card("Data plane","Active","Storage subsystem")+card("Used",fmt(usedBytes),"Local content-addressed objects")+card("Free",fmt(free),"Available disk space")+card("Policy",String(live.storage.shards||"Adaptive"),"Shards × replicas")+'</div>'+
  panel("Upload file",'<div class="peer-form"><input type="file" id="storageFile"><button class="primary" id="uploadStorage">Upload & Replicate</button></div><div id="storageUploadResult" class="notice" style="margin-top:10px">The node stores, verifies and replicates the selected bytes. The UI never manages shard placement itself.</div>')+
  panel("Download / reconstruct",'<div class="peer-form"><input id="downloadFileId" placeholder="File ID (64 hex characters)"><button class="primary" id="downloadStorage">Reconstruct & Download</button></div><div id="storageDownloadResult" class="notice" style="margin-top:10px">AWEp2P will retrieve missing remote shards when needed and reconstruct the original file.</div>')+
  panel("Stored objects (node manifests)",renderStorageManifests(live.manifests,live.peers)+'<div id="manifestReplicateResult" class="notice" style="margin-top:10px">Replicating sends one manifest to a known peer over the storage stream. The peer validates it and never overwrites its own copy; until a manifest ACK exists, a send is not proof of storage.</div>')+
  storageHealthPanel()+
  panel("Storage details",'<div class="list"><div class="list-row"><span>Storage root</span><b>'+esc(live.storage.root||used)+'</b></div><div class="list-row"><span>Objects</span><b>'+esc(live.storage.objects||0)+'</b></div><div class="list-row"><span>Healthy replicas</span><b>'+esc(live.storage.healthy_replicas||0)+'</b></div><div class="list-row"><span>Repaired chunks</span><b>'+esc(live.storage.repaired_chunks||0)+'</b></div></div>');
 } else if(k==="messenger"){
  body=panel("Messenger",'<div class="peer-form"><input id="msgRecipient" placeholder="Recipient AWE ID"><input id="msgText" placeholder="Message"><button class="primary" id="sendMsg">Send</button></div><div id="msgState" class="muted" style="margin-top:8px">Direct messages are end-to-end encrypted to the recipient identity; delivery appears when the remote node receives the message.</div><div id="msgE2eState" class="notice" style="margin-top:8px">Checking end-to-end encryption status…</div><div id="msgPrekeyState" class="notice" style="margin-top:8px">Checking forward-secrecy prekeys…</div><div class="peer-form" style="margin-top:8px"><button class="secondary" id="publishPrekeys">Publish my prekeys to recipient</button><button class="secondary" id="requestPrekeys">Request recipient prekeys</button><button class="secondary" id="rotatePrekeys">Rotate prekeys</button><button class="secondary" id="replenishPrekeys">Replenish one-time prekeys</button></div>')+
  panel("Realtime calls",'<div class="peer-form"><input id="callRecipient" placeholder="Recipient AWE ID"><button class="primary" id="voiceCall">Voice call</button><button class="secondary" id="videoCall">Video call</button><button class="secondary" id="hangupCall">Hang up</button></div><div id="callStatus" class="notice" style="margin-top:10px">No active call</div><video id="localVideo" autoplay muted playsinline style="display:none;max-width:320px"></video><video id="remoteVideo" autoplay playsinline style="display:none;max-width:480px"></video><audio id="remoteAudio" autoplay playsinline></audio>')+
  panel("Local message queue",'<div id="messageList" class="list"><div class="empty">Loading…</div></div>')+
  panel(siteT("pk_bundle_title"),'<div id="prekeyBundleState"><div class="empty">Loading…</div></div><div class="muted" style="margin-top:10px">'+esc(siteT("pk_bundle_share_label"))+'</div><textarea id="prekeyBundleJson" readonly rows="4" style="width:100%"></textarea><div class="muted" style="margin-top:10px">'+esc(siteT("pk_bundle_import_label"))+'</div><textarea id="prekeyImportJson" rows="4" style="width:100%" placeholder="{&quot;owner&quot;:[…],&quot;signed_prekey_id&quot;:…}"></textarea><div class="peer-form" style="margin-top:8px"><button class="primary" id="importPrekeyBundle">'+esc(siteT("pk_bundle_import_btn"))+'</button><button class="secondary" id="refreshPrekeyBundle">'+esc(siteT("pk_bundle_refresh"))+'</button></div><div id="prekeyImportResult" class="notice" style="margin-top:10px"></div>');
 } else if(k==="communities"){
  body=panel("Create group",'<div class="peer-form"><input id="groupTitle" placeholder="Group name"><input id="groupMembers" placeholder="Member AWE IDs, comma separated"><button class="primary" id="createGroup">Create group</button></div>')+
  panel("Groups",'<div id="groupList" class="list"><div class="empty">Loading…</div></div>')+
  panel("Send group message",'<div class="peer-form"><input id="groupMessageId" placeholder="Group ID (gid-…)"><input id="groupMessageText" placeholder="Message"><button class="primary" id="sendGroupMessage">Send sealed</button></div><div class="muted" style="margin-top:8px">Group messages are end-to-end sealed with a sender key distributed inside sealed direct messages. If a member identity key is not discovered yet, that member cannot read the message and is reported honestly — the send never falls back to plaintext.</div><div id="groupE2eState" class="notice" style="margin-top:8px">Checking group end-to-end encryption…</div><div id="groupSendState" class="muted" style="margin-top:8px"></div>')+
  panel("Group members (owner)",'<div class="peer-form"><input id="groupMembersId" placeholder="Group ID (gid-…)"><input id="groupAddMembers" placeholder="Add AWE IDs, comma separated"><input id="groupRemoveMembers" placeholder="Remove AWE IDs, comma separated"><button class="primary" id="updateGroupMembers">Update members</button></div><div id="groupMembersState" class="muted" style="margin-top:8px">Membership changes rotate the group encryption epoch; removed members cannot read new messages.</div>')+
  panel("Create channel",'<div class="peer-form"><input id="channelTitle" placeholder="Channel name"><button class="primary" id="createChannel">Create channel</button></div>')+
  panel("Channels",'<div id="channelList" class="list"><div class="empty">Loading…</div></div>')+
  panel("Subscribe / publish",'<div class="peer-form"><input id="channelId" placeholder="Channel ID (cid-…)"><button class="secondary" id="subscribeChannel">Subscribe</button><input id="channelMessageText" placeholder="Owner message"><button class="primary" id="publishChannel">Publish</button></div>');
 } else if(k==="store"){
  body=panel("AWEStore",'<div id="storeCatalog" class="store-grid"><div class="empty">Loading verified packages…</div></div>','<button class="secondary" id="storeRefresh">Refresh</button>')+
  panel("Security",'<div class="notice">Only packages that pass AWE package integrity and developer-signature verification are shown. Installation grants only the capabilities you explicitly approve.</div>');

 } else if(k==="security"){
  body='<div class="grid">'+card("Identity",live.node_id,"Public node identity")+card("Transport",live.transport,"Network layer")+card("Peer count",live.peers.length,"Known peers")+card("Trust","Core-managed","No UI-only security state")+'</div>'+
  panel("Security model",'<div class="list"><div class="list-row"><span>Node identity</span><b>Rust core</b></div><div class="list-row"><span>Authentication</span><b>Core protocol</b></div><div class="list-row"><span>Transport</span><b>'+esc(live.transport)+'</b></div><div class="list-row"><span>Secrets</span><b>Local identity vault</b></div></div>')+
  panel("Founder passkeys",'<div class="list"><div class="list-row"><span>Enrolled credentials</span><b>'+esc(live.passkeys?.enrolled||0)+' / '+esc(live.passkeys?.max_credentials||8)+'</b></div><div class="list-row"><span>Recovery codes remaining</span><b>'+esc(live.passkeys?.recovery_codes_remaining||0)+'</b></div><div class="list-row"><span>Step-up session</span><b>'+((live.passkeys?.step_up_active)?"Active":"Not active")+'</b></div><div class="list-row"><span>Persistence</span><b>Founder-signed · atomic</b></div></div><div class="notice" style="margin-top:10px">Passkey private material stays in the platform authenticator. AWENET persists only founder-authorized public credentials; MFA sessions and challenges are cleared on restart.</div>');
  body+=policyPanel();
 } else if(k==="diagnostics"){
  body='<div class="grid">'+card("Node",live.status.toUpperCase(),"Live API status")+card("API",live.ui,"Dashboard connection")+card("Peers",live.peers.length,"Known peers")+card("Endpoint",live.node_address,"Listen endpoint")+'</div>'+
  panel("Runtime diagnostics",'<div class="terminal"><div>$ GET /api/status</div><div class="green">200 · '+esc(live.status)+'</div><div>$ node</div><div class="green">'+esc(live.node_id)+'</div><div>$ peers</div><div class="green">'+live.peers.length+' known peer(s)</div></div>','<button class="primary" id="healthBtn">Run health check</button>')+
  panel("Result",'<div id="healthResult" class="notice">Press “Run health check” to query the live node health endpoint.</div>')+gossipMetricsPanel();
 } else if(k==="awework"){
  body=panel("AWEWORK · Connected workspace",'<div class="notice">AWEWORK is the workspace hub for services running inside this AWENET node. External calendar, cloud-drive and automation providers are not claimed as connected unless configured separately.</div><div class="grid">'+card("Node",live.status.toUpperCase(),"Live local runtime")+card("Identity",live.node_id,"Current AWE node identity")+card("Peers",live.peers.length,"Known network peers")+card("Storage",live.storage.objects||0,"Node-managed stored objects")+'</div>')+
  panel("Open connected workspace modules",'<div class="grid"><div class="card"><b>Messenger</b><p class="muted">Encrypted peer messages and calls.</p><button class="primary" data-launch-nav="messenger">Open Messenger</button></div><div class="card"><b>Files & Storage</b><p class="muted">Upload, retrieve and replicate content.</p><button class="primary" data-launch-nav="storage">Open Storage</button></div><div class="card"><b>Groups & Channels</b><p class="muted">Manage encrypted communities.</p><button class="primary" data-launch-nav="communities">Open Communities</button></div><div class="card"><b>AWENETwork</b><p class="muted">Tasks, submissions and contributor profile.</p><button class="primary" data-launch-nav="awenetwork">Open AWENETwork</button></div><div class="card"><b>Marketplace</b><p class="muted">Products, services and escrow orders.</p><button class="primary" data-launch-nav="storefront">Open Marketplace</button></div><div class="card"><b>ONEBANK</b><p class="muted">Wallet, ledger and contribution records.</p><button class="primary" data-launch-nav="onecoin">Open ONEBANK</button></div></div>');
 } else if(k==="settings"){
  body=panel("Automatic runtime",'<div class="list"><div class="list-row"><span>Node API</span><b>'+esc(apiBase())+'</b></div><div class="list-row"><span>Connection</span><b>Automatic</b></div><div class="list-row"><span>Auto refresh</span><b>5 seconds</b></div><div class="list-row"><span>Storage</span><b>Node-managed</b></div></div>')+
  resourceLimitsPanel()+
  resourceAdmissionPanel()+
  panel("Identity & security",'<div class="notice">AWEp2P manages the local node, identity, transport and storage automatically. There is no manual API endpoint configuration in the product UI.</div>');
 }
 view.innerHTML='<div class="content"><div class="hero"><div><h1>'+p[0]+'</h1><p>'+p[1]+'</p></div><div class="actions"><button class="secondary" id="refreshBtn">Refresh</button></div></div>'+body+'</div>';
 bind(k);
}
function bind(k){
  document.querySelectorAll("[data-launch-nav]").forEach(button=>{
    button.onclick=()=>{
      const target=[...document.querySelectorAll(".sidebar .nav")].find(item=>item.dataset.view===button.dataset.launchNav);
      if(target)target.click();
    };
  });
  async function openBrowser(){
    const input=document.getElementById("browserUrl")?.value.trim()||"";
    const frame=document.getElementById("browserFrame");
    if(!input||!frame)return;
    frame.referrerPolicy="no-referrer";
    const site=input.match(/^awe:\/\/site-([0-9a-f]{64})$/i);
    if(site){
      const id=site[1].toLowerCase(),port=location.port||"41800";
      frame.setAttribute("sandbox","allow-scripts allow-forms allow-popups allow-downloads allow-same-origin");
      frame.src="http://"+id+".localhost:"+port+"/site/"+id+"/index.html";return;
    }
    const awe=input.match(/^awe:\/\/fid-([0-9a-f]{64})$/i);
    if(awe){
      try{
        const r=await api("/api/storage/get?file_id="+encodeURIComponent(awe[1]));
        const raw=String(r.data_hex||"");
        if(!/^(?:[0-9a-f]{2})*$/i.test(raw))throw new Error("Malformed object data");
        const bytes=new Uint8Array(raw.length/2);
        for(let i=0;i<bytes.length;i++)bytes[i]=parseInt(raw.slice(i*2,i*2+2),16);
        const name=String(r.filename||"").toLowerCase();
        const type=/\.html?$/.test(name)?"text/html":/\.svg$/.test(name)?"image/svg+xml":/\.json$/.test(name)?"application/json":"application/octet-stream";
        // A stored site is untrusted content. Keep its origin opaque and deny
        // access to the AWENET parent window and loopback API.
        frame.setAttribute("sandbox","allow-scripts allow-forms allow-popups");
        if(activeBrowserObjectUrl)URL.revokeObjectURL(activeBrowserObjectUrl);
        activeBrowserObjectUrl=URL.createObjectURL(new Blob([bytes],{type}));
        frame.src=activeBrowserObjectUrl;
        return;
      }catch(e){toast("AWE resource unavailable: "+e.message);return}
    }
    if(input.startsWith("awe://")){
      frame.setAttribute("sandbox","");
      frame.srcdoc='<h2>AWENET resource</h2><p>Resolved address: '+esc(input)+'</p><p>Use an <b>awe://fid-&lt;64hex&gt;</b> resource ID for a network-native stored object.</p>';
      return;
    }
    const external=/^https?:\/\//i.test(input)?input:"https://"+input;
    let parsed;
    try{parsed=new URL(external)}catch(_){toast("Enter a valid http(s) URL or AWE resource ID");return}
    if(parsed.protocol!=="http:"&&parsed.protocol!=="https:"){toast("Only http(s) external URLs are supported");return}
    // External pages stay cross-origin; no-referrer avoids leaking the local UI URL.
    frame.removeAttribute("sandbox");
    frame.src=parsed.href;
  }
 const bg=document.getElementById("browserGo");if(bg)bg.onclick=openBrowser;
 const be=document.getElementById("browserExternal");if(be)be.onclick=()=>openBrowser();
 const bu=document.getElementById("browserUrl");if(bu)bu.addEventListener("keydown",e=>{if(e.key==="Enter")bg?.click()});
 const copyNodeId=document.getElementById("copyNodeId");if(copyNodeId)copyNodeId.onclick=async()=>{try{await navigator.clipboard.writeText(String(live.node_id||""));toast("AWE ID copied")}catch(_){window.prompt("Copy your public AWE ID",String(live.node_id||""))}};
  const r=document.getElementById("refreshBtn");if(r)r.onclick=async()=>{r.classList.add("refreshing");r.textContent="Refreshing…";try{await refresh();render(k)}finally{r.classList.remove("refreshing");}};
 const g=document.getElementById("goNetwork");if(g)g.onclick=()=>render("network");
 const pr=document.getElementById("peerRefresh");if(pr)pr.onclick=async()=>{await refresh();render("network")};
 const cb=document.getElementById("connectBtn");if(cb)cb.onclick=async()=>{const a=document.getElementById("peerAddress").value.trim();if(!a)return toast("Enter a node address");cb.disabled=true;try{const x=await api("/api/connect?address="+encodeURIComponent(a),{method:"POST"});toast("Bootstrap complete");await refresh();render("network")}catch(e){toast("Connection failed: "+e.message)}finally{cb.disabled=false}};
 if(k==="network")loadNat();
 const nd=document.getElementById("natDiscover");if(nd)nd.onclick=async()=>{nd.disabled=true;const box=document.getElementById("natState");if(box)box.textContent="Discovering via STUN…";try{const r=await api("/api/network/nat/discover",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({stun_server:document.getElementById("natStunServer").value.trim(),second_stun_server:document.getElementById("natStunServer2").value.trim()})});renderNatState(r)}catch(e){if(box)box.textContent="STUN discovery failed: "+e.message+" (no reflexive address is claimed)";loadNat()}finally{nd.disabled=false}};
 const np=document.getElementById("natPunch");if(np)np.onclick=async()=>{const peer=document.getElementById("natPunchPeer").value.trim();if(!peer)return toast("Enter a peer ip:port first");np.disabled=true;const box=document.getElementById("natState");if(box)box.textContent="Punching "+peer+" — waiting for a probe acknowledgement…";try{const r=await api("/api/network/nat/punch",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({peer})});renderNatState(r)}catch(e){if(box)box.textContent="Hole punch failed: "+e.message;loadNat()}finally{np.disabled=false}};
 const vc=document.getElementById("voiceCall");if(vc)vc.onclick=()=>startCall("voice");
 const vdc=document.getElementById("videoCall");if(vdc)vdc.onclick=()=>startCall("video");
 const hc=document.getElementById("hangupCall");if(hc)hc.onclick=()=>stopCall();
 const sr=document.getElementById("storeRefresh");if(sr)sr.onclick=()=>render("store");
 const up=document.getElementById("uploadStorage");if(up)up.onclick=async()=>{const file=document.getElementById("storageFile").files[0],box=document.getElementById("storageUploadResult");if(!file)return toast("Choose a file first");if(file.size>64*1024*1024)return toast("Maximum upload size is 64 MB");up.disabled=true;try{const buf=await file.arrayBuffer(),bytes=new Uint8Array(buf);let hex="";for(const b of bytes)hex+=b.toString(16).padStart(2,"0");const r=await api("/api/storage/put",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({filename:file.name,data_hex:hex})});const resultText=summarizeStorageUpload(r);document.getElementById("downloadFileId").value=r.file_id;await refresh();render("storage");const resultBox=document.getElementById("storageUploadResult");if(resultBox)resultBox.textContent=resultText}catch(e){box.textContent="Upload failed: "+e.message}finally{up.disabled=false}};
 const dl=document.getElementById("downloadStorage");if(dl)dl.onclick=async()=>{const id=document.getElementById("downloadFileId").value.trim(),box=document.getElementById("storageDownloadResult");if(!/^[0-9a-fA-F]{64}$/.test(id))return toast("Enter a valid 64-hex file ID");dl.disabled=true;try{const r=await api("/api/storage/get?file_id="+encodeURIComponent(id));const raw=r.data_hex||"";const bytes=new Uint8Array(raw.length/2);for(let i=0;i<bytes.length;i++)bytes[i]=parseInt(raw.slice(i*2,i*2+2),16);const blob=new Blob([bytes],{type:"application/octet-stream"}),a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=r.filename||"awep2p-file";a.click();URL.revokeObjectURL(a.href);box.textContent="Reconstructed and downloaded: "+r.filename+" · "+r.size+" bytes"}catch(e){box.textContent="Download failed: "+e.message}finally{dl.disabled=false}};
 document.querySelectorAll(".replicate-manifest").forEach(btn=>{btn.onclick=async()=>{const fid=btn.dataset.fileId,sel=document.querySelector('.manifest-peer[data-file-id="'+fid+'"]'),box=document.getElementById("manifestReplicateResult");if(!sel||!sel.value)return toast("Choose a known peer first");btn.disabled=true;try{const r=await api("/api/storage/manifests/replicate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({recipient:sel.value,file_id:fid})});if(box)box.textContent=summarizeManifestReplication(r)}catch(e){if(box)box.textContent="Manifest replication failed: "+e.message}finally{btn.disabled=false}}});
 const rl=document.getElementById("rlSave");if(rl)rl.onclick=async()=>{const box=document.getElementById("rlResult");let payload;try{payload=parseResourceLimitsForm({sharing:document.getElementById("rlSharing").checked,cpu:document.getElementById("rlCpu").value,ramMb:document.getElementById("rlRam").value,storageMb:document.getElementById("rlStorage").value,bandwidthKbps:document.getElementById("rlBandwidth").value})}catch(e){if(box)box.textContent="Not saved: "+e.message;return}rl.disabled=true;try{const r=await api("/api/resources/limits",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});if(r.status!=="saved")throw new Error(r.error||"node did not confirm saving");await refresh();render("settings");const b2=document.getElementById("rlResult");if(b2)b2.textContent="Saved by the node and re-read from GET /api/resources/limits. Sharing is "+(payload.sharing_enabled?"ENABLED":"DISABLED")+" with the caps above.";toast("Resource limits saved")}catch(e){if(box)box.textContent="Save failed, limits unchanged on the node: "+e.message}finally{rl.disabled=false}};
 const ra=document.getElementById("raCheck");if(ra)ra.onclick=async()=>{const box=document.getElementById("raResult");let payload;try{payload=parseAdmissionForm({cpu:document.getElementById("raCpu").value,ramMb:document.getElementById("raRam").value,storageMb:document.getElementById("raStorage").value,bandwidthKbps:document.getElementById("raBandwidth").value})}catch(e){if(box)box.textContent=siteT("ra_invalid",{message:e.message});return}ra.disabled=true;if(box)box.textContent=siteT("ra_checking");try{const r=await api("/api/resources/admit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});if(box)box.innerHTML=renderAdmissionResult(summarizeAdmission(r))}catch(e){const rejected=summarizeAdmissionError(e.message);if(box){if(rejected)box.innerHTML=renderAdmissionResult(rejected);else box.textContent=siteT("ra_fail",{message:e.message})}}finally{ra.disabled=false}};
 const ipEx=document.getElementById("ipExport");if(ipEx)ipEx.onclick=async()=>{const box=document.getElementById("ipSyncResult");ipEx.disabled=true;try{const all=[];let offset=0;for(let page=0;page<64;page++){const r=await api("/api/identity/peers/export?offset="+offset);const batch=extractAnnouncementsForSync(r);if(!batch.length)break;all.push(...batch);offset+=batch.length}const blob=new Blob([JSON.stringify({announcements:all},null,2)],{type:"application/json"}),a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="awenet-peer-announcements.json";a.click();URL.revokeObjectURL(a.href);if(box)box.textContent="Exported "+all.length+" announcement(s) from GET /api/identity/peers/export. Give the file to another node to import; entries are local-unapproved key-possession proofs, not approvals."}catch(e){if(box)box.textContent="Export failed, nothing downloaded: "+e.message}finally{ipEx.disabled=false}};
 const ipFile=document.getElementById("ipImportFile");if(ipFile)ipFile.onchange=async()=>{const file=ipFile.files&&ipFile.files[0];ipFile.value="";if(!file)return;const box=document.getElementById("ipSyncResult");let parsed;try{parsed=JSON.parse(await file.text())}catch(_){if(box)box.textContent="Import failed: the chosen file is not valid JSON. Nothing was sent to the node.";return}const announcements=extractAnnouncementsForSync(parsed);if(!announcements.length){if(box)box.textContent="Import failed: no announcements array found (expected the {announcements:[...]} export shape). Nothing was sent to the node.";return}try{const r=await api("/api/identity/peers/sync",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({announcements})});const s=summarizePeerSyncReport(r);if(!s)throw new Error(r.error||"node did not confirm sync");await refresh();render(k);const b2=document.getElementById("ipSyncResult");if(b2)b2.textContent="Sync complete: node recorded "+s.recorded+" announcement(s), rejected "+s.rejected+(s.firstError?" (first rejection: "+s.firstError+")":"")+". Recorded entries are local-unapproved: key possession only, no trust granted."}catch(e){if(box)box.textContent="Import failed, registry unchanged by this attempt: "+e.message}};
 const hb=document.getElementById("healthBtn");if(hb)hb.onclick=async()=>{const box=document.getElementById("healthResult");try{const x=await api("/api/health");box.innerHTML='<span class="status"><i></i>Health check passed</span><div class="detail" style="margin-top:8px">'+esc(JSON.stringify(x))+'</div>'}catch(e){box.textContent="Health check failed: "+e.message}};
  const gen=async(kind,payload)=>{try{const r=await api("/api/federation/generate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind,...payload})});if(r.status!=="generated")throw new Error(r.error||"generation failed");const blob=new Blob([r.content],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=r.filename;a.click();URL.revokeObjectURL(a.href);toast("Generated "+r.filename)}catch(e){toast("Generation failed: "+e.message)}};
  const gn=document.getElementById("genNode");if(gn)gn.onclick=()=>gen("awenode",{name:document.getElementById("fedNodeName").value.trim()||"AWE Data Centre",endpoint:document.getElementById("fedEndpoint").value.trim()||live.node_address,bootstrap:document.getElementById("fedBootstrap").value.split(",").map(x=>x.trim()).filter(Boolean),data_centre_id:document.getElementById("fedNodeDcId")?.value.trim()||live.federation?.data_centre_id||""});
  const gd=document.getElementById("genDc");if(gd)gd.onclick=()=>gen("awedc",{data_centre_id:document.getElementById("fedDcId").value.trim(),name:document.getElementById("fedDcName").value.trim()||"AWE Data Centre",endpoints:document.getElementById("fedEndpoints").value.split(",").map(x=>x.trim()).filter(Boolean)});
  const gg=document.getElementById("genDgc");if(gg)gg.onclick=()=>gen("dgc",{owner_data_centre_id:document.getElementById("fedOwnerDc").value.trim(),name:document.getElementById("fedGroupName").value.trim()||"AWE Data Group",data_centre_ids:document.getElementById("fedCentres").value.split(",").map(x=>x.trim()).filter(Boolean)});
  const imp=document.getElementById("importFed");if(imp)imp.onclick=async()=>{const file=document.getElementById("fedFile").files[0],box=document.getElementById("fedResult");if(!file)return toast("Choose a configuration file");imp.disabled=true;try{const content=await file.text(),kind=document.getElementById("fedKind").value,r=await api("/api/federation/import",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind,content})});if(r.status!=="imported")throw new Error(r.error||"import failed");box.textContent="Imported successfully. AWENET membership is now stored in this running node.";await refresh();render("federation");toast("AWENET configuration imported")}catch(e){box.textContent="Import failed: "+e.message}finally{imp.disabled=false}};
 if(k==="messenger"){loadMessenger();loadPrekeyBundle();} if(k==="communities"){
  const load=async()=>{try{const [g,c]=await Promise.all([api("/api/groups"),api("/api/channels")]);document.getElementById("groupList").innerHTML=(g.groups||[]).map(x=>'<div class="list-row"><b>'+esc(x.title)+'</b><span>'+esc(x.id)+'</span><span>'+esc(x.members?.length||0)+' members'+(x.e2e?' · E2E sender keys known: '+esc(x.e2e.known_sender_keys||0)+(x.e2e.own_epoch?' · own epoch '+esc(x.e2e.own_epoch):' · no own key yet'):'')+'</span>'+(x.messages||[]).map(m=>'<span>'+esc(m.text)+(m.e2e?' · E2E':' · not E2E (legacy)')+'</span>').join("")+'</div>').join("")||'<div class="empty">No groups yet.</div>';const ge=document.getElementById("groupE2eState");if(ge)ge.textContent=g.e2e?.group_e2e?("Group end-to-end encryption: "+g.e2e.group_e2e.scheme+". Plaintext fallback: "+(g.e2e.group_e2e.plaintext_fallback?"on":"off")+"."):"Group end-to-end encryption status unavailable on this node.";document.getElementById("channelList").innerHTML=(c.channels||[]).map(x=>'<div class="list-row"><b>'+esc(x.title)+'</b><span>'+esc(x.subscribers?.length||0)+' subscribers</span></div>').join("")||'<div class="empty">No channels yet.</div>'}catch(e){toast("Community load failed: "+e.message)}};
  const gm=document.getElementById("updateGroupMembers");if(gm)gm.onclick=async()=>{const st=document.getElementById("groupMembersState");const split=id=>document.getElementById(id).value.split(",").map(x=>x.trim()).filter(Boolean);try{const r=await api("/api/groups/members",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({group_id:document.getElementById("groupMembersId").value.trim(),add:split("groupAddMembers"),remove:split("groupRemoveMembers")})});if(st)st.textContent=r.status==="unchanged"?"No membership change.":"Members updated ("+(r.group?.members||[]).length+" member(s)); encryption epoch "+(r.epoch_rotated?"rotated to "+r.epoch:"not rotated")+", notified "+r.notified_members+" node(s).";await load()}catch(e){if(st)st.textContent="Member update failed: "+e.message;toast(e.message)}};
  const cg=document.getElementById("createGroup");if(cg)cg.onclick=async()=>{try{await api("/api/groups/create",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({title:document.getElementById("groupTitle").value.trim(),members:document.getElementById("groupMembers").value.split(",").map(x=>x.trim()).filter(Boolean)})});await load()}catch(e){toast(e.message)}};
  const cc=document.getElementById("createChannel");if(cc)cc.onclick=async()=>{try{await api("/api/channels/create",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({title:document.getElementById("channelTitle").value.trim()})});await load()}catch(e){toast(e.message)}};
  const sg=document.getElementById("sendGroupMessage");if(sg)sg.onclick=async()=>{const st=document.getElementById("groupSendState");try{const r=await api("/api/groups/send",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({group_id:document.getElementById("groupMessageId").value.trim(),text:document.getElementById("groupMessageText").value.trim(),e2e:true})});if(st)st.textContent="Sent end-to-end encrypted ("+r.scheme+") to "+r.delivered_members+" member(s); sender key newly distributed to "+r.key_distributed_members+((r.key_undistributed_members||[]).length?"; cannot yet be read by "+r.key_undistributed_members.length+" member(s) whose identity key is not known — no plaintext was sent":"")+".";await load()}catch(e){if(st)st.textContent="Group send failed: "+e.message;toast(e.message)}};
  const scb=document.getElementById("subscribeChannel");if(scb)scb.onclick=async()=>{try{await api("/api/channels/subscribe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({channel_id:document.getElementById("channelId").value.trim()})});await load()}catch(e){toast(e.message)}};
  const pcb=document.getElementById("publishChannel");if(pcb)pcb.onclick=async()=>{try{await api("/api/channels/publish",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({channel_id:document.getElementById("channelId").value.trim(),text:document.getElementById("channelMessageText").value.trim()})});await load()}catch(e){toast(e.message)}};
  load();
 }

 const sc=document.getElementById("storeCatalog");if(sc)loadStore();
 const pkAction=async(path,extra)=>{const recipient=document.getElementById("msgRecipient")?.value.trim(),state=document.getElementById("msgState");try{const r=await api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({recipient,...(extra||{})})});if(state)state.textContent="Prekeys: "+r.status+(r.note?" — "+r.note:"");await loadMessenger()}catch(e){if(state)state.textContent="Prekey action failed: "+e.message}};
 const pubPk=document.getElementById("publishPrekeys");if(pubPk)pubPk.onclick=()=>pkAction("/api/messenger/prekeys/publish");
 const reqPk=document.getElementById("requestPrekeys");if(reqPk)reqPk.onclick=()=>pkAction("/api/messenger/prekeys/request");
 const rotPk=document.getElementById("rotatePrekeys");if(rotPk)rotPk.onclick=()=>pkAction("/api/messenger/prekeys/rotate",{});
 const repPk=document.getElementById("replenishPrekeys");if(repPk)repPk.onclick=()=>pkAction("/api/messenger/prekeys/replenish",{});
 const refPk=document.getElementById("refreshPrekeyBundle");if(refPk)refPk.onclick=()=>loadPrekeyBundle();
 const impPk=document.getElementById("importPrekeyBundle");if(impPk)impPk.onclick=async()=>{const box=document.getElementById("prekeyImportResult"),raw=document.getElementById("prekeyImportJson")?.value.trim()||"";let bundle;try{const parsed=JSON.parse(raw);bundle=parsed?.bundle||parsed}catch(_){if(box)box.textContent=siteT("pk_bundle_import_fail",{message:"invalid JSON"});return}impPk.disabled=true;try{const r=await api("/api/messenger/prekeys/import",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({bundle})});if(box)box.textContent=siteT("pk_bundle_import_ok",{owner:r.owner||""});await loadPrekeyBundle();await loadMessenger()}catch(e){if(box)box.textContent=siteT("pk_bundle_import_fail",{message:e.message})}finally{impPk.disabled=false}};
 const sm=document.getElementById("sendMsg");if(sm)sm.onclick=async()=>{const recipient=document.getElementById("msgRecipient").value.trim(),message=document.getElementById("msgText").value.trim(),state=document.getElementById("msgState");if(!recipient||!message)return toast("Recipient and message are required");sm.disabled=true;try{const r=await api("/api/messenger/send",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({recipient,text:message})});state.textContent="Queued: "+r.message.id;document.getElementById("msgText").value="";await loadMessenger()}catch(e){state.textContent="Send failed: "+e.message}finally{sm.disabled=false}};
}
async function loadStore(){
 const box=document.getElementById("storeCatalog");if(!box)return;
 try{
  const data=await api("/api/store/catalog");
  const installed=new Map((data.installed||[]).map(x=>[x.id,x.version]));
  const apps=data.apps||[];
  if(!apps.length){box.innerHTML='<div class="empty">No verified packages are cached on this node yet.</div>';return}
  box.innerHTML=apps.map(item=>{
   const m=item.manifest||{}, perms=(m.permissions||[]).map(esc), current=installed.get(m.id);
   const installedText=current?'<span class="status"><i></i>Installed '+esc(current)+'</span>':'<button class="primary store-install" data-hash="'+esc(item.package_hash)+'">Install</button>';
   return '<div class="card store-card"><div class="store-icon">◈</div><b>'+esc(m.name||m.id)+'</b><p>'+esc(m.id)+' · v'+esc(m.version)+' · '+esc(m.kind)+' · '+esc(m.size)+' bytes</p><div class="muted">Permissions: '+(perms.length?perms.join(", "):"none")+'</div><div style="margin-top:12px">'+installedText+'</div></div>';
  }).join("");
  box.querySelectorAll(".store-install").forEach(btn=>btn.onclick=async()=>{
   const item=apps.find(x=>x.package_hash===btn.dataset.hash);if(!item)return;
   const perms=item.manifest?.permissions||[];
   if(perms.length&&!confirm("This package requests: "+perms.join(", ")+"\n\nGrant these capabilities and install it?"))return;
   btn.disabled=true;
   try{const r=await api("/api/store/install",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({package_hash:btn.dataset.hash,granted_permissions:perms})});if(r.status!=="installed")throw new Error(r.error||"installation failed");toast("Installed "+r.app.id);await loadStore()}catch(e){toast("Install failed: "+e.message)}finally{btn.disabled=false}
  });
 }catch(e){box.innerHTML='<div class="empty">AWEStore unavailable: '+esc(e.message)+'</div>'}
}
function summarizeManifestReplication(result) {
  if(result&&result.status==="rejected")
    return "Peer "+(result.recipient||"unknown")+" rejected the manifest"+
      (result.ack_reason?": "+result.ack_reason:"")+". It was NOT stored by the peer.";
  if(!result||result.status!=="sent")
    return "Manifest replication was not sent: "+((result&&result.error)||"unexpected node response")+".";
  const rtt=typeof result.rtt_ms==="number"?" (transport RTT "+result.rtt_ms+" ms)":"";
  if(result.confirmed===true&&result.ack_status==="accepted")
    return "Manifest sent to peer "+(result.recipient||"unknown")+rtt+
      ". The peer ACKed that it stored the manifest.";
  if(result.confirmed===true&&result.ack_status==="already_present")
    return "Manifest sent to peer "+(result.recipient||"unknown")+rtt+
      ". The peer ACKed that it already holds a manifest for this file.";
  return "Manifest sent to peer "+(result.recipient||"unknown")+rtt+
    ". Delivery is NOT confirmed: no manifest ACK arrived, so this does not prove the peer stored it.";
}
function renderStorageManifests(data, peers) {
  const escHtml=x=>String(x??"").replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[c]));
  if(!data||data.status!=="ok"||!Array.isArray(data.manifests))
    return '<div class="empty">Stored-object list unavailable: the node did not return manifest data (not connected or endpoint error). Nothing is shown rather than invented.</div>';
  let out="";
  if(data.invalid>0)out+='<div class="notice">'+escHtml(data.invalid)+' persisted manifest(s) were invalid and are not listed as stored objects.</div>';
  if(data.truncated)out+='<div class="notice">List truncated at the node export limit of '+escHtml(data.limit)+'; more manifests exist locally.</div>';
  if(!data.manifests.length)return out+'<div class="empty">No stored objects yet: this node has no persisted storage manifests.</div>';
  return out+'<div class="list">'+data.manifests.map(m=>{
    const name=m.filename?escHtml(m.filename):"(unnamed)";
    const size=typeof m.original_size==="number"?m.original_size+" bytes":"size unknown";
    const shards=typeof m.shards==="number"?m.shards+" shards":"shards unknown";
    const conf=typeof m.placements_confirmed==="number"?m.placements_confirmed+" confirmed placements":"placements unknown";
    const known=(Array.isArray(peers)?peers:[]).filter(p=>p&&/^[0-9a-fA-F]{64}$/.test(p.awe_id||""));
    const fid=/^[0-9a-fA-F]{64}$/.test(m.file_id||"")?m.file_id:"";
    const action=!fid?'<span>replication unavailable: invalid file ID</span>'
      :!known.length?'<span>replication unavailable: no known peers</span>'
      :'<span><select class="manifest-peer" data-file-id="'+escHtml(fid)+'">'+known.map(p=>'<option value="'+escHtml(p.awe_id)+'">'+escHtml(p.id||p.awe_id)+'</option>').join("")+'</select> <button class="secondary replicate-manifest" data-file-id="'+escHtml(fid)+'">Replicate manifest</button></span>';
    return '<div class="list-row"><span>'+name+'</span><b>'+escHtml(m.file_id)+'</b><span>'+escHtml(size)+' · '+escHtml(shards)+' · '+escHtml(conf)+'</span>'+action+'</div>';
  }).join("")+'</div>';
}
function summarizeStorageUpload(result) {
  const failures = Array.isArray(result && result.failures) ? result.failures : [];
  const ackWarnings = failures.filter((item) =>
    item && typeof item.warning === "string" && /ack not confirmed/i.test(item.warning)
  );
  const errors = failures.filter((item) => item && typeof item.error === "string");
  const otherWarnings = failures.filter((item) =>
    item && typeof item.warning === "string" && !/ack not confirmed/i.test(item.warning)
  );
  const remoteTransfers = Number.isSafeInteger(Number(result && result.sent_remote))
    ? Math.max(0, Number(result.sent_remote))
    : 0;
  const confirmedRemote = Number.isSafeInteger(Number(result && result.confirmed_remote))
    ? Math.max(0, Number(result.confirmed_remote))
    : 0;
  const reportedUnconfirmed = Number.isSafeInteger(Number(result && result.unconfirmed_remote))
    ? Math.max(0, Number(result.unconfirmed_remote))
    : Math.max(0, remoteTransfers - confirmedRemote);
  const status = result && result.status;
  const unconfirmedRemote = Math.max(
    reportedUnconfirmed,
    ackWarnings.length,
    status === "stored_unconfirmed" ? 1 : 0
  );
  const localWrites = Number.isSafeInteger(Number(result && result.stored_local))
    ? Math.max(0, Number(result.stored_local))
    : 0;
  const fileId = result && typeof result.file_id === "string" ? result.file_id : "unknown file";
  const manifestReplication = Array.isArray(result && result.manifest_replication)
    ? result.manifest_replication : [];
  const manifestConfirmed = manifestReplication.filter((r) =>
    r && r.confirmed === true && (r.ack_status === "accepted" || r.ack_status === "already_present")
  ).length;
  const manifestEvidence = manifestReplication.length
    ? ` Manifest auto-replication ACK-confirmed by ${manifestConfirmed}/${manifestReplication.length} placement peers.`
    : " Manifest auto-replication: no remote placement peers reported.";
  const evidence = `${localWrites} local shard writes; ${confirmedRemote} peer-bound durable remote shard placements confirmed; ${unconfirmedRemote} remote shard placements unconfirmed.${manifestEvidence}`;

  if (errors.length || status === "partial") {
    return `Partial upload: ${fileId} · ${evidence} ${errors.length} transfer failures.`;
  }
  if (ackWarnings.length || otherWarnings.length || unconfirmedRemote > 0 || status === "stored_unconfirmed") {
    return `Upload completed with unverified remote state: ${fileId} · ${evidence}`;
  }
  if (status === "stored") {
    if (confirmedRemote > 0) return `Upload stored: ${fileId} · ${evidence}`;
    if (localWrites > 0) {
      return `Stored locally: ${fileId} · ${localWrites} local shard writes; no remote durability is confirmed.${manifestEvidence}`;
    }
    return `No durable placement confirmed: ${fileId} · ${evidence}`;
  }
  return `Upload status unknown: ${fileId} · ${evidence}`;
}
function toast(t){const e=document.createElement("div");e.className="toast";e.setAttribute("role","status");e.textContent=t;e.style="position:fixed;right:22px;bottom:22px;background:#111829;color:#fff;padding:11px 15px;border-radius:9px;font-size:11px;z-index:10";document.body.appendChild(e);setTimeout(()=>e.remove(),2200)}
navs.forEach(n=>n.addEventListener("click",e=>{e.preventDefault();render(n.dataset.view)}));
(async()=>{render("dashboard");await refresh();render("dashboard");setInterval(async()=>{await refresh();if(title.textContent===pages.dashboard[0])render("dashboard")},5000);setInterval(pollCallSignals,1000)})();
