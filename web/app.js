'use strict';
const $=s=>document.querySelector(s), view=$('#view'), sheet=$('#sheet');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
const H={'Content-Type':'application/json','X-Unraid-Go':'1'};
const SCOPES='info+array+docker+vms+notifications+share+disk+logs:read_any,array+docker+vms+notifications:update_any';
let net={where:'web',unraid:''},conf=null,tab='home',data={},timer,q='',only=true,busy=false;
let favs=(document.cookie.match(/(?:^|; )favs=([^;]*)/)?.[1]||'').split('~').filter(Boolean),sort='name',upd=false,X={},due={},stats={},ws=null,retry=0,ticks=0;

class SignIn extends Error{}
async function api(query,variables,key,more){
  const r=await fetch('/api',{method:'POST',headers:{...H,...key&&{'x-api-key':key},...more},body:JSON.stringify({query,variables})});
  if(r.status===401)throw new SignIn('Unraid didn\'t accept that key.');
  let j;try{j=await r.json()}catch{throw new Error(r.status===429||r.status===503?'Too many requests. Wait a moment.':'Unraid isn\'t answering (error '+r.status+').')}
  if(j.errors?.length){
    const e=j.errors[0],c=e.extensions?.code;
    if(c==='UNAUTHENTICATED'||/api key|unauthorized/i.test(e.message))throw new SignIn('Unraid didn\'t accept that key.');
    if(c==='GRAPHQL_VALIDATION_FAILED'||/^Cannot query field/.test(e.message))throw new Error('This needs Unraid 7.3.2 or later. Update Unraid under Tools > Update OS.');
    if(!j.data||Object.values(j.data).every(v=>v==null))throw new Error(c==='FORBIDDEN'||/forbidden/i.test(e.message)?'Your API key isn\'t allowed to do that.':e.message);
  }
  return j.data;
}

const size=(n,u=1000)=>{n=Number(n)||0;const k=['B','KB','MB','GB','TB','PB'];let i=0;while(n>=u&&i<5){n/=u;i++}return n.toFixed(n<10&&i?1:0)+' '+k[i]};
const pct=(a,b)=>Number(b)?Math.round(a/b*100):0;
const bar=p=>`<div class="bar"><i class="${p>=95?'full':p>=85?'hot':''}" style="width:${Math.min(100,p)}%"></i></div>`;
const ring=(l,p)=>`<div class="card ring"><svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="51" pathLength="100"/><circle class="v ${p>=95?'full':p>=85?'hot':''}" cx="60" cy="60" r="51" pathLength="100" stroke-dasharray="${Math.min(100,p)} 100"/></svg><p class="big">${p}%</p><p class="dim">${l}</p></div>`;
const ago=t=>{const m=Math.max(0,(Date.now()-new Date(t))/6e4);return m<60?Math.round(m)+' min':m<1440?Math.round(m/60)+' hr':Math.round(m/1440)+' days'};
const nm=c=>(c.names[0]||'').replace(/^\//,'');
const link=c=>{const n=nm(c),w=conf?.addresses[n],u=net.where==='lan'?c.webUiUrl||w:w;return c.state==='RUNNING'&&/^https?:/.test(u||'')?u:''};
const isSelf=c=>!!conf&&c.id.slice(-64).startsWith(conf.self);
const vital=c=>isSelf(c)||!!conf?.protected.some(x=>x.toLowerCase()===nm(c).toLowerCase());
const icon=c=>`<span class="ico"><em>${esc(nm(c)[0]?.toUpperCase())}</em>${/^https:/.test(c.iconUrl||'')?`<img src="${esc(c.iconUrl)}" alt="" loading="lazy">`:''}</span>`;
const upSecs=c=>{const m=/^Up (.*?)(second|minute|hour|day|week|month|year)/.exec(c.status);return m?(parseInt(m[1])||1)*{second:1,minute:60,hour:3600,day:86400,week:604800,month:2.6e6,year:3.2e7}[m[2]]:Infinity};
const st=c=>stats[c.id.slice(-64)];
const memB=c=>{const m=/^([\d.]+)\s*([KMGT]?)i?B/.exec(st(c)?.memUsage||'');return m?m[1]*1024**' KMGT'.indexOf(m[2]||' '):-1};
const use=c=>{const s=st(c);return s?`${s.cpuPercent.toFixed(1)}% CPU, ${s.memUsage.split(' / ')[0]} RAM`:''};
function toast(t,hold){const e=$('#toast');e.textContent=t;e.classList.add('on');clearTimeout(e.t);if(!hold)e.t=setTimeout(()=>e.classList.remove('on'),3500)}
function fail(e){if(e instanceof SignIn)return signIn();$('#err').textContent=navigator.onLine?(e instanceof TypeError?'Can\'t reach the server.':e.message):'You\'re offline.';$('#err').hidden=false}

const Q={
home:`{info{os{hostname uptime} versions{core{unraid}}} metrics{cpu{percentTotal} memory{percentTotal total available}} array{state capacity{kilobytes{used total free}} parityCheckStatus{status progress speed errors date}} notifications{overview{unread{total}}}}`,
docker:`{docker{containers{id names image state status isUpdateAvailable webUiUrl iconUrl}}}`,
vms:`{vms{domains{id name state}}}`,
disks:`{array{state parities{id name device status temp size isSpinning numErrors color} disks{id name device status temp size fsSize fsUsed isSpinning numErrors warning critical color} caches{id name device status temp size fsSize fsUsed isSpinning numErrors warning critical color}}}`,
alerts:`{notifications{overview{unread{total}} list(filter:{type:UNREAD,offset:0,limit:50}){id title subject description importance formattedTimestamp}}}`};

const V={
home(d){
  const a=d.array,c=a.capacity.kilobytes,p=pct(c.used,c.total),k=a.parityCheckStatus,m=d.metrics,run=k.status==='RUNNING',pa=k.status==='PAUSED';
  $('#name').textContent=d.info.os.hostname||'Unraid';
  const cpu=Math.round(m.cpu?.percentTotal??0),mem=Math.round(m.memory?.percentTotal??0);
  return `<div class="top"><div class="two">${ring('CPU',cpu)}${ring('Memory',mem)}</div>${tiles()}</div><div class="secs">${extra()}
  <section><h2>Array</h2><div class="card"><p><span class="st ${a.state==='STARTED'?'on':'warn'}">${a.state==='STARTED'?'Started':esc(a.state.toLowerCase().replace(/_/g,' '))}</span></p>
  <p class="big">${size(c.free*1024)} free</p><p class="dim">${size(c.used*1024)} used of ${size(c.total*1024)}</p>${bar(p)}</div></section>
  <section><h2>Parity check</h2><div class="card">${run||pa?`<p class="big">${k.progress??0}%</p><p class="dim">${pa?'Paused':'Running'+(k.speed>0?' at '+esc(k.speed)+' MB/s':'')}</p>${bar(k.progress??0)}
  <div class="acts"><button data-p="${pa?'resume':'pause'}">${pa?'Resume':'Pause'}</button><button class="bad" data-p="cancel">Cancel check</button></div>`
  :`<p>${k.date?'Last check '+ago(k.date)+' ago'+(k.errors!=null?', '+k.errors+' errors':''):'No check on record'}</p><div class="acts"><button data-p="start">Start parity check</button></div>`}<div class="acts"><button data-hist>Past checks</button></div></div></section>
  <section><h2>Server</h2><div class="card"><p>Unraid ${esc(d.info.versions.core.unraid)}</p><p class="dim">Up ${ago(d.info.os.uptime)}</p><div class="acts"><button data-logs>System logs</button></div></div></section></div>`},
docker(d){
  const all=d.docker.containers.slice().sort((a,b)=>nm(a).localeCompare(nm(b),undefined,{sensitivity:'base'})),on=all.filter(c=>c.state!=='EXITED').length;
  const ups=all.filter(c=>c.isUpdateAvailable),live=sort==='cpu'||sort==='mem',run=c=>c.state==='EXITED'?1:0;
  const s=all.filter(c=>(upd?c.isUpdateAvailable:!only||c.state!=='EXITED')&&nm(c).toLowerCase().includes(q.toLowerCase()));
  if(sort==='status')s.sort((a,b)=>run(a)-run(b));if(sort==='recent')s.sort((a,b)=>upSecs(a)-upSecs(b)||0);
  if(sort==='cpu')s.sort((a,b)=>(st(b)?.cpuPercent??-1)-(st(a)?.cpuPercent??-1));if(sort==='mem')s.sort((a,b)=>memB(b)-memB(a));
  return `<input id="q" type="search" placeholder="Find a container" aria-label="Find a container" value="${esc(q)}">
  <div class="filter chips"><button id="only" aria-pressed="${only&&!upd}">Running ${on}</button><button id="ups" aria-pressed="${upd}">Updates ${ups.length}</button><select id="sort" aria-label="Sort by">${[['name','Name'],['status','Status'],['recent','Recently started'],['cpu','CPU use'],['mem','Memory use']].map(([v,l])=>`<option value="${v}"${v===sort?' selected':''}>${l}</option>`).join('')}</select></div>
  ${upd?`<div class="filter">${ups.length?'<button class="pri" id="upall">Update all</button>':''}<button id="check">Check for updates</button></div>`:''}
  ${live?`<p class="note">${Object.keys(stats).length?'100% CPU is one full core.':'Reading usage'}</p>`:''}
  ${s.length?`<div class="list">${s.map(c=>`<button class="row" data-c="${esc(c.id)}">${icon(c)}<span><strong>${favs.includes(nm(c))?'<i class="star">★</i> ':''}${esc(nm(c))}</strong><span class="dim">${esc(live&&use(c)||c.status)}</span></span>${c.isUpdateAvailable?'<span class="st warn">Update</span>':''}${dot(c.state)}</button>`).join('')}</div>`:`<p class="note">${upd&&!q?'Everything is up to date.':'No containers match.'+(only&&!upd?' Tap Running to include stopped ones.':'')}</p>`}`},
vms(d){const v=d.vms?.domains||[];return v.length?`<div class="list">${v.map(x=>`<button class="row" data-v="${esc(x.id)}"><span class="ico"><em>${esc(x.name?.[0])}</em></span><span><strong>${esc(x.name)}</strong></span>${dot(x.state)}</button>`).join('')}</div>`:'<p class="note">No virtual machines.</p>'},
disks(d){
  const row=x=>{const p=pct(x.fsUsed,x.fsSize),ok=x.status==='DISK_OK',t=x.temp,hot=t&&t>=(x.warning||45);
    return `<button class="row" data-k="${esc(x.id)}"><div class="grow"><strong>${esc(x.name)}</strong><span class="dim">${x.fsSize?size(x.fsUsed*1024)+' of '+size(x.fsSize*1024)+' used':size(x.size*1024)}${Number(x.numErrors)?', <span class="st err">'+esc(x.numErrors)+' errors</span>':''}</span>${x.fsSize?bar(p):''}</div><span class="st ${!ok?'err':hot?'warn':''}">${!ok?esc(String(x.status).replace('DISK_','').toLowerCase()):x.isSpinning===false?'Standby':t?t+'°C':'OK'}</span></button>`};
  const g=(t,l)=>{l=l.filter(x=>x.status!=='DISK_NP');return l.length?`<h2>${t}</h2><div class="list">${l.map(row).join('')}</div>`:''};
  return g('Parity',d.array.parities)+g('Array',d.array.disks)+g('Pools',d.array.caches)+shares()},
alerts(d){const l=d.notifications.list;return l.length?`<div class="filter"><button data-all>Archive all</button></div><div class="list">${l.map(n=>`<div class="row"><div class="grow"><span class="st ${{ALERT:'err',WARNING:'warn'}[n.importance]||''}">${esc(n.importance[0]+n.importance.slice(1).toLowerCase())}</span><strong>${esc(n.title)}</strong><span>${esc(n.description||n.subject)}</span><br><span class="dim">${esc(n.formattedTimestamp)}</span></div><button data-n="${esc(n.id)}">Archive</button></div>`).join('')}</div>`:'<p class="note">Nothing unread.</p>'}};
const dot=s=>`<span class="st ${{RUNNING:'on',IDLE:'on',PAUSED:'warn',CRASHED:'err'}[s]||''}">${{RUNNING:'Running',IDLE:'Running',PAUSED:'Paused',CRASHED:'Crashed'}[s]||'Stopped'}</span>`;

// Shares need a permission that older keys don't have, so they load on their own.
function shares(){
  const l=X.shares;if(!l)return '';
  if(l==='denied')return `<h2>Shares</h2><p class="note">Your key can't read shares. <button class="lnk" data-set>Change the key</button></p>`;
  return l.length?`<h2>Shares</h2><p class="note">Free space on the disks each share uses.</p><div class="list">${l.map(x=>`<div class="row"><div class="grow"><strong>${esc(x.name)}</strong><span class="dim">${size(x.free*1024)} free</span></div><span class="st ${/^green/.test(x.color)?'on':/^yellow/.test(x.color)?'warn':''}">${/^green/.test(x.color)?'Protected':/^yellow/.test(x.color)?'Not all protected':''}</span></div>`).join('')}</div>`:'';
}
async function getShares(){
  try{X.shares=(await api('{shares{name free color}}')).shares.sort((a,b)=>a.name.localeCompare(b.name,undefined,{sensitivity:'base'}))}
  catch(e){if(/isn't allowed/.test(e.message))X.shares='denied'}
  if(tab==='disks')draw();
}
const tile=(l,v)=>`<div class="card"><p class="dim">${l}</p><p class="mid">${v}</p></div>`;
const tiles=()=>`<div class="three">${tile('CPU temp',X.temp||'--')}${tile('Network in',X.net?size(X.net.i)+'/s':'--')}${tile('Network out',X.net?size(X.net.o)+'/s':'--')}</div>`;
function extra(){
  const dc=data.docker?.docker.containers,f=favs.map(x=>dc?.find(c=>nm(c)===x)).filter(Boolean),u=dc?.filter(c=>c.isUpdateAvailable).length;
  return `<section class="all"><h2>Favorites</h2>${f.length?`<div class="favs">${f.map(c=>{const h=link(c),t=icon(c)+`<span>${esc(nm(c))}</span>`+(c.state==='RUNNING'?'':'<span class="st">'+(c.state==='PAUSED'?'Paused':'Stopped')+'</span>');return h?`<a href="${esc(h)}" target="_blank" rel="noopener">${t}</a>`:`<button data-c="${esc(c.id)}">${t}</button>`}).join('')}</div>`:favs.length&&!dc?'<p class="note">Loading</p>':'<p class="note">Tap a container on the Docker screen, then Add to favorites.</p>'}</section>
  ${u?`<section class="all"><h2>Updates</h2><button class="btn wide" data-upd>${u} container${u>1?'s have updates':' has an update'}</button></section>`:''}`}

// Slower numbers for Home, each on its own schedule
function extras(){
  const run=(k,ms,f)=>{const n=Date.now();if(n-(due[k]||0)<ms)return;due[k]=n;f().then(()=>{if(tab==='home')draw()}).catch(()=>{})};
  run('docker',60000,async()=>{data.docker=await api(Q.docker)});
  run('temp',30000,async()=>{const s=((await api('{metrics{temperature{sensors{type current{value unit}}}}}')).metrics.temperature?.sensors||[]).filter(x=>/^CPU_/.test(x.type));if(s.length)X.temp=Math.round(Math.max(...s.map(x=>x.current.value)))+'°'+s[0].current.unit[0]});
  run('net',4000,async()=>{const l=(await api('{metrics{network{name bytesReceived bytesSent}}}')).metrics.network,n=[conf?.iface,'bond0','br0','eth0'].map(i=>l.find(x=>x.name===i)).find(Boolean);if(!n)return;
    const c={t:Date.now(),i:+n.bytesReceived,o:+n.bytesSent},p=X.last,s=p&&(c.t-p.t)/1000;if(s>0&&s<30&&c.i>=p.i&&c.o>=p.o)X.net={i:(c.i-p.i)/s,o:(c.o-p.o)/s};X.last=c});
}

// Live CPU and memory per container. Runs only while it's on screen.
async function openStats(){
  const hold=ws={close(){}};
  try{
    const k=await(await fetch('/key',{method:'POST',headers:H})).text();if(ws!==hold)return;
    const s=ws=new WebSocket(location.origin.replace(/^http/,'ws')+'/live','graphql-transport-ws');
    s.onopen=()=>s.send(JSON.stringify({type:'connection_init',payload:{'x-api-key':k}}));
    s.onmessage=e=>{const m=JSON.parse(e.data);
      if(m.type==='connection_ack')s.send(JSON.stringify({id:'1',type:'subscribe',payload:{query:'subscription{dockerContainerStats{id cpuPercent memUsage}}'}}));
      else if(m.type==='ping')s.send('{"type":"pong"}');
      else if(m.type==='next'){const c=m.payload.data?.dockerContainerStats;if(c)stats[c.id.slice(-64)]=c}};
    s.onclose=()=>{if(ws===s){ws=null;retry=Date.now()+5000}};
  }catch{ws=null;retry=Date.now()+5000}
}
setInterval(()=>{
  const usage=tab==='docker'&&(sort==='cpu'||sort==='mem'),on=!document.hidden&&!$('nav').hidden&&(usage||(sheet.open&&sheet.dataset.c));
  if(on&&!ws&&Date.now()>retry)openStats();else if(!on&&ws){const w=ws;ws=null;stats={};w.close()}
  const u=$('#use'),s=u&&stats[(sheet.dataset.c||'').slice(-64)];if(s)u.textContent=use({id:sheet.dataset.c});
  if(usage&&on&&++ticks%3===0)draw();
},1000);

async function saveFavs(n){favs=favs.includes(n)?favs.filter(x=>x!==n):[...favs,n];await fetch('/favs',{method:'POST',headers:{...H,'X-Favs':favs.join('~')}}).catch(()=>{});draw()}
async function past(){
  sheet.innerHTML='<h3>Past parity checks</h3><div id="ph"><p class="note">Loading</p></div><div class="acts"><button data-x>Close</button></div>';sheet.showModal();
  try{const l=(await api('{parityHistory{date duration speed status errors}}')).parityHistory;
    $('#ph').innerHTML=l.length?`<div class="list">${l.map(x=>`<div class="row"><div class="grow"><strong>${x.date?new Date(x.date).toLocaleDateString(undefined,{year:'numeric',month:'short',day:'numeric'}):'Unknown date'}</strong><span class="dim">${dur(x.duration)}${x.status==='COMPLETED'&&parseFloat(x.speed)?' at '+esc(x.speed):''}</span></div><span class="st ${x.errors?'err':x.status==='COMPLETED'?'on':'warn'}">${x.errors?esc(x.errors)+' errors':x.status==='COMPLETED'?'No errors':x.status==='CANCELLED'?'Canceled':'Failed'}</span></div>`).join('')}</div>`:'<p class="note">No checks on record.</p>'}
  catch(e){if($('#ph'))$('#ph').textContent=e.message}
}
const dur=s=>s>=3600?Math.floor(s/3600)+' hr '+Math.round(s%3600/60)+' min':s>=60?Math.round(s/60)+' min':(s||0)+' sec';
async function updateAll(l){
  if(busy)return;busy=true;sheet.close();const bad=[];let i=0;
  for(const c of l){toast(`Updating ${++i} of ${l.length}: ${nm(c)}`,true);try{await api('mutation($id:PrefixedID!){docker{updateContainer(id:$id){id}}}',{id:c.id})}catch(e){if(e instanceof SignIn){busy=false;return signIn()}bad.push(nm(c))}}
  busy=false;toast(bad.length?'Didn\'t update: '+bad.join(', '):'All updates done',bad.length>0);load();
}

function draw(){
  if(!data[tab]||document.activeElement?.id==='sort')return;
  const f=document.activeElement?.id==='q',y=f&&$('#q').selectionStart;
  view.innerHTML=V[tab](data[tab]);
  view.querySelectorAll('img').forEach(i=>i.onerror=()=>i.remove());
  if(f){$('#q').focus();$('#q').setSelectionRange(y,y)}
  const u=data[tab].notifications?.overview?.unread.total;
  if(u!=null){$('#badge').textContent=u;$('#badge').hidden=!u}
}
async function getConf(){const r=await fetch('/settings',{headers:H}).catch(()=>{});if(r?.ok)conf=await r.json()}
async function load(){
  clearTimeout(timer);const t=tab;
  try{const d=await api(Q[t]);$('#err').hidden=true;data[t]=d;if(!conf)await getConf();if(t===tab)draw();if(t==='home')extras();if(t==='disks')getShares()}
  catch(e){if(e instanceof SignIn)return signIn();if(!conf&&await trouble())return;if(!data[t]&&t===tab)view.innerHTML='<p class="note">Nothing to show yet.</p>';fail(e)}
  clearTimeout(timer);if(!document.hidden)timer=setTimeout(load,tab==='home'?5000:15000);
}
function go(t){tab=t;document.querySelectorAll('nav button').forEach(b=>b.dataset.t===t?b.setAttribute('aria-current','page'):b.removeAttribute('aria-current'));scrollTo(0,0);if(data[t])draw();else view.innerHTML='<p class="note">Loading</p>';load()}

const linkTo=u=>u&&u+'/Tools/ApiKeyAuthorize?'+new URLSearchParams({name:'Root Access Mobile',description:'Phone web app',scopes:SCOPES});
// Shows what's wrong and how to fix it. Gives false when Unraid is answering.
async function trouble(){
  const r=await fetch('/check',{headers:H}).then(x=>x.json()).catch(()=>({problem:'This app isn\'t answering.',fix:'Check that its container is running, then try again.'}));
  if(!r.problem)return false;
  clearTimeout(timer);sheet.close();$('header').hidden=$('nav').hidden=$('#err').hidden=true;
  view.innerHTML=`<div class="sign"><h1>Root Access Mobile</h1><div class="step no"><h2>Unraid not connected</h2><p>${esc(r.problem)}</p><p><strong>To fix it:</strong> ${esc(r.fix)}</p></div><button class="pri" id="again">Check again</button></div>`;
  $('#again').onclick=start;return true;
}
async function signIn(msg){
  clearTimeout(timer);sheet.close();$('header').hidden=$('nav').hidden=$('#err').hidden=true;
  view.innerHTML='<div class="sign"><h1>Set up Root Access Mobile</h1><p class="note">Looking for your Unraid server</p></div>';
  if(await trouble())return;
  const u=linkTo(net.unraid);
  view.innerHTML=`<form class="sign"><h1>Set up Root Access Mobile</h1>
  <div class="step ok"><h2>1. Find your server</h2><p>Done. Unraid is answering${net.unraid?' at '+esc(net.unraid):''}.</p></div>
  <div class="step"><h2>2. Create a key in Unraid</h2>${u?`<p>The key lets this app talk to your server. The button opens Unraid in a new tab.</p><a class="btn pri" href="${esc(u)}" target="_blank" rel="noopener">Create a key</a>
  <ol><li>Sign in to Unraid if it asks. If you land on its main page, come back here and tap <strong>Create a key</strong> again.</li><li>Tap <strong>Continue</strong>. The permissions are already filled in.</li><li>Tap <strong>Authorize</strong>.</li><li>Tap the copy icon next to the new key.</li></ol><p class="note">At home, your browser may warn that the connection isn't private. That's Unraid's own certificate. Check that the address is your server's, then continue.</p>`
  :`<p>This step is easiest at home, because no web address is set for Unraid. Open this app on your home network, or paste a key you already have.</p>`}</div>
  <div class="step"><h2>3. Paste the key</h2><p>Come back to this tab and paste it here. Each phone or computer does this once.</p>
  <input type="text" name="username" value="root-access-mobile" autocomplete="username" hidden><input type="password" id="key" autocomplete="current-password" aria-label="API key" placeholder="Paste your key" required><p id="msg" class="st err" role="alert">${esc(msg||'')}</p><button class="pri">Connect</button></div></form>`;
  keyForm($('form'),()=>{start();welcome()});
}
// Checks a pasted key with Unraid, then saves it on this device.
function keyForm(form,done){
  const i=form.querySelector('[type=password]'),m=form.querySelector('[role=alert]'),b=form.querySelector('button.pri'),label=b.textContent;
  form.onsubmit=async e=>{e.preventDefault();const k=i.value.trim();b.disabled=true;b.textContent='Checking';m.textContent='';
    try{if(!/^[\w-]+$/.test(k))throw new Error('That doesn\'t look like a key. Copy it again with the copy icon in Unraid.');await api(Q.home,{},k);
      const no=(await Promise.all(Object.entries({Docker:'{docker{containers{id}}}',Shares:'{shares{name}}'}).map(([n,q])=>api(q,{},k).then(()=>'',x=>/isn't allowed/.test(x.message)?n:'')))).filter(Boolean);
      const r=await fetch('/signin',{method:'POST',headers:{...H,'x-api-key':k}});if(!r.ok)throw new Error('Couldn\'t save the key. Try again.');done();if(no.length)toast('Connected, but this key can\'t read: '+no.join(', '))}
    catch(x){m.textContent=x instanceof SignIn?'Unraid doesn\'t know that key. Copy it again, or create a new one.':x.message;b.disabled=false;b.textContent=label}};
}
const NEED={DISK:1,LOGS:1,INFO:1,ARRAY:2,DOCKER:2,VMS:2,NOTIFICATIONS:2,SHARE:1};
const broad=me=>me.roles.length>0||(me.permissions||[]).some(p=>!NEED[p.resource]||p.actions.some(a=>!/^(READ|UPDATE)_ANY$/.test(a)||a==='UPDATE_ANY'&&NEED[p.resource]<2));
function settings(){
  const u=linkTo(net.unraid);delete sheet.dataset.c;
  sheet.innerHTML=`<h3>Settings</h3><h2>Alerts on this device</h2><div id="al"><p class="dim">Loading</p></div><h2>API key</h2><p id="kinfo" class="dim">Your key is saved on this device.</p>
  <form class="kf"><p>To switch to a fresh key, ${u?'create one, copy it and paste it here.':'paste it here. Creating one is easiest at home, because no web address is set for Unraid.'}</p>${u?`<a class="btn" href="${esc(u)}" target="_blank" rel="noopener">Create a key</a>`:''}
  <input type="text" name="username" value="root-access-mobile" autocomplete="username" hidden><input type="password" autocomplete="off" aria-label="New API key" placeholder="Paste the new key" required><p class="st err" role="alert"></p><button class="pri">Use this key</button></form>
  <h2>Connection</h2><p>${net.where==='lan'?'Home network':'Away from home'}</p><p class="dim">${net.unraid?'Unraid opens at '+esc(net.unraid):'No web address is set for Unraid.'}</p>
  <div class="acts"><button class="bad" data-out>Sign out</button><button data-x>Close</button></div>`;
  if(!sheet.open)sheet.showModal();sheet.scrollTop=0;alertBox();
  keyForm(sheet.querySelector('form'),()=>{sheet.close();ws?.close();start();toast('New key saved. You can delete the old one in Unraid.')});
  // Only keys that can read their own account answer this. A key made by this app can't.
  api('{me{name roles permissions{resource actions}}}').then(d=>{const k=$('#kinfo');if(k)k.innerHTML=`Using the key <strong>${esc(d.me.name)}</strong>, saved on this device.${broad(d.me)?' <span class="st warn">It can do more than this app needs.</span>':''}`},()=>{});
}
// Alerts reach this device through the browser's push service, even when the app is closed.
const canPush='serviceWorker' in navigator&&'PushManager' in window&&'Notification' in window;
const mine=async()=>canPush?(await (await navigator.serviceWorker.getRegistration())?.pushManager.getSubscription())||null:null;
const flat=(s,o)=>{const j=s?.toJSON();return {endpoint:j?.endpoint||'',p256dh:j?.keys.p256dh||'',auth:j?.keys.auth||'',...o}};
async function alerts(what,device){
  const r=await fetch('/alerts',{method:'POST',headers:H,body:JSON.stringify({do:what,device})}).catch(()=>{});
  if(!r?.ok)throw new Error(r?.status===401?'Unraid didn\'t accept your key.':'Can\'t reach the server.');
  const j=await r.json();if(j.error&&what!=='status')throw new Error(j.error);return j;
}
async function alertsOff(){try{const s=await mine();if(s){await alerts('off',flat(s)).catch(()=>{});await s.unsubscribe()}}catch{}}
async function alertBox(say=''){
  const put=h=>{const b=$('#al');if(b)b.innerHTML=h;return b};
  const ios=/iPhone|iPad/.test(navigator.userAgent)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1;
  if(!isSecureContext)return put('<p class="dim">Alerts need a secure address. Open this app at its https address to turn them on.</p>');
  if(!canPush)return put(`<p class="dim">${ios?'Add this app to your Home Screen (Share, then Add to Home Screen), open it from there, and come back to this screen.':'This browser can\'t receive alerts.'}</p>`);
  let s=null,j;try{s=await mine();j=await alerts('status',flat(s))}catch(e){return put(`<p class="st err">${esc(e.message)}</p>`)}
  if(!s||!j.on){
    put(`<p>Get a message when Unraid raises a warning or an alert, or when a container has been down for over a minute.</p><p class="dim">To watch while this app is closed, your server keeps a copy of this device's key in the app's settings folder.</p><div class="acts"><button class="pri" id="aon">Turn on alerts</button></div><p class="st err" role="alert">${esc(say)}</p>`);
    const b=$('#aon');if(b)b.onclick=async()=>{b.disabled=true;b.textContent='Turning on';let m='';
      try{
        const ok=await Notification.requestPermission();
        if(ok!=='granted')throw new Error('Notifications are blocked for this app. Allow them in your device\'s settings, then try again.');
        await navigator.serviceWorker.register('/sw.js');const g=await navigator.serviceWorker.ready;
        if(s)await s.unsubscribe();
        const n=await g.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:Uint8Array.from(atob(j.vapid.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))});
        try{await alerts('on',flat(n,{notices:true,stops:true}));toast('Alerts are on. A first one is on its way.')}catch(e){await n.unsubscribe();throw e}
      }catch(e){m=e.message}
      alertBox(m)};
    return;
  }
  put(`${j.problem?`<p class="st err">Alerts are paused. ${esc(j.problem)}</p>`:'<p class="st on">Alerts are on</p>'}<label class="ck"><input type="checkbox" id="an" ${j.notices?'checked':''}>Unraid warnings and alerts</label><label class="ck"><input type="checkbox" id="as" ${j.stops?'checked':''}>Containers that stop</label><div class="acts"><button id="at">Send a test</button><button id="ax">Turn off</button></div><p class="st err" role="alert">${esc(say)}</p>`);
  if(!$('#an'))return;
  const go=(f,t)=>f().then(()=>{toast(t);alertBox()},e=>alertBox(e.message));
  $('#an').onchange=$('#as').onchange=()=>go(()=>alerts('on',flat(s,{notices:$('#an').checked,stops:$('#as').checked})),'Saved');
  $('#at').onclick=()=>go(()=>alerts('test',flat(s)),'Test sent');
  $('#ax').onclick=()=>go(alertsOff,'Alerts are off');
}

// Reading health can wake sleeping disks, so it waits for a tap.
function diskSheet(id){
  const a=data.disks.array,all=[...a.parities,...a.disks,...a.caches],x=all.find(d=>d.id===id);if(!x)return;delete sheet.dataset.c;
  const f=(l,v)=>`<div><dt>${l}</dt><dd>${v}</dd></div>`,h=X.health?.find(d=>d.device.replace('/dev/','')===x.device);
  const info=()=>h?f('SMART check',h.smartStatus==='OK'?'<span class="st on">Passed</span>':'<span class="st warn">No pass reported</span>')+f('Model',esc(h.name||'Unknown'))+f('Serial number',esc(h.serialNum||'Unknown'))+f('Firmware',esc(h.firmwareRevision||'Unknown'))+f('Connection',esc(h.interfaceType||'Unknown')):'';
  sheet.innerHTML=`<h3>${esc(x.name)}</h3><dl>${f('Status',x.status==='DISK_OK'?'OK':esc(String(x.status).replace('DISK_','').toLowerCase()))}${x.fsSize?f('Used',size(x.fsUsed*1024)+' of '+size(x.fsSize*1024)):f('Size',size(x.size*1024))}${f('Temperature',x.isSpinning===false?'Standby':x.temp?x.temp+'°C':'Unknown')}${f('Read/write errors',esc(x.numErrors||0))}${f('Device',esc(x.device||'Unknown'))}${info()}</dl>
  ${h?.smartStatus==='OK'?'<p class="dim">This doesn\'t cover cable or connection errors (UDMA CRC). Open the disk on the full Unraid page to see those.</p>':''}${h&&h.smartStatus!=='OK'?'<p class="dim">Unraid\'s API says this when a disk can\'t report its health and also when the check fails. Open the disk on the full Unraid page to see which.</p>':''}
  <p id="kerr" class="st err" role="alert">${X.health&&!h?'Unraid didn\'t report on this disk.':''}</p>${!h&&all.some(d=>d.isSpinning===false)?'<p class="dim">Reading health checks every disk, and can wake the ones in standby.</p>':''}
  <div class="acts"><button id="hl" class="${h?'':'pri'}">${h?'Read again':'Read disk health'}</button><button data-x>Close</button></div>`;
  if(!sheet.open)sheet.showModal();
  $('#hl').onclick=async()=>{const b=$('#hl');b.disabled=true;b.textContent='Reading disks';
    try{X.health=(await api('{disks{device name serialNum firmwareRevision interfaceType smartStatus}}')).disks;if($('#hl')===b)diskSheet(id)}
    catch(e){if(e instanceof SignIn)return signIn();if($('#hl')!==b)return;b.disabled=false;b.textContent='Read disk health';keyHelp($('#kerr'),e,'disk health')}};
}
const keyHelp=(p,e,what)=>{if(/isn't allowed/.test(e.message))p.innerHTML=`Your key can't read ${what}. <button class="lnk" data-set>Change the key</button>`;else p.textContent=e.message};

async function logSheet(){
  delete sheet.dataset.c;sheet.innerHTML='<h3>System logs</h3><div id="lg"><p class="dim">Loading</p></div><div class="acts"><button data-x>Close</button></div>';if(!sheet.open)sheet.showModal();
  let l;try{l=(await api('{logFiles{name path size}}')).logFiles}catch(e){if(e instanceof SignIn)return signIn();if($('#lg'))keyHelp($('#lg'),e,'system logs');return}
  const box=$('#lg');if(!box)return;
  l=l.filter(f=>f.size>0&&!/^(wtmp|btmp|lastlog|faillog)/.test(f.name)).sort((a,b)=>(b.name==='syslog')-(a.name==='syslog')||a.name.localeCompare(b.name));
  if(!l.length){box.innerHTML='<p class="dim">No log files.</p>';return}
  box.innerHTML=`<div class="filter chips"><select id="lf" aria-label="Log file">${l.map(f=>`<option value="${esc(f.path)}">${esc(f.name)}</option>`).join('')}</select><button id="lr">Refresh</button></div><pre tabindex="0"></pre>`;
  const p=box.querySelector('pre'),read=async()=>{p.textContent='Loading';const w=$('#lf').value;
    try{const c=(await api('query($p:String!){logFile(path:$p,lines:300){content}}',{p:w})).logFile.content;if($('#lf')?.value!==w)return;p.textContent=c.trim()||'This file is empty.';p.scrollTop=p.scrollHeight}catch(e){p.textContent=e.message}};
  $('#lf').onchange=$('#lr').onclick=read;read();
}
function welcome(){
  sheet.innerHTML=`<h3>You're connected</h3><p class="dim">Setup is done. Three things worth doing next:</p><ol class="next"><li><strong>Keep it on your phone.</strong> iPhone: Share, then Add to Home Screen. Android: the browser menu, then Add to Home screen. It may ask for the key once more.</li><li><strong>Pick favorites.</strong> Tap a container on the Docker screen, then Add to favorites.</li><li><strong>Use it away from home.</strong> This is optional and takes a VPN or a reverse proxy. The README explains both.</li></ol><div class="acts"><button class="pri" data-x>Start</button></div>`;
  sheet.showModal();
}
function start(){$('header').hidden=$('nav').hidden=false;data={};due={};X={};conf=null;go('home')}

async function act(label,query,vars,more){
  if(busy)return toast('Wait for the current job to finish.');busy=true;due.docker=0;sheet.querySelectorAll('button').forEach(b=>b.disabled=true);toast(label+'…');
  try{await api(query,vars,null,more);toast(label+': done')}catch(e){if(e instanceof SignIn){busy=false;return signIn()}toast(label+' failed: '+e.message)}
  busy=false;sheet.close();load();
}
const sure=(t,b,f)=>{sheet.innerHTML=`<h3>${esc(t)}</h3><div class="acts"><button data-x>Keep as is</button><button class="bad" id="yes">${esc(b)}</button></div>`;if(!sheet.open)sheet.showModal();$('#yes').onclick=f};

function dockerSheet(id){
  const c=data.docker.docker.containers.find(x=>x.id===id);if(!c)return;const n=nm(c),up=c.state==='RUNNING',url=link(c);sheet.dataset.c=c.id;
  const a=(k,l,x='')=>`<button data-a="${k}" class="${x}">${l}</button>`;
  sheet.innerHTML=`<h3>${esc(n)}</h3><p class="dim">${esc(c.status)}<br>${esc(c.image)}</p>${up?'<p id="use" class="st on">Reading usage</p>':''}<div class="acts">${url?`<a class="btn pri" href="${esc(url)}" target="_blank" rel="noopener">Open</a>`:''}
  ${up?a('restart','Restart')+a('stop','Stop','bad'):c.state==='PAUSED'?a('unpause','Resume'):a('start','Start','pri')}${c.isUpdateAvailable&&!isSelf(c)?a('updateContainer','Update'):''}<button id="logs">Logs</button><button id="fav">${favs.includes(n)?'Remove favorite':'Add to favorites'}</button><button id="addr">Web address</button><button data-x>Close</button></div>`;
  if(!sheet.open)sheet.showModal();
  sheet.querySelectorAll('[data-a]').forEach(b=>b.onclick=()=>{const k=b.dataset.a,w={restart:'Restart',stop:'Stop',start:'Start',unpause:'Resume',updateContainer:'Update'}[k];
    const f=()=>act(w+' '+n,`mutation($id:PrefixedID!){docker{${k}(id:$id){id}}}`,{id},k==='stop'?{'X-Stopping':n}:null);
    if(k==='start'||k==='unpause')return f();
    sure(w+' '+n+'?'+(vital(c)?' You may lose this app until it\'s back up.':''),w,f)});
  $('#fav').onclick=()=>{saveFavs(n);$('#fav').textContent=favs.includes(n)?'Remove favorite':'Add to favorites'};
  $('#addr').onclick=()=>addrSheet(c);
  $('#logs').onclick=async()=>{let p=sheet.querySelector('pre');if(!p){p=document.createElement('pre');sheet.append(p)}p.textContent='Loading';
    try{const l=(await api('query($id:PrefixedID!){docker{logs(id:$id,tail:200){lines{message}}}}',{id})).docker.logs.lines;p.textContent=l.map(x=>x.message).join('\n')||'No log lines.';p.scrollTop=p.scrollHeight}catch(e){p.textContent=e.message}};
}
function addrSheet(c){
  const n=nm(c),was=conf?.addresses[n]||'';delete sheet.dataset.c;
  sheet.innerHTML=`<form><h3>${esc(n)}</h3><p class="dim">The address Open uses when you're away from home. Leave it empty to hide Open.</p><input id="url" type="url" inputmode="url" autocapitalize="off" autocorrect="off" aria-label="Web address" placeholder="https://app.example.com" value="${esc(was)}"><p id="uerr" class="st err" role="alert"></p><div class="acts"><button type="button" data-x>Cancel</button><button class="pri">Save</button></div></form>`;
  sheet.querySelector('form').onsubmit=async e=>{e.preventDefault();
    const r=await fetch('/address',{method:'POST',headers:H,body:JSON.stringify({name:n,url:$('#url').value.trim()})}).catch(()=>{});
    if(r?.ok){conf.addresses=await r.json();sheet.close();toast('Web address saved');draw()}
    else $('#uerr').textContent=r?.status===400?'Use a full address that starts with https://':r?.status===500?'Couldn\'t save. Check that the /config folder can be written to.':'Couldn\'t save. Try again.'};
}
function vmSheet(id){
  const v=data.vms.vms.domains.find(x=>x.id===id);if(!v)return;const on=v.state==='RUNNING'||v.state==='IDLE',a=(k,l,x='')=>`<button data-a="${k}" class="${x}">${l}</button>`;
  sheet.innerHTML=`<h3>${esc(v.name)}</h3><div class="acts">${on?a('reboot','Reboot')+a('stop','Shut down','bad')+a('forceStop','Force stop','bad'):v.state==='PAUSED'?a('resume','Resume','pri'):a('start','Start','pri')}<button data-x>Close</button></div>`;
  if(!sheet.open)sheet.showModal();
  sheet.querySelectorAll('[data-a]').forEach(b=>b.onclick=()=>{const k=b.dataset.a,w=b.textContent,f=()=>act(w+' '+v.name,`mutation($id:PrefixedID!){vm{${k}(id:$id)}}`,{id});
    if(k==='start'||k==='resume')return f();sure(w+' '+v.name+'?'+(k==='forceStop'?' It\'s like pulling the plug, so unsaved data can be lost.':''),w,f)});
}

document.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b){if(e.target===sheet)sheet.close();return}
  const d=b.dataset;
  if('x' in d)sheet.close();
  else if(d.t)go(d.t);
  else if(d.c)dockerSheet(d.c);
  else if(d.v)vmSheet(d.v);
  else if(d.k)diskSheet(d.k);
  else if('logs' in d)logSheet();
  else if(b.id==='only'){if(upd)upd=false;else only=!only;draw()}
  else if(b.id==='ups'){upd=!upd;draw()}
  else if('upd' in d){upd=true;q='';go('docker')}
  else if('set' in d)settings();
  else if('hist' in d)past();
  else if(b.id==='check')act('Check for updates','mutation{refreshDockerDigests}');
  else if(b.id==='upall'){const l=data.docker.docker.containers.filter(c=>c.isUpdateAvailable&&!vital(c)),k=data.docker.docker.containers.filter(c=>c.isUpdateAvailable&&vital(c)).map(nm);
    l.length?sure(`Update ${l.length} container${l.length>1?'s':''}? Each one restarts. Keep this page open until it's done.${k.length?' Skipping '+k.join(', ')+' (protected).':''}`,'Update all',()=>updateAll(l)):toast('Only '+k.join(', ')+' left. Update from its own screen.')}
  else if(d.n)act('Archive','mutation($id:PrefixedID!){archiveNotification(id:$id){id}}',{id:d.n});
  else if('all' in d)sure('Archive every unread notification?','Archive all',()=>act('Archive all','mutation{archiveAll{unread{total}}}'));
  else if('out' in d)sure('Sign out on this device?','Sign out',async()=>{await alertsOff();await fetch('/signout',{method:'POST',headers:H}).catch(()=>{});signIn()});
  else if(d.p){const w={start:'Start parity check',pause:'Pause parity check',resume:'Resume parity check',cancel:'Cancel parity check'}[d.p],f=()=>act(w,`mutation{parityCheck{${d.p}${d.p==='start'?'(correct:false)':''}}}`);
    d.p==='start'?sure('Start a parity check? It reads every disk and can take many hours. It won\'t write corrections.','Start check',f):d.p==='cancel'?sure('Cancel the parity check? Progress is lost.','Cancel check',f):f()}
});
document.addEventListener('input',e=>{if(e.target.id==='q'){q=e.target.value;draw()}});
document.addEventListener('change',e=>{if(e.target.id==='sort'){sort=e.target.value;e.target.blur();draw()}});
sheet.addEventListener('close',()=>{delete sheet.dataset.c});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&!$('nav').hidden)locate().then(load)});

async function locate(){try{net=await(await fetch('/where',{cache:'no-store'})).json()}catch{}$('#full').href=net.unraid;$('#full').hidden=!net.unraid;$('#sub').textContent=net.where==='lan'?'Home network':'Away from home'}
// Falling code behind the header
(()=>{
  if(matchMedia('(prefers-reduced-motion:reduce)').matches)return;
  const c=$('#rain'),x=c.getContext('2d'),G='01アイウエカキクケサシスセ<>/#$';let d=[];
  const fit=()=>{c.width=innerWidth;c.height=120;d=Array.from({length:Math.ceil(c.width/14)},()=>Math.random()*20-10|0)};
  fit();addEventListener('resize',()=>{if(c.width!==innerWidth)fit()});
  setInterval(()=>{if(document.hidden||scrollY>120)return;x.globalCompositeOperation='destination-out';x.fillStyle='#0003';x.fillRect(0,0,c.width,c.height);x.globalCompositeOperation='source-over';x.font='13px monospace';
    d.forEach((y,i)=>{x.fillStyle=i%4?'#19e3ff':'#4dff9a';x.fillText(G[Math.random()*G.length|0],i*14,y*14);d[i]=y>9&&Math.random()>.9?-(Math.random()*8|0):y+1})},110);
})();
(async()=>{await locate();start()})();
