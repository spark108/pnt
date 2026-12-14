import { mountGlobe } from './acp-globe.js';
import { createStoragePage } from './acp-storage.js';

const $ = id => document.getElementById(id);
const icons = {
  network:'<circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="m6.5 7.5 3 2.5m5 0 3-2.5m-11 9 3-2.5m5 0 3 2.5"/>',
  dashboard:'<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  server:'<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01m4-9h6m-6 9h6"/>',
  map:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 7.5h14m-14 9h14"/>',
  route:'<circle cx="6" cy="5" r="2"/><circle cx="18" cy="19" r="2"/><path d="M8 5h8a4 4 0 0 1 0 8H8a3 3 0 0 0 0 6h8"/>',
  proxy:'<path d="M4 7h15m-4-4 4 4-4 4m5 6H5m4-4-4 4 4 4"/>',
  plug:'<path d="M9 3v4m6-4v4M7 7h10v4a5 5 0 0 1-10 0zm5 9v5m-7-14h14"/>',
  chevron:'<path d="m9 6 6 6-6 6"/>',
  arrow:'<path d="M4 12h15m-6-6 6 6-6 6"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  minus:'<path d="M5 12h14"/>',
  collapse:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M9 5v14m7-10-3 3 3 3"/>',
  expand:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M9 5v14m4-10 3 3-3 3"/>',
  menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
  cross:'<path d="m6 6 12 12M18 6 6 18"/>',
  up:'<path d="m6 14 6-6 6 6"/>',
  down:'<path d="m6 10 6 6 6-6"/>',
  delete:'<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v7m4-7v7"/>',
  focus:'<path d="M8 4H4v4m12-4h4v4M4 16v4h4m12-4v4h-4"/><circle cx="12" cy="12" r="3"/>',
  layers:'<path d="m12 3 9 5-9 5-9-5zm-9 9 9 5 9-5m-18 4 9 5 9-5"/>',
  check:'<path d="m5 12 4 4L19 6"/>',
  refresh:'<path d="M20 7v5h-5M20 12a8 8 0 1 0-2.3 5.7"/>',
  edit:'<path d="m4 16 12-12 4 4L8 20H4zm10-10 4 4"/>'
};
const sections = {
  overview:{path:'/',title:'Обзор',icon:'dashboard',subtitle:'Состояние сети и быстрый доступ к управлению.'},
  nodes:{path:'/nodes',title:'Узлы',icon:'server',subtitle:'Адреса, доступность и свойства узлов кластера.'},
  routes:{path:'/routes',title:'Маршруты',icon:'route',subtitle:'Построение пути между узлами и трафик прямых каналов.'},
  map:{path:'/map',title:'Карта',icon:'map',subtitle:'Расположение узлов и действующие прямые каналы.'},
  settings:{path:'/settings',title:'Настройки кластера',icon:'layers',subtitle:'Координатор и общая сеть TAP.'},
  storage:{path:'/storage',title:'Хранилище',icon:'layers',subtitle:'Области и политика репликации.'},
  pki:{path:'/pki',title:'Центр сертификации',icon:'check',subtitle:'Сертификаты служб и журнал выпуска.'},
  proxy:{path:'/proxy',title:'Прокси',icon:'proxy',subtitle:'Правила выхода и общие группы адресов.'},
  forwards:{path:'/forwards',title:'Пробросы портов',icon:'plug',subtitle:'Входящие TCP-соединения, передаваемые через сеть PNT.'}
};
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon = key => '<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'+icons[key]+'</svg>';
const number = new Intl.NumberFormat('ru-RU',{maximumFractionDigits:1});
const plural = new Intl.PluralRules('ru-RU');
const readableTime = new Intl.DateTimeFormat('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
const localTime = value => readableTime.format(new Date(value));
const nodePath = (page, id) => '/' + page + '/' + encodeURIComponent(id);
const fresh = (time, limit=30000) => Number.isFinite(time) && time>0 && now()-time<=limit && time<=now()+60000;
const button = (text, key, action, id='', style='btn-primary', disabled=false) =>
  '<button type="button" class="btn '+style+'" data-do="'+action+'" data-id="'+esc(id)+'"'+(disabled?' disabled':'')+'>'+icon(key)+esc(text)+'</button>';
const iconButton = (key, text, action, id='', disabled=false) =>
  '<button type="button" class="btn btn-icon btn-outline-secondary mini-icon" aria-label="'+esc(text)+'" title="'+esc(text)+'" data-do="'+action+'" data-id="'+esc(id)+'"'+(disabled?' disabled':'')+'>'+icon(key)+'</button>';
const link = (href,text,key,style='btn-outline-secondary') =>
  '<a class="btn '+style+'" href="'+esc(href)+'">'+icon(key)+esc(text)+'</a>';
const badge = (text,color='blue') => '<span class="badge bg-'+color+'-lt text-'+color+'">'+esc(text)+'</span>';
const option = (value,text,selected) => '<option value="'+esc(value)+'"'+(value===selected?' selected':'')+'>'+esc(text)+'</option>';
const input = (name,value='',attrs='') => '<input class="form-control" name="'+name+'" id="'+name+'" value="'+esc(value)+'" '+attrs+'>';
const select = (name,options,attrs='') => '<select class="form-select" name="'+name+'" id="'+name+'" '+attrs+'>'+options+'</select>';
const label = (title,content,style='') => '<label class="d-block '+style+'"><span class="form-label">'+title+'</span>'+content+'</label>';
const cardHead = (title,right='') => '<div class="card-header d-flex justify-content-between"><h2 class="card-title">'+esc(title)+'</h2>'+right+'</div>';
const textOrDash = text => text ?? '—';
const viewportEmpty = text => '<div class="card viewport-empty" role="status">'+esc(text)+'</div>';
const cardInfo = (title,value,note,key,tone,href) =>
  '<a class="card stat-card" href="'+href+'"><div class="card-body"><div class="d-flex justify-content-between align-items-center gap-2"><span class="stat-caption">'+title+
  '</span><span class="tag-icon '+tone+'">'+icon(key)+'</span></div><div class="stat-value">'+value+'</div><div class="stat-note">'+note+'</div></div></a>';

let state={nodes:[],rules:[],links:[],pings:[],traffic:[],routes:[]}, nodeById=new Map();
let receivedAt=Date.now(), active='overview', subpage='', targetId=null, online=false, loaded=false, stateIssue='';
let nodeQuery='', regularCollapsed=false, globeCollapsed=true, globe=null, selectedMap=null, globeInfoOpen=!matchMedia('(max-width:700px)').matches;
let proxyData=null, proxyError='', proxyRequest=null, proxyKey=null, mutation=false, groupId=null;
let metrics=null, metricsRequest=null, metricsNode=null;
let pkiData=null, pkiIssue='', pkiRequest=null;
let topologyData=null, topologyLoading=false, mapObserver=null, nodeLocationMap=null;
const routeState={from:'',to:'',hops:[],channel:'',highlighted:false};
const pathGet = key => sections[key].path;
const node = id => nodeById.get(id);
const nodeName = id => node(id)?.name ?? id ?? '—';
const now = () => state.time ? state.time+Date.now()-receivedAt : Date.now();
const scopedPath = (target,page,...detail) => (target?nodePath('node',target)+(page==='overview'?'/overview':pathGet(page)):pathGet(page))+
  detail.map(value=>'/'+encodeURIComponent(value)).join('');
const scopePath = (page,...detail) => scopedPath(targetId,page,...detail);
const pkiAvailable = target => !target || target===(state.pkiCoordinator??state.coordinator);
const pageTitle = key => key==='proxy'&&!targetId?'Группы прокси':sections[key].title;
const navItem = key => {
  const title=pageTitle(key), path=key==='proxy'?scopePath(key,targetId?'rules':'groups'):scopePath(key);
  return '<a class="nav-link'+(active===key?' active':'')+'" href="'+esc(path)+'" aria-label="'+esc(title)+
    '" title="'+esc(title)+'"'+(active===key?' aria-current="page"':'')+'>'+icon(sections[key].icon)+'<span class="nav-label">'+esc(title)+'</span></a>';
};
const availableOptions = (selected,excluded=[]) => state.nodes.filter(n=>!excluded.includes(n.id)).map(n=>option(n.id,n.name,selected)).join('');
const routeChain = ids => '<div class="route-chain">'+ids.map(id=>'<span class="hop" title="'+esc(id)+'">'+esc(nodeName(id))+'</span>').join(icon('chevron'))+'</div>';
const pageSubtitle = () => active==='storage'&&targetId?nodeName(targetId)+' · Тома и блоки':sections[active].subtitle;
const header = (action='',title=pageTitle(active),subtitle=pageSubtitle()) =>
  '<div class="page-intro"><div><h1 id="page-title" tabindex="-1">'+esc(title)+'</h1><p>'+esc(subtitle)+'</p></div>'+action+'</div>';
const modal=new tabler.Modal($('dialog'));
const toast=new tabler.Toast($('toast'),{delay:3500});
const htmlByElement=new WeakMap();
const storageView=createStoragePage({$,patch,request,header,cardHead,button,iconButton,link,icon,badge,label,
  select,option,input,esc,viewportEmpty,showModal,confirm,showToast,navigate,scopePath,node,nodeName,getState:()=>state});

function patch(id, html) {
  const element=$(id);
  if (!element || htmlByElement.get(element)===html) return;
  const current=document.activeElement;
  const focus=element.contains(current) && current!==element ? [
    current.id, current.getAttribute('href'), current.dataset.do, current.dataset.id
  ] : null;
  element.innerHTML=html;
  htmlByElement.set(element,html);
  if(focus){
    const replacement=[...element.querySelectorAll('a,button,select,input')].find(child=>{
      const [id,href,action,key]=focus;
      return (id&&child.id===id)||(href&&child.getAttribute('href')===href)||(action&&child.dataset.do===action&&child.dataset.id===key);
    });
    replacement?.focus({preventScroll:true});
  }
}

function showToast(text, error=false) {
  $('toast-message').textContent=text;
  $('toast-indicator').className='status-dot me-2 '+(error?'warn':'ok');
  toast.show();
}

async function request(path,{method='GET',body,signal}={}) {
  const headers={};
  if(method!=='GET'){
    if(!state.csrfToken && !proxyData?.csrfToken) throw new Error('Нет подключения к панели PNT.');
    headers['X-PNT-CSRF']=state.csrfToken||proxyData.csrfToken;
  }
  if(body!==undefined)headers['Content-Type']='application/json';
  const payload=body===undefined?undefined:JSON.stringify(body);
  let response,data;
  try{
    response=await fetch(path,{method,headers,body:payload,signal,cache:'no-store'});
    data=await response.json();
  }catch(cause){
    if(signal?.aborted)throw cause;
    if(!response||response.ok){
      const error=new Error(method==='GET'?'Не удалось получить данные панели.':
        'Ответ потерян. Проверьте состояние перед повтором операции.',{cause});
      error.outcomeUnknown=method!=='GET';
      throw error;
    }
  }
  if(!response.ok){
    const error=new Error(data?.error||(response.status===401?'Требуется вход в панель PNT.':'Ошибка HTTP '+response.status));
    error.status=response.status;
    error.outcomeUnknown=data?.outcomeUnknown===true;
    throw error;
  }
  return data;
}

function showModal(title, body, {action='Сохранить',danger=false,wide=false,onSave,attach}={}) {
  $('modal-dialog').classList.toggle('modal-lg',wide);
  $('dialog-content').innerHTML=(danger?'<div class="modal-status bg-danger"></div>':'')+
    '<div class="modal-header"><h2 class="modal-title" id="dialog-title">'+esc(title)+'</h2>'+
    '<button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Закрыть"></button></div>'+
    '<form id="modal-form"><div class="modal-body" id="modal-body">'+body+'<div id="modal-error" class="text-danger mt-2" role="alert" hidden></div></div>'+
    '<div class="modal-footer"><button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">'+(onSave?'Отмена':'Закрыть')+'</button>'+
    (onSave?'<button type="submit" class="btn '+(danger?'btn-danger':'btn-primary')+'">'+esc(action)+'</button>':'')+'</div></form>';
  const dialog=$('dialog'), form=$('modal-form'), submissions=[...form.querySelectorAll('button[type=submit]')];
  const pending=(value)=>{for(const submit of submissions)submit.disabled=value;};
  pending(true);
  const waiting=attach?.(form);
  dialog.addEventListener('shown.bs.modal',()=>{
    if(!waiting)pending(false);
    form.querySelector('input:not([type=checkbox]),select,textarea')?.focus();
  },{once:true});
  let processing=false;
  let closed=false;
  dialog.addEventListener('hidden.bs.modal',()=>{closed=true;},{once:true});
  form.onsubmit=async event=>{
    event.preventDefault();
    if(processing||!onSave)return;
    const values=new FormData(form,event.submitter);
    processing=true;
    pending(true);
    form.querySelector('#modal-error').hidden=true;
    try{
      await onSave(values);
      if(!closed)modal.hide();
    }catch(error){
      const target=form.querySelector('#modal-error');
      target.hidden=false;
      target.textContent=error.message;
    }finally{
      pending(false);
      processing=false;
    }
  };
  modal.show();
}

function confirm(title,message,onSave) {
  showModal(title,'<p class="mb-0">'+esc(message)+'</p>',{action:'Удалить',danger:true,onSave});
}

function pluralText(count, forms) {
  return count+' '+(forms[plural.select(count)]??forms.many);
}

const located = n => Number.isFinite(n?.location?.latitude)&&Number.isFinite(n?.location?.longitude);
const ping = n => state.pings.find(p=>p.source===state.self&&p.target===n.id&&fresh(p.updated)&&Number.isFinite(p.ms));
const isUpdating = n => n.updating&&fresh(n.updatingSince,3600000);
const reachable = n => n.id===state.self||Boolean(ping(n))||fresh(n.seen,120000);
function status(n) {
  if(n.id===state.self) return '<span class="text-secondary"><i class="status-dot ok me-1"></i> Локальный</span>';
  if(isUpdating(n)) return '<span class="wait-label"><i class="status-dot warn me-1"></i> Обновляется</span>';
  const rtt=ping(n);
  if(rtt)return '<span class="text-secondary" title="'+esc(rtt.route?.map(nodeName).join(' → '))+'"><i class="status-dot ok me-1"></i> '+number.format(rtt.ms)+' мс</span>';
  if(reachable(n))return '<span class="text-secondary"><i class="status-dot ok me-1"></i> На связи</span>';
  return '<span class="wait-label"><i class="status-dot warn me-1"></i> Нет свежих данных</span>';
}

function roleBadges(n) {
  const roles=[];
  if(state.coordinator===n.id)roles.push(badge('Координатор','azure'));
  if(n.relayEnabled)roles.push(badge('Реле'));
  if(n.behindNat)roles.push(badge('NAT','cyan'));
  if(n.vpn)roles.push(badge('VPN','green'));
  return roles.length?roles.join(' '):'<span class="text-secondary">—</span>';
}

function rowLink(n, selected=false) {
  const parent=node(n.parent);
  const spoken='Открыть узел '+n.name+(parent?' — дочерний узел '+parent.name:'');
  return '<a class="node-row-link" href="'+scopedPath(n.id,'overview')+'" aria-label="'+esc(spoken)+'"'+(selected?' aria-current="true"':'')+'></a>';
}

function currentEdges() {
  return state.links.filter(e=>e.direct&&fresh(e.updated)&&Number.isFinite(e.ms)&&e.ms>=0&&e.source!==e.target&&node(e.source)&&node(e.target))
    .map(e=>({a:e.source,b:e.target,ms:e.ms}));
}

function edgeKey(a,b) { return [a,b].sort().join('|'); }

function pairs(graph) {
  const unique=new Map();
  for(const edge of graph){
    const key=edgeKey(edge.a,edge.b);
    if(!unique.has(key)||edge.ms<unique.get(key).ms)unique.set(key,edge);
  }
  return [...unique.values()];
}

function linkSpeed(edge) {
  const best=state.traffic.filter(report=>edgeKey(report.source,report.target)===edgeKey(edge.a,edge.b)&&fresh(report.updated)&&
    report.intervalMs>=1000&&report.intervalMs<=30000&&Number.isFinite(report.sentBytesPerSecond)&&report.sentBytesPerSecond>=0&&
    Number.isFinite(report.receivedBytesPerSecond)&&report.receivedBytesPerSecond>=0).sort((a,b)=>b.updated-a.updated)[0];
  return best?(best.sentBytesPerSecond+best.receivedBytesPerSecond)*8/1000000:null;
}

function formatMbps(speed) {
  if(speed===null)return '—';
  return speed.toFixed(speed>=100?0:speed>=1?2:3).replace('.',',')+' Мбит/с';
}

function linkLabel(edge) {
  return number.format(edge.ms)+' мс · '+formatMbps(linkSpeed(edge));
}


function overviewPage() {
  return header()+'<div class="stat-grid" id="overview-stats"></div><div class="overview-grid">'+
    '<section class="card map-card">'+cardHead('Топология сети',link('/map','Открыть карту','arrow','btn-sm btn-outline-secondary'))+
    '<div class="map-frame overview-map" id="topology"><canvas aria-hidden="true"></canvas><div class="map-ui"></div><div class="map-credit">Natural Earth</div></div>'+
    '<div class="map-toolbar"><span><i class="line-legend"></i> Прямая связь</span><span><i class="status-dot warn me-1"></i> Нет свежих данных</span></div></section>'+
    '<section class="card">'+cardHead('Узлы кластера',link('/nodes','Все узлы','arrow','btn-sm btn-outline-secondary'))+
    '<ul id="overview-nodes" class="network-rows"></ul><div id="overview-coords" class="card-footer mt-auto d-flex align-items-center gap-2 text-secondary"></div></section></div>'+
    '<div class="quick-grid">'+[
      ['/routes','Построить маршрут','Узлы и транзиты','route'],
      ['/proxy/groups','Открыть группы прокси','Адреса и назначения','proxy'],
      ['/forwards','Управлять пробросами','Вход и назначение TCP','plug']
    ].map(([href,title,caption,key])=>'<a class="card quick-link" href="'+href+'"><span class="node-icon">'+icon(key)+
      '</span><div class="flex-fill"><strong>'+title+'</strong><small>'+caption+'</small></div>'+icon('chevron')+'</a>').join('')+'</div>';
}

function updateOverview() {
  const count=state.nodes.filter(reachable).length;
  const notLocated=state.nodes.filter(n=>!located(n)).length;
  const channels=pairs(currentEdges()).filter(l=>l.a===state.self||l.b===state.self).length;
  const groups=proxyKey==='groups'?proxyData?.groups:null;
  patch('overview-stats',[
    cardInfo('Узлы на связи',loaded?count+' <small>/ '+state.nodes.length+'</small>':'—',loaded?(state.nodes.length-count)+' без свежих данных':'Ожидание снимка сети','server','good','/nodes'),
    cardInfo('Прямые каналы',loaded?channels:'—','От локального узла','route','','/routes'),
    cardInfo('Группы прокси',groups?.length??'—',groups?'Назначено на узлы · '+new Set(groups.flatMap(group=>group.targets.map(target=>target.node))).size:'Общие списки адресов','proxy','','/proxy/groups'),
    cardInfo('Пробросы TCP',loaded?state.rules.length:'—','В кластере','plug','','/forwards')
  ].join(''));
  const rows=orderedNodes().slice(0,5).map(({n})=>'<li class="node-row"><div class="d-flex align-items-center gap-2 skip-wrap">'+
    '<span class="node-icon">'+icon('server')+'</span><div><strong>'+esc(n.name)+'</strong><div class="node-meta">'+
    esc(state.coordinator===n.id?'Координатор':n.id===state.self?'Локальный узел':n.hostName??n.ip)+
    '</div></div></div><div class="cluster-node">'+status(n)+'</div>'+rowLink(n)+'</li>');
  patch('overview-nodes',rows.join('')||'<li class="text-secondary">'+esc(loaded?'Узлов пока нет.':stateIssue||'Загрузка узлов…')+'</li>');
  patch('overview-coords',icon('map')+'<a href="/nodes/unlocated">'+esc(notLocated?pluralText(notLocated,{one:'узел',few:'узла',many:'узлов'})+' без координат':'Узлы без координат')+'</a>');
  drawTopology();
}

function loadTopology() {
  if(topologyData||topologyLoading)return;
  topologyLoading=true;
  request('/assets/geography.json').then(data=>{
    topologyData=data.countries.flatMap(country=>country.borders)
      .filter(ring=>ring.length>=9)
      .map(ring=>ring.filter(([lon,lat],i)=>i===0||i===ring.length-1||Math.hypot(lon-ring[i-1][0],lat-ring[i-1][1])>.38||i%8===0));
    drawTopology();
  }).catch(()=>{}).finally(()=>{topologyLoading=false;});
}

function drawTopology() {
  const frame=$('topology');
  if(!frame?.clientWidth)return;
  const canvas=frame.querySelector('canvas'), width=frame.clientWidth,height=frame.clientHeight;
  const scale=Math.min(2,window.devicePixelRatio||1);
  canvas.width=width*scale;
  canvas.height=height*scale;
  const ctx=canvas.getContext('2d');
  ctx.scale(scale,scale);
  const rad=Math.min(width*.66,height*1.24), cx=width*.5,cy=height*.54, deg=Math.PI/180;
  const nodes=state.nodes.filter(located), focus=located(node(state.self))?node(state.self):nodes[0];
  const lat0=(focus?.location.latitude??46)*deg,lon0=(focus?.location.longitude??30)*deg;
  function project(lon,lat) {
    const a=lat*deg,d=lon*deg-lon0,c=Math.cos(a),s=Math.sin(a),norm=Math.sin(lat0)*s+Math.cos(lat0)*c*Math.cos(d);
    return [cx+rad*c*Math.sin(d),cy-rad*(Math.cos(lat0)*s-Math.sin(lat0)*c*Math.cos(d)),norm>0];
  }
  function trace(ring) {
    let pen=false,complete=true;
    for(const point of ring){
      const [x,y,visible]=project(...point);
      if(!visible){pen=false;complete=false;continue;}
      if(pen)ctx.lineTo(x,y);
      else ctx.moveTo(x,y);
      pen=true;
    }
    return complete;
  }
  ctx.fillStyle='#0b1930';
  ctx.fillRect(0,0,width,height);
  const sea=ctx.createRadialGradient(cx-rad*.25,cy-rad*.32,0,cx,cy,rad);
  sea.addColorStop(0,'#193955');
  sea.addColorStop(1,'#0e233d');
  ctx.beginPath();
  ctx.arc(cx,cy,rad,0,Math.PI*2);
  ctx.fillStyle=sea;
  ctx.fill();
  ctx.strokeStyle='#3b6388';
  ctx.stroke();
  ctx.save();
  ctx.clip();
  ctx.fillStyle='#284968';
  ctx.strokeStyle='#4b6e8e';
  ctx.lineWidth=.65;
  for(const ring of topologyData??[]){
    ctx.beginPath();
    if(trace(ring)){ctx.closePath();ctx.fill();}
    ctx.stroke();
  }
  ctx.strokeStyle='#426585';
  for(let lat=-60;lat<=80;lat+=15){
    ctx.beginPath();trace(Array.from({length:91},(_,i)=>[-180+i*4,lat]));ctx.stroke();
  }
  for(let lon=-180;lon<180;lon+=20){
    ctx.beginPath();trace(Array.from({length:46},(_,i)=>[lon,-90+i*4]));ctx.stroke();
  }
  const projected=new Map(nodes.map(n=>[n.id,project(n.location.longitude,n.location.latitude)]));
  for(const {a,b} of pairs(currentEdges())){
    const p=projected.get(a),q=projected.get(b);
    if(!p?.[2]||!q?.[2])continue;
    ctx.beginPath();
    ctx.moveTo(p[0],p[1]);
    ctx.quadraticCurveTo((p[0]+q[0])/2,(p[1]+q[1])/2-Math.abs(p[0]-q[0])*.14-7,q[0],q[1]);
    ctx.strokeStyle='#7ca7ffd6';
    ctx.lineWidth=1.6;
    ctx.stroke();
  }
  ctx.restore();
  const layer=frame.querySelector('.map-ui');
  const pins=nodes.flatMap(n=>{
    const [x,y,visible]=projected.get(n.id);
    if(!visible||x<9||x>width-9||y<9||y>height-19)return [];
    const side=x>width-85?' label-left':'';
    return '<a href="'+nodePath('map',n.id)+'" class="map-pin'+side+(reachable(n)?'':' out')+'" style="left:'+x+'px;top:'+y+'px" aria-label="'+esc(n.name)+
      '" title="'+esc(n.name)+'"><span>'+esc(n.name)+'</span></a>';
  }).join('');
  if(htmlByElement.get(layer)!==pins){
    const focusHref=layer.contains(document.activeElement)?document.activeElement.getAttribute('href'):null;
    layer.innerHTML=pins;
    htmlByElement.set(layer,pins);
    if(focusHref)[...layer.querySelectorAll('a')].find(a=>a.getAttribute('href')===focusHref)?.focus({preventScroll:true});
  }
}

function orderedNodes() {
  const nodes=state.nodes.slice().sort((a,b)=>(b.priority??0)-(a.priority??0)||a.name.localeCompare(b.name,'ru')||a.id.localeCompare(b.id));
  const groups=new Map();
  for(const n of nodes){
    const parent=node(n.parent)&&n.parent!==n.id?n.parent:null;
    if(!groups.has(parent))groups.set(parent,[]);
    groups.get(parent).push(n);
  }
  const rows=[],visited=new Set();
  function visit(siblings, level) {
    siblings.forEach((n,i)=>{
      if(visited.has(n.id))return;
      visited.add(n.id);
      const branch=level.length?[...level.slice(0,-1),i!==siblings.length-1]:[];
      rows.push({n,branch});
      if(groups.has(n.id))visit(groups.get(n.id),[...branch,true]);
    });
  }
  visit(groups.get(null)??[],[]);
  for(const n of nodes)if(!visited.has(n.id))visit([n],[]);
  return rows;
}

function clusterSettingsPage() {
  return header()+'<div id="cluster-settings" class="cluster-settings-grid"></div>';
}

function updateClusterSettings() {
  const coordinator=node(state.coordinator);
  const row=(label,value)=>'<dt>'+label+'</dt><dd>'+value+'</dd>';
  const details=row('Координатор',coordinator?'<a href="'+scopedPath(coordinator.id,'overview')+'">'+esc(coordinator.name)+'</a>':esc(state.coordinator??'—'))+
    row('Узлы на связи',loaded?state.nodes.filter(reachable).length+' / '+state.nodes.length:'—');
  const tap=state.tap;
  const tapDetails=row('Состояние',typeof tap?.enabled==='boolean'?badge(tap.enabled?'Включена':'Выключена',tap.enabled?'green':'secondary'):'—')+
    row('Подсеть','<span class="mono">'+esc(tap?.subnet??'—')+'</span>');
  patch('cluster-settings','<section class="card">'+cardHead('Управление кластером')+
    '<div class="card-body"><dl class="detail-dl">'+details+'</dl></div></section><section class="card">'+cardHead('Сеть TAP')+
    '<div class="card-body"><dl class="detail-dl">'+tapDetails+'</dl></div></section><section class="card">'+
    cardHead('Группы прокси',link('/proxy/groups','Открыть группы','arrow','btn-sm btn-outline-secondary'))+'</section>');
}

function nodeOverviewPage() {
  return '<div id="node-overview-heading">'+header('','Обзор узла',nodeName(targetId))+'</div><div id="node-details"></div>';
}

function nodesPage() {
  const unlocated=subpage==='unlocated';
  return header(link('/map','На карте','map'))+
    '<section class="card"><div class="card-header section-row"><nav class="nav nav-pills compact-tabs mb-0" aria-label="Вид списка">'+
    '<a class="nav-link '+(unlocated?'':'active')+'" href="/nodes">Все узлы</a><a class="nav-link '+(unlocated?'active':'')+'" href="/nodes/unlocated">Без координат</a></nav>'+
    '<input id="node-query" class="form-control data-filter" placeholder="Имя, IP или ID" aria-label="Поиск узлов" value="'+esc(nodeQuery)+'"></div>'+
    '<div class="table-responsive"><table class="table card-table table-vcenter node-table"><thead><tr><th>Узел</th><th>IP и платформа</th><th>Связь с узлом</th><th>Роль</th></tr></thead>'+
    '<tbody id="node-rows"></tbody></table></div></section>'+
    (subpage&&!unlocated?'<div class="mt-3" id="node-details"></div>':'');
}

function fillNodes() {
  const unlocated=subpage==='unlocated',match=nodeQuery.trim().toLocaleLowerCase('ru-RU');
  const rows=orderedNodes().filter(({n})=>(!unlocated||!located(n))&&[n.name,n.ip,n.tapIp,n.id,n.hostName].some(
    value=>String(value??'').toLocaleLowerCase('ru-RU').includes(match)
  ));
  patch('node-rows',rows.length?rows.map(({n,branch})=>{
    const current=subpage===n.id,parent=node(n.parent);
    const tree=branch.map((continues,i)=>'<span class="node-tree-indent'+(continues?' node-tree-continuing':'')+
      (i===branch.length-1?' node-tree-branch':'')+'" aria-hidden="true"></span>').join('');
    return '<tr class="node-row'+(current?' is-selected':'')+'"><td><div class="node-tree">'+tree+
      '<div class="skip-wrap"><strong>'+esc(n.name)+'</strong><div class="node-meta">'+esc(parent?'Дочерний · '+parent.name:n.hostName??n.id)+
      '</div></div></div>'+rowLink(n,current)+'</td><td><div class="mono">'+esc(n.ip)+'</div><div class="node-meta">'+esc(n.platform??'—')+
      '</div></td><td class="nowrap">'+status(n)+'</td><td>'+roleBadges(n)+'</td></tr>';
  }).join(''):'<tr><td colspan="4" class="empty-state">'+esc(loaded?'Узлы не найдены.':stateIssue||'Загрузка узлов…')+'</td></tr>');
}

function formatVersion(n) {
  const version=n.version??metrics?.version;
  const commit=n.commit??metrics?.commit;
  if(!version)return commit?.slice(0,7)??'—';
  return commit&&!version.includes('+')?version+'+'+commit.slice(0,7):version;
}

function detailInfo(n) {
  const tap=n.tapIp && n.tapApplied===false?n.tapIp+' · не применён':n.tapIp;
  const geo=located(n)? number.format(n.location.latitude)+'°, '+number.format(n.location.longitude)+'°'+(n.location.manual?' · вручную':' · по IP'):'Не задана';
  const specs=[
    ['ID',n.id,'mono'],['IP',n.ip,'mono'],['TAP IP',tap,'mono'],
    ['Платформа',n.platform,''],['Версия ОС',n.osVersion??metrics?.osVersion,''],
    ['Версия PNT',formatVersion(n),'mono'],['Геолокация',geo,''],
    ['ЦПУ',cpuText(),''],['ОЗУ',ramText(),'']
  ];
  return specs.map(([title,value,cls])=>'<dt>'+title+'</dt><dd class="'+cls+'">'+esc(textOrDash(value))+'</dd>').join('');
}

function nodeRoutes(n) {
  const routes=state.routes.filter(route=>route.target===n.id).sort((a,b)=>Number(b.primary)-Number(a.primary)||a.ms-b.ms);
  if(n.id===state.self)return '<p class="text-secondary mb-0">Локальный узел</p>';
  if(routes.length)return routes.map(route=>'<div class="mb-2"><span class="text-secondary">'+
    (route.primary?'Основной':'Резервный')+' · '+number.format(route.ms)+' мс'+(fresh(route.updated,60000)?'':' · устарел')+
    '</span>'+routeChain(route.path??[])+'</div>').join('');
  const hint=ping(n);
  return hint?.route?.length?'<span class="text-secondary">По последнему измерению · '+number.format(hint.ms)+' мс</span>'+routeChain(hint.route):
    '<span class="text-secondary">Свежих маршрутов нет.</span>';
}

function monitorBlocks() {
  const graphs=[['cpu','Загрузка ЦПУ'],['ram','Использование ОЗУ']].map(([key,title])=>
    '<section class="card"><div class="card-header"><h3 class="card-title">'+title+'</h3></div><div class="card-body monitor-chart-body">'+
    '<div class="monitor-chart"><canvas id="monitor-'+key+'-chart" role="img" aria-label="'+title+' за последние 5 минут"></canvas>'+
    '<div class="monitor-empty" hidden></div></div></div></section>').join('');
  return '<div id="node-monitor" class="node-monitor"><div class="section-row monitor-heading"><h2 class="h2 mb-0">Мониторинг</h2>'+
    '<span id="monitor-time" class="text-secondary"></span></div><div class="monitor-charts">'+graphs+'</div>'+
    '<section class="card"><div class="card-header"><h3 class="card-title">Диски</h3></div><div class="table-responsive">'+
    '<table class="table card-table table-vcenter monitor-disks"><thead><tr><th scope="col">Том и точка монтирования</th><th scope="col" class="text-end">Всего</th>'+
    '<th scope="col" class="text-end">Занято</th><th scope="col" class="text-end">Свободно</th></tr></thead><tbody id="monitor-disk-rows"></tbody></table></div></section></div>';
}

const detailNodeId=()=>active==='nodes'?subpage:active==='overview'?targetId:null;

function clearNodeLocationMap() {
  nodeLocationMap?.dispose();
  nodeLocationMap=null;
}

function updateNodeLocation(n) {
  const host=$('node-location-box');
  if(!host)return;
  const latitude=n.location?.latitude, longitude=n.location?.longitude;
  const key=JSON.stringify([n.id,n.name,latitude,longitude]);
  if(host.dataset.locationKey===key)return;
  clearNodeLocationMap();
  host.dataset.locationKey=key;
  if(!located(n)){
    host.innerHTML=cardHead('Расположение узла')+'<div class="card-body text-secondary">Геолокация не задана.</div>';
    return;
  }
  const coordinates=number.format(latitude)+'°, '+number.format(longitude)+'°';
  host.innerHTML=cardHead('Расположение узла',link(nodePath('map',n.id),'На глобусе','arrow','btn-sm btn-outline-secondary'))+
    '<div class="vector-map node-location-map" id="node-location-map"></div><div class="card-footer node-location-caption">'+
    '<span>'+esc(n.name)+'</span><span class="mono">'+esc(coordinates)+'</span></div>';
  if(!tabler.VectorMap||!window.tablerVectorMaps?.world){
    $('node-location-map').hidden=true;
    return;
  }
  nodeLocationMap=new tabler.VectorMap($('node-location-map'),{markers:[{name:n.name,lat:latitude,lng:longitude}],
    label:'Расположение узла '+n.name,zoom:true,zoomOnScroll:false,zoomInLabel:'Увеличить карту',zoomOutLabel:'Уменьшить карту'});
}

function updateNodeDetails() {
  const host=$('node-details');
  if(!host)return;
  const n=node(detailNodeId());
  if(!n){
    clearNodeLocationMap();
    patch('node-details',viewportEmpty(loaded?'Узел не найден.':stateIssue||'Загрузка узла…'));
    return;
  }
  patch('node-overview-heading',header(status(n),'Обзор узла',n.name+(n.hostName?' · '+n.hostName:'')));
  if(!$('node-details-title')){
    patch('node-details','<div class="split-layout"><section class="card" aria-labelledby="node-details-title"><div class="card-header">'+
      '<h2 class="card-title" id="node-details-title" tabindex="-1"></h2></div><div class="card-body"><dl class="detail-dl" id="node-detail-data"></dl></div><div class="card-footer actions-row">'+
      button('Переименовать','edit','rename',n.id,'btn-sm btn-outline-secondary')+button('Геолокация','map','location',n.id,'btn-sm btn-outline-secondary')+
      '</div></section><div class="node-detail-aside"><section class="card" id="node-location-box"></section><section class="card">'+
      cardHead('Маршруты к узлу')+'<div class="card-body" id="node-route-data"></div></section></div></div>'+monitorBlocks());
  }
  $('node-details-title').textContent=n.name;
  patch('node-detail-data',detailInfo(n));
  patch('node-route-data',nodeRoutes(n));
  updateNodeLocation(n);
  updateMonitor();
}

function metricLatest() {
  const recent=metrics?.status==='ready'?metrics.series?.at(-1):null;
  return recent&&fresh(recent.time,15000)?recent:null;
}

const gib = bytes => number.format(bytes/1073741824)+' ГиБ';
const percent = value => number.format(value)+' %';

function cpuText() {
  const sample=metricLatest();
  if(!Number.isFinite(sample?.cpu))return '—';
  return percent(sample.cpu)+(sample.logicalProcessors?' · '+sample.logicalProcessors+' логич. ЦП':'');
}

function ramPercent(sample) {
  return sample.ramTotalBytes>0&&Number.isFinite(sample.ramUsedBytes)?100*sample.ramUsedBytes/sample.ramTotalBytes:null;
}

function ramText() {
  const sample=metricLatest();
  if(!sample||ramPercent(sample)===null)return '—';
  return gib(sample.ramUsedBytes)+' из '+gib(sample.ramTotalBytes)+' · '+percent(ramPercent(sample));
}

function drawChart(canvas,values,key,windowMs,axisLabels) {
  const density=Math.min(window.devicePixelRatio||1,2), width=canvas.clientWidth,height=canvas.clientHeight;
  if(!width||!height)return;
  canvas.width=width*density;canvas.height=height*density;
  const ctx=canvas.getContext('2d');
  ctx.scale(density,density);
  const left=46,right=width-9,top=10,bottom=height-25,chartWidth=right-left,chartHeight=bottom-top,time=values.at(-1).time;
  const limit=key==='traffic'?Math.max(1,...values.map(p=>p.value))*1.2:100;
  const y=value=>bottom-Math.min(limit,Math.max(0,value))/limit*chartHeight;
  ctx.font='11px "Segoe UI", sans-serif';
  ctx.lineWidth=1;
  ctx.fillStyle='#53657d';
  for(const level of [1,.75,.5,.25,0]){
    const ty=y(level*limit);
    ctx.strokeStyle=level===0?'#cbd9eb':'#e5edf7';
    ctx.beginPath();ctx.moveTo(left,ty+.5);ctx.lineTo(right,ty+.5);ctx.stroke();
    ctx.textAlign='right';ctx.textBaseline='middle';ctx.fillText(number.format(limit*level)+(key==='traffic'?'':'%'),left-5,ty);
  }
  ctx.textBaseline='alphabetic';
  ctx.textAlign='left';ctx.fillText(axisLabels[0],left,height-5);
  ctx.textAlign='center';ctx.fillText(axisLabels[1],(left+right)/2,height-5);
  ctx.textAlign='right';ctx.fillText('Сейчас',right,height-5);
  const color=key==='ram'?'#117a71':'#265bd2';
  const points=values.filter(p=>p.time>=time-windowMs).map(p=>[right-(time-p.time)/windowMs*chartWidth,Number.isFinite(p.value)?y(p.value):null]);
  const groups=points.reduce((runs,point)=>{
    const current=runs.at(-1);
    if(point[1]===null) { if(current.length)runs.push([]); }
    else current.push(point);
    return runs;
  },[[]]).filter(run=>run.length);
  const fill=ctx.createLinearGradient(0,top,0,bottom);
  fill.addColorStop(0,key==='ram'?'#159a8361':'#3973e655');
  fill.addColorStop(1,key==='ram'?'#159a8316':'#3973e613');
  for(const group of groups){
    const trace=()=>group.forEach(([x,py],i)=>i?ctx.lineTo(x,py):ctx.moveTo(x,py));
    ctx.beginPath();trace();ctx.lineTo(group.at(-1)[0],bottom);ctx.lineTo(group[0][0],bottom);ctx.closePath();
    ctx.fillStyle=fill;ctx.fill();
    ctx.beginPath();trace();ctx.strokeStyle=color;ctx.lineWidth=2.2;ctx.lineJoin='round';ctx.stroke();
  }
  if(groups.length){
    const [x,py]=groups.at(-1).at(-1);
    ctx.beginPath();ctx.arc(x,py,3.1,0,2*Math.PI);ctx.fillStyle=color;ctx.fill();
  }
}

function updateMonitor() {
  if(!$('node-monitor'))return;
  const current=metricLatest();
  const staleLabel=metrics?.status==='unsupported'?'Узел не поддерживает мониторинг':
    metrics===null?'Загрузка статистики…':'Нет свежих данных';
  $('monitor-time').textContent=current?'Обновлено в '+localTime(current.time):staleLabel;
  const rows=current&&Array.isArray(metrics.disks)?metrics.disks.map(d=>{
    const valid=Number.isFinite(d.totalBytes)&&Number.isFinite(d.freeBytes);
    return '<tr><th scope="row"><div class="mono">'+esc(d.name||d.mount||'—')+'</div><div class="node-meta">'+esc(d.mount??'')+
      '</div></th><td class="text-end nowrap">'+(valid?gib(d.totalBytes):'—')+'</td><td class="text-end nowrap">'+(valid?gib(Math.max(0,d.totalBytes-d.freeBytes)):'—')+
      '</td><td class="text-end nowrap">'+(valid?gib(d.freeBytes):'—')+'</td></tr>';
  }).join(''):'';
  patch('monitor-disk-rows',rows||'<tr><td colspan="4" class="empty-state">'+(current?'Нет данных о дисках.':esc(staleLabel))+'</td></tr>');
  for(const key of ['cpu','ram']){
    const canvas=$('monitor-'+key+'-chart');
    const series=current?metrics.series.map(sample=>({time:sample.time,value:key==='cpu'?sample.cpu:ramPercent(sample)})):[];
    const haveData=series.some(sample=>Number.isFinite(sample.value));
    canvas.hidden=!haveData;
    canvas.nextElementSibling.hidden=haveData;
    canvas.nextElementSibling.textContent=current?'Показатель недоступен':staleLabel;
    if(haveData)drawChart(canvas,series,key,300000,['−5 мин','−2,5 мин']);
  }
}

async function refreshMetrics() {
  const requested=detailNodeId(),id=node(requested)?requested:null;
  if(id!==metricsNode){
    metricsRequest?.abort();
    metricsRequest=null;
    metrics=null;
    metricsNode=id;
  }
  if(!id||metricsRequest)return;
  const controller=new AbortController();
  metricsRequest=controller;
  try{
    const data=await request('/api/storage/system/dev/cluster/sensors/'+encodeURIComponent(id),{signal:controller.signal});
    if(!controller.signal.aborted&&metricsNode===id)metrics=data;
  }catch(error){
    if(!controller.signal.aborted&&metricsNode===id)
      metrics={status:error.status===404?'unsupported':'unavailable',series:[],disks:[]};
  }finally{
    if(metricsRequest===controller)metricsRequest=null;
  }
  if(!controller.signal.aborted&&detailNodeId()===id)updateNodeDetails();
}


function syncRoute() {
  const exists=id=>Boolean(node(id));
  if(!exists(routeState.from))routeState.from=state.self??state.nodes[0]?.id??'';
  if(!exists(routeState.to)||routeState.to===routeState.from)
    routeState.to=state.nodes.find(n=>n.id!==routeState.from)?.id??'';
  routeState.hops=routeState.hops.filter(id=>exists(id)&&id!==routeState.from&&id!==routeState.to);
}

function shortest(from,to,graph,blocked) {
  if(from===to)return {path:[from],ms:0};
  const pending=new Set(state.nodes.filter(n=>!blocked.has(n.id)).map(n=>n.id));
  const costs=new Map([[from,{ms:0,reserve:0}]]), previous=new Map();
  const better=(candidate,current)=>!current||candidate.reserve<current.reserve||candidate.reserve===current.reserve&&candidate.ms<current.ms;
  while(pending.size){
    let next=null,best;
    for(const id of pending){
      const cost=costs.get(id);
      if(cost&&better(cost,best)){next=id;best=cost;}
    }
    if(next===null)break;
    if(next===to){
      const path=[to];
      while(path[0]!==from)path.unshift(previous.get(path[0]));
      return {path,ms:best.ms};
    }
    pending.delete(next);
    for(const edge of graph){
      if(edge.a!==next||!pending.has(edge.b))continue;
      const candidate={ms:best.ms+edge.ms,reserve:best.reserve+(edge.b!==to&&node(edge.b)?.relayEnabled===false?1:0)};
      if(!better(candidate,costs.get(edge.b)))continue;
      costs.set(edge.b,candidate);
      previous.set(edge.b,next);
    }
  }
  return null;
}

function findRoute(graph=currentEdges()) {
  const {from,to,hops}=routeState;
  if(!from||!to||from===to)return null;
  const stops=[from,...hops,to],path=[];
  let ms=0;
  for(let i=1;i<stops.length;i++){
    const blocked=new Set(stops.filter((_,j)=>j!==i-1&&j!==i));
    const result=shortest(stops[i-1],stops[i],graph,blocked);
    if(!result)return null;
    ms+=result.ms;
    path.push(...result.path.slice(i===1?0:1));
  }
  return {path,ms};
}

const trafficHistory=new Map();
function updateTrafficHistory() {
  const retained=new Map();
  for(const edge of pairs(currentEdges())){
    const key=edgeKey(edge.a,edge.b),speed=linkSpeed(edge);
    const series=(trafficHistory.get(key)??[]).filter(sample=>now()-sample.time<=30000);
    if(speed!==null)series.push({time:now(),value:speed});
    retained.set(key,series);
  }
  trafficHistory.clear();
  for(const [key,series] of retained)trafficHistory.set(key,series);
}

function routesPage() {
  return header()+'<div class="split-layout"><section class="card">'+cardHead('Построение маршрута')+
    '<div class="card-body"><div class="row g-3"><div id="route-from-slot" class="col-sm-6"></div><div id="route-to-slot" class="col-sm-6"></div></div>'+
    '<div class="mt-3"><label for="new-hop" class="form-label">Транзитные узлы</label><div id="route-hop-slot" class="d-flex gap-2"></div>'+
    '<div id="route-hops" class="mt-2"></div></div><div id="route-result" class="route-result"></div></div></section>'+
    '<section class="card">'+cardHead('Трафик канала')+'<div class="card-body"><div id="traffic-select"></div>'+
    '<div class="d-flex align-items-baseline gap-2 mt-3" id="traffic-value"></div>'+
    '<div class="monitor-chart mt-3"><canvas id="traffic-chart" role="img" aria-label="Трафик прямого канала в Мбит/с за 30 секунд"></canvas>'+
    '<div id="traffic-empty" class="monitor-empty" hidden>Нет свежих измерений трафика</div></div>'+
    '<p class="map-subtitle">Текущий трафик PNT в обе стороны.</p></div></section></div>';
}

function updateRoutes() {
  syncRoute();
  patch('route-from-slot',label('Откуда',select('route-from',availableOptions(routeState.from),state.nodes.length?'':'disabled')));
  patch('route-to-slot',label('Куда',select('route-to',availableOptions(routeState.to),state.nodes.length?'':'disabled')));
  const previous=$('new-hop')?.value??'';
  patch('route-hop-slot',select('new-hop',option('','Выберите узел',previous)+availableOptions(previous,[routeState.from,routeState.to,...routeState.hops]))+
    button('Добавить','plus','add-hop','','btn-outline-secondary'));
  patch('route-hops',routeState.hops.map((id,i)=>'<div class="d-inline-flex align-items-center gap-1 badge bg-blue-lt text-blue me-1">'+(i+1)+'. '+esc(nodeName(id))+
    iconButton('cross','Убрать транзит '+nodeName(id),'drop-hop',id)+'</div>').join(''));
  const result=findRoute();
  patch('route-result',result?'<strong>'+number.format(result.ms)+' мс</strong>'+routeChain(result.path)+
    button('Показать на карте','map','show-route','','btn-sm btn-outline-secondary mt-2'):
    '<div class="text-secondary">'+(routeState.from&&routeState.from===routeState.to?'Выберите два разных узла.':'Для маршрута нужны свежие измерения прямых связей.')+'</div>');
  const edges=pairs(currentEdges());
  if(!edges.some(e=>edgeKey(e.a,e.b)===routeState.channel))routeState.channel=edges.length?edgeKey(edges[0].a,edges[0].b):'';
  patch('traffic-select',label('Прямой канал',select('graph-link',edges.map(({a,b})=>option(edgeKey(a,b),nodeName(a)+' ↔ '+nodeName(b),routeState.channel)).join('')||
    option('','Нет прямых каналов',''),edges.length?'':'disabled')));
  const selected=edges.find(e=>edgeKey(e.a,e.b)===routeState.channel);
  patch('traffic-value',selected?'<strong class="h2 mb-0">'+formatMbps(linkSpeed(selected))+'</strong><span class="text-secondary">'+number.format(selected.ms)+' мс RTT</span>':'');
  const series=trafficHistory.get(routeState.channel)??[],canvas=$('traffic-chart');
  if(canvas){
    canvas.hidden=!series.length;
    $('traffic-empty').hidden=Boolean(series.length);
    if(series.length)drawChart(canvas,series,'traffic',30000,['−30 с','−15 с']);
  }
}

function globePage() {
  return '<section class="globe-view" aria-labelledby="page-title"><h1 id="page-title" class="visually-hidden" tabindex="-1">Карта</h1>'+
    '<div id="globe-scene" class="globe-scene" aria-label="Глобус PNT"></div>'+
    '<aside class="globe-inspector" aria-label="Инструменты глобуса">'+button('Слои','layers','layers','','btn-sm btn-outline-secondary')+
    '<div class="globe-info-wrapper" id="globe-info"></div></aside>'+
    '<div class="globe-tools">'+iconButton('minus','Уменьшить','zoom-out')+iconButton('plus','Увеличить','zoom-in')+iconButton('focus','Все узлы','fit')+'</div>'+
    '<div id="globe-loading" class="globe-loading" role="status">Загрузка глобуса…</div><div id="globe-context" class="map-context dropdown-menu" hidden></div></section>';
}

function selectGlobeNode(id) {
  if(!node(id))return;
  selectedMap=id;
  navigate(nodePath('map',id));
}

function hideContext() {
  const context=$('globe-context');
  if(context){
    context.hidden=true;
    context.classList.remove('show');
  }
}

function showContext(id,x,y) {
  const n=node(id),context=$('globe-context');
  if(!n||!context)return;
  context.innerHTML='<a class="dropdown-item" href="'+scopedPath(id,'overview')+'">Обзор узла</a>'+
    '<button type="button" class="dropdown-item" data-do="rename" data-id="'+esc(id)+'">Переименовать</button>'+
    '<button type="button" class="dropdown-item" data-do="location" data-id="'+esc(id)+'">Геолокация</button>';
  context.hidden=false;
  context.classList.add('show');
  context.style.left=Math.max(6,Math.min(x,innerWidth-context.offsetWidth-6))+'px';
  context.style.top=Math.max(6,Math.min(y,innerHeight-context.offsetHeight-6))+'px';
  context.firstElementChild.focus({preventScroll:true});
}

function updateGlobe() {
  if(!globe)return;
  const n=node(selectedMap);
  const info=n?'<div class="d-flex justify-content-between gap-2 align-items-center"><strong>'+esc(n.name)+'</strong>'+status(n)+'</div>'+
    '<div class="actions-row">'+link(scopedPath(n.id,'overview'),'Обзор узла','arrow','btn-sm btn-outline-secondary')+
    link(nodePath('routes',n.id),'Маршруты','route','btn-sm btn-outline-secondary')+'</div>':
    '<span class="text-secondary">Выберите узел на глобусе.</span>';
  patch('globe-info','<details class="globe-info"'+(globeInfoOpen?' open':'')+'><summary>Узлы и связи</summary><div class="globe-body">'+info+
    '<select id="globe-node" class="form-select globe-node-select" aria-label="Выбрать узел">'+option('','Выберите узел',selectedMap??'')+
    state.nodes.filter(located).map(n=>option(n.id,n.name,selectedMap)).join('')+'</select>'+
    '<div class="globe-legend"><span><i class="line-legend"></i> Прямой канал</span><span><i class="line-legend selected"></i> Выбранный маршрут</span>'+
    '<a href="/nodes/unlocated">Узлы без координат</a></div></div></details>');
  const details=$('globe-info').firstElementChild;
  details.ontoggle=event=>{if(details.isConnected)globeInfoOpen=event.currentTarget.open;};
  const edges=currentEdges();
  globe.update(state,edges,selectedMap,routeState.highlighted?findRoute(edges):null,linkLabel);
}


function proxyUrl(path='',parameters={}) {
  const params=new URLSearchParams();
  for(const [name,value] of Object.entries(parameters))if(value!==undefined&&value!==null&&value!=='')params.set(name,value);
  return '/api/proxy'+path+(params.size?'?'+params:'');
}

const proxyTargetUrl = (path='',params={}) => proxyUrl(path,{...params,target:targetId});
const proxyGroupView = () => !targetId||subpage==='groups';

function directRules() {
  const groups=new Map();
  for(const rule of proxyData?.status?.rules??[]){
    const key=JSON.stringify([rule.group??null,rule.destination]);
    if(!groups.has(key))groups.set(key,{destination:rule.destination,group:rule.group,entries:[]});
    groups.get(key).entries.push(rule);
  }
  for(const rule of groups.values())rule.entries.sort((a,b)=>(a.priority??0)-(b.priority??0));
  return [...groups.values()];
}

function proxyNodeName(id) {
  return proxyData?.nodes?.find(n=>n.id===id)?.name??nodeName(id);
}

function proxyPage() {
  if(!targetId)return header(button('Создать группу','plus','new-group'),'Группы прокси','Общие списки адресов и назначения на узлы.')+
    '<div id="proxy-body"></div>';
  const groups=proxyGroupView();
  return '<div id="proxy-heading"></div><nav class="nav nav-pills compact-tabs" aria-label="Прокси">'+
    '<a class="nav-link '+(groups?'':'active')+'" href="'+scopePath('proxy','rules')+'"'+(groups?'':' aria-current="page"')+'>Правила</a>'+
    '<a class="nav-link '+(groups?'active':'')+'" href="'+scopePath('proxy','groups')+'"'+(groups?' aria-current="page"':'')+'>Группы</a>'+
    '</nav><div id="proxy-body"></div>';
}

function selectedGroup() {
  const groups=proxyData?.groups??[];
  return groups.find(g=>g.id===groupId)??groups[0];
}

function exitRow(id,index,length,key) {
  return '<div class="rule-line"><span class="priority-chip">'+(index+1)+'</span><div class="flex-fill skip-wrap"><strong>'+esc(proxyNodeName(id))+
    '</strong><div class="node-meta">'+(index?'Резервный выход':'Основной выход')+'</div></div>'+
    (key?'<div class="actions-row nowrap-actions">'+
    iconButton('up','Поднять приоритет','priority-up',key,index===0||mutation)+
    iconButton('down','Понизить приоритет','priority-down',key,index===length-1||mutation)+
    iconButton('delete','Удалить выход','remove-exit',key,mutation)+'</div>':'')+'</div>';
}

function proxyWarning() {
  return proxyError?'<div class="alert alert-warning" role="alert">'+esc(proxyError)+'</div>':'';
}

function updateProxy() {
  if(!$('proxy-body'))return;
  if(targetId)patch('proxy-heading',header(proxyGroupView()?link('/proxy/groups','Группы кластера','arrow'):'','Прокси узла',nodeName(targetId)));
  const create=$('main').querySelector('[data-do="new-group"]');
  if(create)create.disabled=mutation||!proxyData;
  if(!proxyData){
    patch('proxy-body',viewportEmpty(proxyError||'Загрузка настроек…'));
    return;
  }
  if(proxyGroupView()){
    patch('proxy-body',proxyWarning()+groupPanel());
    return;
  }
  const proxyStatus=proxyData.status, rules=directRules();
  if(!proxyStatus){
    patch('proxy-body',viewportEmpty(proxyError||'Узел не сообщил состояние проксирования.'));
    return;
  }
  const activeStatus=proxyStatus.error?'Ошибка запуска':proxyStatus.enabled?'Включено':'Выключено';
  const status=activeStatus+(proxyStatus.enabled?' · активно '+proxyStatus.active+' из '+(proxyStatus.destinations??rules.length):'');
  const editor=button('Добавить правило','plus','new-rule','','btn-primary',!proxyData.exits.length||mutation);
  const headline='<section class="card mb-3"><div class="card-body section-row"><div class="d-flex align-items-center gap-3">'+
    '<span class="tag-icon '+(proxyStatus.enabled?'good':'')+'">'+icon('proxy')+'</span><div><strong>Проксирование</strong><div class="text-secondary">'+esc(status)+
    '</div></div></div><label class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" role="switch" id="proxy-enabled"'+
    (proxyStatus.enabled?' checked':'')+(mutation?' disabled':'')+'><span class="form-check-label">Проксирование</span></label>'+
    editor+'</div>'+(proxyStatus.error?'<div class="card-footer text-danger">'+esc(proxyStatus.error)+'</div>':'')+'</section>';
  const list=rules.map((r,i)=>'<section class="card rule-card"><div class="rule-head"><strong class="skip-wrap">'+
    (r.group?'<a href="'+scopePath('proxy','groups')+'" data-group="'+esc(r.group)+'">'+esc(r.destination)+'</a>':esc(r.destination))+'</strong>'+
    (r.group?badge('Группа'):button('Добавить выход','plus','new-rule',String(i),'btn-sm btn-outline-secondary',
      mutation||!proxyData.exits.some(n=>!r.entries.some(e=>e.exit===n.id))))+'</div>'+
    r.entries.map((entry,j)=>exitRow(entry.exit,j,r.entries.length,r.group?'':'rule:'+i+':'+j)).join('')+'</section>').join('');
  patch('proxy-body',proxyWarning()+headline+'<div class="stack-cards">'+(list||viewportEmpty('Правила ещё не добавлены.'))+'</div>');
}

function groupPanel() {
  const group=selectedGroup();
  if(!group)return viewportEmpty(targetId?'Общие группы пока не созданы.':'Создайте группу для общего списка адресов.');
  const editable=!targetId;
  const items=proxyData.groups.map(g=>'<button type="button" class="list-group-item list-group-item-action d-flex justify-content-between align-items-center'+
    (g.id===group.id?' active':'')+'"'+(g.id===group.id?' aria-current="true"':'')+' data-do="select-group" data-id="'+esc(g.id)+'"><span class="skip-wrap">'+esc(g.name)+'</span><span>'+g.addresses.length+'</span></button>').join('');
  const addresses=group.addresses.map((address,i)=>'<span class="badge bg-blue-lt text-blue address-chip"><span class="skip-wrap">'+esc(address)+
    '</span>'+(editable?iconButton('cross','Удалить адрес '+address,'remove-address',String(i),mutation):'')+'</span>').join('');
  const targets=group.targets.map((target,i)=>{
    if(targetId&&target.node!==targetId)return '';
    const heading=editable?'<div class="rule-head"><strong>'+esc(proxyNodeName(target.node))+'</strong>'+
      (target.node===state.self?badge('Локальный узел'):'')+'</div>':'';
    return heading+target.exits.map((exit,j)=>exitRow(exit,j,target.exits.length,'group:'+i+':'+j)).join('');
  }).join('');
  const addAction=button(!editable&&targets?'Добавить выход':'Назначить','plus','assign-group','','btn-sm btn-outline-secondary',mutation||proxyData.nodes.length<2);
  const assignmentsTitle=editable?'Назначения на узлы':'Выходы на узле '+nodeName(targetId);
  return '<div class="group-grid'+(editable?'':' target-groups')+'"><section class="card">'+cardHead('Группы')+
    '<div class="list-group list-group-flush group-list">'+items+'</div></section><section class="card rule-card">'+
    cardHead(group.name,editable?iconButton('delete','Удалить группу '+group.name,'remove-group','',mutation):'')+
    '<div class="card-body"><div class="section-row mb-3"><h3 class="h4 mb-0">Адреса</h3>'+
    (editable?button('Добавить адреса','plus','add-addresses','','btn-sm btn-outline-secondary',mutation):'')+
    '</div><div class="d-flex flex-wrap gap-2">'+(addresses||'<span class="text-secondary">Адресов пока нет.</span>')+'</div></div>'+
    '<div class="card-header section-row"><h3 class="h4 mb-0">'+esc(assignmentsTitle)+'</h3>'+addAction+'</div>'+
    (targets||'<div class="card-body text-secondary">'+(editable?'Группа пока не назначена.':'Группа не назначена этому узлу.')+'</div>')+'</section></div>';
}

function syncProxyView() {
  const view=active==='proxy'?(proxyGroupView()?'groups':targetId):active==='overview'&&!targetId?'groups':null;
  if(view!==proxyKey){
    proxyRequest?.abort();
    proxyRequest=null;
    proxyKey=view;
    proxyData=null;
    proxyError='';
  }
  return view;
}

async function refreshProxy() {
  const view=syncProxyView();
  if(!view||proxyRequest||mutation)return;
  const controller=new AbortController();
  proxyRequest=controller;
  try{
    const data=await request(view==='groups'?proxyUrl('/groups'):proxyTargetUrl(),{signal:controller.signal});
    if(proxyRequest===controller){
      proxyData=data;
      proxyError='';
    }
  }catch(error){
    if(proxyRequest===controller)proxyError=error.message;
  }finally{
    if(proxyRequest===controller)proxyRequest=null;
  }
  if(!controller.signal.aborted){
    if(active==='proxy')updateProxy();
    if(active==='overview'&&!targetId)updateOverview();
  }
}

// A TAP/DNS change may close the browser connection after the write.
// Read back the original target. Never replay a mutation (especially a priority swap).
function proxyChangeConfirmed(url,method,body,before,after) {
  const params=url.searchParams, path=url.pathname;
  const target=body?.target??params.get('target'), exit=body?.exit??params.get('exit');
  const remove=method==='DELETE';
  const groupName=params.get('group')??body?.name;
  const previous=before.groups.find(g=>g.name===groupName);
  const current=after.groups.find(g=>g.name===groupName);
  if(path==='/api/proxy/groups')return remove?!!previous&&!current:!previous&&!!current;

  function exitsMatch(oldList,newList){
    const from=oldList.indexOf(exit), to=newList.indexOf(exit);
    if(remove)return from>=0&&to<0;
    if(!path.includes('/priority/'))return from<0&&to>=0;
    const adjacent=from+(path.endsWith('/up')?-1:1);
    return from>=0&&to>=0&&to===adjacent&&newList[from]===oldList[adjacent];
  }

  if(groupName){
    if(!previous||current?.id!==previous.id)return false;
    if(path.endsWith('/addresses')){
      const addresses=(body?.address??params.get('address')).split(',').map(a=>a.trim().toLowerCase());
      return addresses.some(a=>previous.addresses.includes(a)===remove)&&
        addresses.every(a=>current.addresses.includes(a)!==remove);
    }
    const exits=g=>g.targets.find(t=>t.node===target)?.exits??[];
    return exitsMatch(exits(previous),exits(current));
  }
  if(before.node?.id!==target||after.node?.id!==target||!after.status||after.status.error)return false;
  if(path.endsWith('/enabled')){
    const {enabled,active,destinations}=after.status;
    return before.status.enabled!==enabled&&enabled===body.enabled&&
      (enabled?active===destinations:active===0);
  }
  const destinations=(body?.destination??params.get('destination')).split(',');
  return destinations.every(value=>{
    const exits=s=>s.status.rules.filter(r=>!r.group&&r.destination===value.trim().toLowerCase())
      .sort((a,b)=>a.priority-b.priority).map(r=>r.exit);
    return exitsMatch(exits(before),exits(after));
  });
}

async function confirmProxyChange(path,method,body,before) {
  const url=new URL(path,location.origin);
  const read=url.pathname.startsWith('/api/proxy/groups')?proxyUrl('/groups'):
    proxyUrl('',{target:url.searchParams.get('target')});
  const deadline=AbortSignal.timeout(15000);
  for(const delay of [200,500,1000,2000,3000,3500]){
    await new Promise(resolve=>setTimeout(resolve,delay));
    if(deadline.aborted)break;
    let snapshot;
    try{snapshot=await request(read,{signal:deadline});}
    catch(error){
      if(error.status&&error.status<500)throw error;
      continue;
    }
    if(snapshot.status?.error)throw new Error(snapshot.status.error);
    if(proxyChangeConfirmed(url,method,body,before,snapshot))return snapshot;
  }
  throw new Error('Не удалось подтвердить изменение прокси. Проверьте настройки перед повтором.');
}

async function changeProxy(path,method,body,success) {
  if(mutation)throw new Error('Дождитесь завершения текущей операции.');
  mutation=true;
  proxyRequest?.abort();
  proxyRequest=null;
  updateProxy();
  try{
    const before=proxyData;
    let result;
    try{result=await request(path,{method,body});}
    catch(error){
      if(!error.outcomeUnknown||!before)throw error;
      result=await confirmProxyChange(path,method,body,before);
    }
    showToast(success);
    return result;
  }finally{
    mutation=false;
    updateProxy();
    await refreshProxy();
  }
}

function newRule(index) {
  const url=proxyTargetUrl('/rules');
  const existing=index===''?null:directRules()[Number(index)];
  const exits=proxyData.exits.filter(n=>!existing?.entries.some(entry=>entry.exit===n.id));
  if(!exits.length)return;
  showModal(existing?'Добавить выход':'Новое правило',
    label('Домен, IP или подсеть',input('destination',existing?.destination??'','placeholder="*.example.org" required'+(existing?' readonly':'')))+
    label('Узел выхода',select('exit',exits.map(n=>option(n.id,n.name)).join(''),'required'),'mt-3'),{action:'Добавить',onSave:values=>
      changeProxy(url,'POST',{destination:values.get('destination').trim(),exit:values.get('exit')},'Правило сохранено.')
    });
}

function newGroup() {
  showModal('Создать группу',label('Имя группы',input('name','','required maxlength="64"')),{action:'Создать',onSave:async values=>{
    const name=values.get('name').trim();
    const result=await changeProxy(proxyUrl('/groups'),'POST',{name},'Группа создана.');
    groupId=(result?.groups??proxyData?.groups)?.find(group=>group.name===name)?.id??groupId;
    updateProxy();
  }});
}

function assignGroup(group) {
  const fixed=targetId, local=fixed??state.self, nodes=proxyData.nodes;
  const fill=id=>{
    const exclusions=group.targets.find(target=>target.node===id)?.exits??[];
    const options=nodes.filter(n=>n.id!==id&&!exclusions.includes(n.id));
    return options.length?options.map(n=>option(n.id,n.name)).join(''):option('','Нет доступных выходов','');
  };
  const target=fixed?input('target-display',nodeName(fixed),'readonly'):
    select('target',nodes.map(n=>option(n.id,n.name,local)).join(''));
  showModal('Назначить группу',label('Узел применения',target)+
    label('Узел выхода',select('exit',fill(local),'required'),'mt-3'),{action:'Назначить',
    attach(form){form.elements.target?.addEventListener('change',e=>{form.elements.exit.innerHTML=fill(e.target.value);});},
    onSave:values=>changeProxy(proxyUrl('/groups/nodes',{group:group.name}),'POST',
      {target:fixed??values.get('target'),exit:values.get('exit')},'Группа назначена.')
  });
}

function proxyExitAction(action, key) {
  const [kind, index, position]=key.split(':'), group=selectedGroup();
  const target=kind==='group'?group?.targets[Number(index)]:null;
  const rule=kind==='rule'?directRules()[Number(index)]:null;
  const entry=rule?.entries[Number(position)], exit=target?.exits[Number(position)]??entry?.exit;
  const groupName=target?group.name:rule?.group;
  const direction=action==='priority-up'?'up':'down';
  if(!exit)return;
  if(action==='remove-exit'){
    const path=groupName?proxyUrl('/groups/nodes',{group:groupName,target:target?.node??targetId,exit}):proxyTargetUrl('/rules',{destination:rule.destination,exit});
    confirm('Удалить выход?',proxyNodeName(exit)+' будет удалён из списка выходов.',
      ()=>changeProxy(path,'DELETE',undefined,'Выход удалён.'));
  }else{
    const path=groupName?proxyUrl('/groups/nodes/priority/'+direction,{group:groupName}):proxyTargetUrl('/rules/priority/'+direction);
    const body=groupName?{target:target?.node??targetId,exit}:{destination:rule.destination,exit};
    void changeProxy(path,'POST',body,'Приоритет выхода обновлён.').catch(error=>showToast(error.message,true));
  }
}


function forwardsPage() {
  const title=targetId?'Входящие пробросы':'Пробросы в кластере';
  return '<div id="forward-heading"></div><section class="card">'+cardHead(title,badge('TCP'))+
    '<div class="table-responsive"><table class="table card-table node-table"><thead><tr>'+
    '<th>Точка входа</th><th>Узел выхода</th><th>Назначение</th><th><span class="visually-hidden">Действия</span></th></tr>'+
    '</thead><tbody id="forward-rows"></tbody></table></div></section>';
}
function updateForwards() {
  if(!$('forward-rows'))return;
  patch('forward-heading',header(button('Создать проброс','plus','new-forward','','btn-primary',targetId?!node(targetId):!state.nodes.length),
    pageTitle('forwards'),targetId?nodeName(targetId):sections.forwards.subtitle));
  const rules=targetId?state.rules.filter(rule=>rule.in===targetId):state.rules;
  patch('forward-rows',rules.map(f=>
    '<tr><td><strong>'+esc(nodeName(f.in))+'</strong><div class="mono">'+esc(f.inAddress??'0.0.0.0')+':'+esc(f.inPort)+'</div>'+
    '<div class="node-meta">'+esc(f.inInterface??'Все интерфейсы')+'</div></td><td><strong>'+esc(f.via?nodeName(f.via):'Автоматически')+
    '</strong><div class="node-meta">'+esc(f.outInterface?[f.outInterface,f.outAddress].filter(Boolean).join(' · '):'Системный маршрут')+
    '</div></td><td><span class="mono nowrap">'+esc(nodeName(f.to))+':'+esc(f.toPort)+'</span></td><td class="text-end">'+
    iconButton('delete','Удалить проброс '+f.inPort,'remove-forward',f.id)+'</td></tr>'
  ).join('')||'<tr><td colspan="4" class="empty-state">'+esc(loaded?'Пробросов пока нет.':stateIssue||'Загрузка пробросов…')+'</td></tr>');
}

function startForwardForm(form) {
  const states=new Map();
  const submit=form.querySelector('button[type=submit]');
  const setReady=()=>{submit.disabled=!['in','out'].every(side=>states.get(side)?.ready);};
  async function load(side) {
    states.get(side)?.controller.abort();
    const controller=new AbortController(), entry={controller,ready:false};
    states.set(side,entry);
    const from=form.elements[side+'Node'], options=form.elements[side+'Interface'], hint=form.querySelector('#'+side+'-interface-hint');
    options.innerHTML='';
    options.disabled=true;
    hint.textContent='Получение интерфейсов узла…';
    hint.className='form-hint';
    setReady();
    try{
      const items=await request(nodePath('api/nodes',from.value)+'/interfaces',{signal:controller.signal});
      if(controller.signal.aborted||!form.isConnected)return;
      const fallback=side==='in'?'Все интерфейсы · 0.0.0.0':'Автоматически · системный маршрут';
      options.innerHTML=option('auto',fallback,'auto')+items.map(i=>option(JSON.stringify(i),i.name+' · '+i.address)).join('');
      options.disabled=false;
      entry.ready=true;
      hint.textContent='';
    }catch(error){
      if(!controller.signal.aborted){
        hint.textContent=error.message;
        hint.className='form-hint text-danger';
      }
    }
    if(!controller.signal.aborted)setReady();
  }
  for(const side of ['in','out']){
    form.elements[side+'Node'].addEventListener('change',()=>void load(side));
    void load(side);
  }
  $('dialog').addEventListener('hidden.bs.modal',()=>{for(const s of states.values())s.controller.abort();},{once:true});
  return true;
}

function newForward() {
  const fixed=targetId, options=availableOptions(state.self);
  if(!options||fixed&&!node(fixed))return;
  const entryOptions=fixed?option(fixed,nodeName(fixed),fixed):options;
  const portAttrs='type="number" min="1" max="65535" required';
  const entry='<fieldset><legend>Точка входа</legend>'+label('Узел входа',select('inNode',entryOptions,fixed?'disabled':''))+
    label('Интерфейс и IPv4',select('inInterface','','disabled'),'mt-2')+
    '<div class="form-hint" id="in-interface-hint"></div>'+label('Входной TCP-порт',input('inPort','8080',portAttrs),'mt-2')+'</fieldset>';
  const exit='<fieldset><legend>Точка выхода</legend>'+label('Узел выхода',select('outNode',options))+
    label('Интерфейс',select('outInterface','','disabled'),'mt-2')+
    '<div class="form-hint" id="out-interface-hint"></div>'+label('IPv4 назначения',input('destination','127.0.0.1','required'),'mt-2')+
    label('TCP-порт назначения',input('destinationPort','80',portAttrs),'mt-2')+'</fieldset>';
  showModal('Создать TCP-проброс','<div class="row g-3"><div class="col-sm-6">'+entry+'</div><div class="col-sm-6">'+exit+'</div></div>',
    {wide:true,action:'Создать',attach:startForwardForm,onSave:async values=>{
      const incoming=values.get('inInterface'),outgoing=values.get('outInterface');
      if(!incoming||!outgoing)throw new Error('Дождитесь списка интерфейсов.');
      const a=incoming==='auto'?{address:'0.0.0.0'}:JSON.parse(incoming),b=outgoing==='auto'?{}:JSON.parse(outgoing);
      const body={inNode:fixed??values.get('inNode'),inPort:Number(values.get('inPort')),inAddress:a.address,inInterface:a.name,
        outNode:values.get('outNode'),outAddress:b.address,outInterface:b.name,destination:values.get('destination').trim(),
        destinationPort:Number(values.get('destinationPort'))};
      const result=await request('/api/forwards',{method:'POST',body});
      const rules=[...state.rules.filter(r=>r.id!==result.id),result];
      applyState({...state,rules});
      showToast('TCP-проброс создан.');
      void refreshState();
    }});
}

function removeForward(id) {
  const rule=state.rules.find(r=>r.id===id);
  if(!rule)return;
  confirm('Удалить проброс?',nodeName(rule.in)+', входной порт '+rule.inPort+'.',async ()=>{
    await request('/api/forwards/'+encodeURIComponent(id),{method:'DELETE'});
    applyState({...state,rules:state.rules.filter(r=>r.id!==id)});
    showToast('Проброс удалён.');
    void refreshState();
  });
}

function renameNode(id) {
  const n=node(id);
  if(!n)return;
  showModal('Переименовать узел',label('Новое имя',input('name',n.name,'maxlength="64" required')),{onSave:async values=>{
    const name=values.get('name').trim();
    if(!name)throw new Error('Укажите имя узла.');
    const result=await request(nodePath('api/nodes',id)+'/name',{method:'PUT',body:{name}});
    applyState({...state,nodes:state.nodes.map(item=>item.id===id?{...item,name:result.name}:item)});
    showToast('Имя сохранено.');
  }});
}

function nodeLocation(id) {
  const n=node(id);
  if(!n)return;
  const coordinate=(name,value,min,max)=>input(name,value??'','type="number" min="'+min+'" max="'+max+'" step="any" required');
  const fields='<div class="row g-3"><div class="col-sm-6">'+label('Широта',coordinate('latitude',n.location?.latitude,-90,90))+
    '</div><div class="col-sm-6">'+label('Долгота',coordinate('longitude',n.location?.longitude,-180,180))+
    '</div></div><button type="submit" name="auto" value="1" class="btn btn-link p-0 mt-3" formnovalidate>Определять по IP</button>';
  showModal('Геолокация узла',fields,{onSave:async values=>{
    const body=values.has('auto')?{automatic:true}:{latitude:Number(values.get('latitude')),longitude:Number(values.get('longitude'))};
    const result=await request(nodePath('api/nodes',id)+'/location',{method:'PUT',body});
    applyState({...state,nodes:state.nodes.map(item=>item.id===id?{...item,location:result.location}:item)});
    showToast('Геолокация сохранена.');
    void refreshState();
  }});
}

function action(name,id) {
  if(name==='select-target'){selectTarget(id);return;}
  if(active==='storage'){void storageView.action?.(name,id);return;}
  const group=selectedGroup();
  switch(name){
    case 'fit':globe?.fit();break;
    case 'zoom-in':globe?.zoom(true);break;
    case 'zoom-out':globe?.zoom(false);break;
    case 'layers':
      if(globe)showModal('Слои карты','',{action:'Применить',
        attach(form){form.querySelector('#modal-body').prepend(globe.settingsForm());},
        onSave:values=>globe?.applySettings(values)});
      break;
    case 'rename':renameNode(id);break;
    case 'location':nodeLocation(id);break;
    case 'add-hop':if($('new-hop')?.value){routeState.hops.push($('new-hop').value);updateRoutes();}break;
    case 'drop-hop':routeState.hops=routeState.hops.filter(hop=>hop!==id);updateRoutes();break;
    case 'show-route':
      if(findRoute()){routeState.highlighted=true;navigate(nodePath('map',routeState.to));}
      break;
    case 'new-rule':if(targetId&&!proxyGroupView()&&proxyData?.status)newRule(id);break;
    case 'new-group':if(!targetId)newGroup();break;
    case 'select-group':groupId=id;updateProxy();break;
    case 'remove-group':
      if(!targetId&&group)confirm('Удалить группу?',group.name+' и её назначения будут удалены.',
        ()=>changeProxy(proxyUrl('/groups',{group:group.name}),'DELETE',undefined,'Группа удалена.'));
      break;
    case 'add-addresses':
      if(!targetId&&group)showModal('Добавить адреса',label('Домены, IP и подсети',
        '<textarea class="form-control" name="addresses" rows="3" placeholder="example.org, *.example.net, 203.0.113.0/24" required></textarea>'),
        {action:'Добавить',onSave:values=>changeProxy(proxyUrl('/groups/addresses',{group:group.name}),
          'POST',{address:values.get('addresses')},'Адреса добавлены.')});
      break;
    case 'remove-address':
      if(!targetId&&group){
        const address=group.addresses[Number(id)];
        if(address)confirm('Удалить адрес?',address+' будет удалён из группы «'+group.name+'».',
          ()=>changeProxy(proxyUrl('/groups/addresses',{group:group.name,address}),'DELETE',undefined,'Адрес удалён.'));
      }
      break;
    case 'assign-group':if(group)assignGroup(group);break;
    case 'priority-up':
    case 'priority-down':
    case 'remove-exit':proxyExitAction(name,id);break;
    case 'new-forward':newForward();break;
    case 'remove-forward':removeForward(id);break;
  }
}

function updateSidebar() {
  const onGlobe=active==='map', collapsed=onGlobe?globeCollapsed:regularCollapsed, app=document.querySelector('.app');
  app.classList.toggle('globe-page',onGlobe);
  app.classList.toggle('sidebar-collapsed',collapsed);
  const control=$('collapse-menu'), text=collapsed?'Развернуть меню':'Свернуть меню';
  control.setAttribute('aria-expanded',String(!collapsed));
  control.setAttribute('aria-label',text);
  control.title=text;
  control.innerHTML=icon(collapsed?'expand':'collapse')+'<span class="collapse-label">'+text+'</span>';
  globe?.resize();
}

function closeMobileMenu() {
  $('sidebar').classList.remove('open');
  $('mobile-menu').setAttribute('aria-expanded','false');
}

const nodePages=new Set(['overview','proxy','forwards','storage','pki']);

function activePath(pathname) {
  let parts;
  try{parts=pathname.split('/').filter(Boolean).map(decodeURIComponent);}
  catch{return null;}
  const [root='',argument='',section='',...scopedDetail]=parts;
  if(root==='node'){
    if(!/^[a-f0-9]{16}$/i.test(argument)||!nodePages.has(section))return null;
    if(section==='pki'&&scopedDetail.length&&(scopedDetail.length!==1||scopedDetail[0]!=='history'))return null;
    return {page:section,target:argument.toLowerCase(),detail:scopedDetail};
  }
  const page=Object.keys(sections).find(key=>pathGet(key)==='/'+root);
  if(page==='pki'&&parts.length>1&&(parts.length!==2||argument!=='history'))return null;
  return page?{page,target:null,detail:parts.slice(1)}:null;
}

function renderTargetPicker() {
  const currentName=targetId?nodeName(targetId):'Кластер';
  const item=(n,level=0)=>{
    const selected=n?n.id===targetId:!targetId, name=n?.name??'Кластер', parent=node(n?.parent);
    const hasStatus=n&&!reachable(n);
    const accessibleName=name+(parent?' — дочерний узел '+parent.name:'')+(hasStatus?' — нет свежих данных':'');
    return '<button type="button" class="dropdown-item'+(level?' target-child':'')+'" data-do="select-target" data-id="'+esc(n?.id??'')+
      '" aria-label="'+esc(accessibleName)+'"'+(selected?' aria-current="true"':'')+
      (level?' style="padding-inline-start:'+(9+Math.min(level,4)*16)+'px"':'')+'>'+icon(n?(level?'chevron':'server'):'network')+
      '<span class="skip-wrap">'+esc(name)+'</span>'+
      (selected?icon('check'):hasStatus?'<i class="status-dot warn" aria-hidden="true"></i>':'')+'</button>';
  };
  const toggle=$('target-toggle');
  toggle.setAttribute('aria-label','Цель управления — '+currentName);
  toggle.title=currentName;
  patch('target-toggle',(targetId?icon('server'):icon('network'))+'<span class="target-name">'+esc(currentName)+'</span>');
  patch('target-menu',item(null)+'<div class="dropdown-divider"></div><div class="dropdown-header">Узлы</div>'+
    '<div class="target-node-list">'+orderedNodes().map(({n,branch})=>item(n,branch.length)).join('')+
    (state.nodes.length?'':'<div class="text-secondary px-2 py-1">'+esc(loaded?'Узлов пока нет.':'Загрузка узлов…')+'</div>')+'</div>');
}

function updateTargetContext() {
  renderTargetPicker();
  patch('breadcrumb','<span class="crumb-prefix">'+esc(targetId?nodeName(targetId):'Кластер')+
    '</span><span class="crumb-divider" aria-hidden="true">/</span>'+esc(pageTitle(active)));
}

const pkiClock = new Intl.DateTimeFormat('ru-RU',{dateStyle:'short',timeStyle:'short'});
const pkiStatuses = new Map(Object.entries({
  active:['Действует','green'],valid:['Действует','green'], expiring:['Истекает','orange'],
  expired:['Истёк','secondary'],revoked:['Отозван','red'],pending:['Ожидает','orange']
}));
const pkiActions = new Map(Object.entries({issued:'Выпуск',renewed:'Продление',reissued:'Перевыпуск',revoked:'Отзыв',applied:'Применение',
  'root-issued':'Выпуск корневого сертификата','root-trusted':'Установка доверенного корня','root-rotating':'Плановая смена корня',
  'root-compromised':'Экстренная смена корня','root-retired':'Снятие доверия к прежнему корню',
  'issuer-revoked':'Отзыв выпускающего ЦС','issuer-replaced':'Замена выпускающего ЦС',error:'Ошибка',failed:'Ошибка',waiting:'Ожидание'}));
const pkiResults = new Map(Object.entries({ok:'Успешно',ready:'Готово',success:'Успешно',failed:'Ошибка',pending:'Ожидает','key-compromise':'Компрометация ключа'}));
const pkiPurpose = entry => entry.purpose||(entry.profile==='acp'?'HTTPS для ACP':entry.profile==='ftps'?'TLS для FTPS':entry.profile)||'—';
const pkiSerial = (label,serial) => serial?'<div class="text-secondary text-break"><small>'+label+' <code>'+esc(serial)+'</code></small></div>':'';

function pkiDate(value) {
  if(value===null||value===undefined||value==='')return '—';
  const date=new Date(value);
  return Number.isFinite(date.getTime())?'<time datetime="'+date.toISOString()+'">'+esc(pkiClock.format(date))+'</time>':'—';
}

function pkiPage() {
  const journal=subpage==='history';
  const tab=(name,path,current)=>'<a class="nav-link'+(current?' active':'')+'" href="'+esc(path)+'"'+
    (current?' aria-current="page"':'')+'>'+name+'</a>';
  return header()+'<div id="pki-warning"></div><nav class="nav nav-pills compact-tabs mb-3" aria-label="Центр сертификации">'+
    tab('Сертификаты',scopePath('pki'),!journal)+tab('Журнал',scopePath('pki','history'),journal)+'</nav><div id="pki-records"></div>';
}

function updatePki() {
  const warning=pkiData?.backupPath?'<div class="alert alert-warning" role="alert"><h2 class="alert-title">Сохраните резервную копию корневого ключа</h2>'+
    '<div>Файл находится на главном координаторе <strong>'+esc(nodeName(pkiData.coordinator))+'</strong>. Скопируйте его через административный доступ к узлу.</div>'+
    '<code class="d-block mt-2 text-break">'+esc(pkiData.backupPath)+'</code></div>':'';
  const rotation=pkiData?.rotation?.phase==='distributing'?'<div class="alert alert-info" role="status">Кластер переносит службы на новый корневой сертификат.</div>':'';
  patch('pki-warning',warning+rotation);
  const problem=pkiIssue||pkiData?.error;
  const issue=problem?'<div class="alert alert-danger" role="alert">'+esc(problem)+'</div>':'';
  if(!pkiData){patch('pki-records',issue||viewportEmpty('Загрузка центра сертификации…'));return;}
  const journal=subpage==='history';
  const records=journal?pkiData.journal:pkiData.certificates;
  const rows=Array.isArray(records)?records.map(entry=>{
    if(journal)return '<li class="list-group-item pki-row"><div class="pki-id"><strong>'+esc(pkiActions.get(entry.action)??entry.action??'Событие')+'</strong>'+
      '<div class="text-secondary text-break">'+esc(nodeName(entry.node))+(entry.profile?' · '+esc(pkiPurpose(entry)):'')+'</div></div>'+
      '<div class="pki-event-result text-secondary text-break">'+esc(pkiResults.get(entry.result)??entry.result??'—')+
      pkiSerial('Предыдущий №',entry.previous)+pkiSerial('Сертификат №',entry.serial)+'</div>'+
      '<div class="text-secondary">'+pkiDate(entry.at)+'</div></li>';
    const [status,tone]=pkiStatuses.get(entry.status)??[entry.status??'—','secondary'];
    const dates=[['Выдан',entry.issued],['Действует с',entry.notBefore],['Действует до',entry.notAfter]];
    return '<li class="list-group-item pki-row"><div class="pki-id"><strong class="text-break">'+esc(nodeName(entry.node))+'</strong>'+
      '<div class="text-secondary text-break">'+esc(pkiPurpose(entry))+'</div>'+pkiSerial('Сертификат №',entry.serial)+'</div><dl class="pki-dates">'+
      dates.map(([name,date])=>'<div><dt>'+name+'</dt><dd>'+pkiDate(date)+'</dd></div>').join('')+'</dl>'+
      '<div class="pki-cert-state">'+badge(status,tone)+(typeof entry.applied==='boolean'?badge(entry.applied?'Применён':'Не применён',entry.applied?'green':'secondary'):'')+'</div></li>';
  }).join(''):'';
  const empty=journal?'В журнале пока нет событий.':'Сертификаты пока не выпущены.';
  patch('pki-records',issue+(rows?'<section class="card">'+cardHead(journal?'Журнал сертификатов':'Выпущенные сертификаты')+
    '<ul class="list-group list-group-flush">'+rows+'</ul></section>':viewportEmpty(empty)));
}

async function refreshPki() {
  if(active!=='pki'||pkiRequest||!pkiAvailable(targetId))return;
  const controller=new AbortController();
  pkiRequest=controller;
  try{
    const query=targetId?'?target='+encodeURIComponent(targetId):'';
    const data=await request('/api/pki'+query,{signal:controller.signal});
    if(pkiRequest===controller){pkiData=data;pkiIssue='';}
  }catch(error){
    if(pkiRequest===controller)pkiIssue=error.message;
  }finally{
    if(pkiRequest===controller){pkiRequest=null;updatePki();}
  }
}

function selectTarget(id) {
  const selected=id||null;
  if(selected&&!node(selected))return;
  tabler.Dropdown.getOrCreateInstance($('target-toggle')).hide();
  if(selected===targetId){
    $('target-toggle').focus();
    return;
  }
  if(active==='proxy'){
    navigate(scopedPath(selected,'proxy',!selected||!targetId||subpage==='groups'?'groups':'rules'));
    return;
  }
  if(active==='storage'){
    navigate(targetId&&selected&&subpage==='blocks'?scopedPath(selected,'storage','blocks'):scopedPath(selected,'storage'));
    return;
  }
  if(active==='pki'&&pkiAvailable(selected)){
    navigate(subpage==='history'?scopedPath(selected,'pki','history'):scopedPath(selected,'pki'));
    return;
  }
  navigate(scopedPath(selected,active==='forwards'?'forwards':'overview'));
}

function navigate(path) {
  if(location.pathname===path)return;
  if($('dialog').classList.contains('show'))modal.hide();
  history.pushState(null,'',path);
  renderPage(true);
}

function updateVisiblePage() {
  if(active==='overview'){
    if(targetId)updateNodeDetails();
    else updateOverview();
  }
  if(active==='nodes'){fillNodes();updateNodeDetails();}
  if(active==='routes')updateRoutes();
  if(active==='map')updateGlobe();
  if(active==='settings')updateClusterSettings();
  if(active==='proxy')updateProxy();
  if(active==='forwards')updateForwards();
  if(active==='storage')storageView.onState?.();
  if(active==='pki')updatePki();
}

function updateNavigation() {
  const network=targetId?'':'<div class="nav-section">Сеть</div>'+navItem('nodes')+navItem('routes')+navItem('map')+navItem('settings');
  patch('navigation',navItem('overview')+network+'<div class="nav-section">Данные</div>'+navItem('storage')+
    '<div class="nav-section">Доступ</div>'+navItem('proxy')+navItem('forwards')+(pkiAvailable(targetId)?navItem('pki'):''));
}

function renderPage(focus=false) {
  let route=activePath(location.pathname)??{page:'overview',target:null,detail:[]};
  if(loaded&&route.page==='pki'&&!pkiAvailable(route.target)){
    history.replaceState(null,'',scopedPath(route.target,'overview'));
    route={page:'overview',target:route.target,detail:[]};
  }
  const {page,target,detail}=route, previous=active;
  const [selected='']=detail;
  if(previous==='storage')storageView.dispose?.();
  if(previous==='pki'&&(page!=='pki'||target!==targetId)){
    pkiRequest?.abort();
    pkiRequest=null;
    pkiData=null;
    pkiIssue='';
  }
  if(page!=='map'&&globe){globe.dispose();globe=null;}
  if(page==='map'&&previous!=='map')globeCollapsed=true;
  if(page==='map')selectedMap=selected||null;
  if(page==='routes'&&selected)routeState.to=selected;
  const keepGlobe=page==='map'&&previous==='map'&&globe;
  active=page;
  targetId=target;
  subpage=selected;
  if(detailNodeId()!==metricsNode){
    metricsRequest?.abort();
    metricsRequest=null;
    metrics=null;
    metricsNode=null;
  }
  syncProxyView();
  document.title=pageTitle(active)+(target?' · '+nodeName(target):'')+' · PNT';
  updateNavigation();
  $('sidebar').querySelector('.brand').href=scopePath('overview');
  updateTargetContext();
  closeMobileMenu();
  updateSidebar();
  if(!keepGlobe){
    mapObserver?.disconnect();
    clearNodeLocationMap();
    const pages={overview:target?nodeOverviewPage:overviewPage,nodes:nodesPage,routes:routesPage,map:globePage,proxy:proxyPage,
      forwards:forwardsPage,settings:clusterSettingsPage,storage:()=>storageView.render({target,detail}),pki:pkiPage};
    $('main').innerHTML=pages[active]();
    if(active==='map'){
      const host=$('globe-scene');
      globe=mountGlobe(host,$('globe-loading'),selectGlobeNode,showContext);
      mapObserver=new ResizeObserver(()=>globe?.resize());
      mapObserver.observe(host);
    }
    if(active==='overview'&&!target){
      mapObserver=new ResizeObserver(drawTopology);
      mapObserver.observe($('topology'));
      loadTopology();
    }
  }
  updateVisiblePage();
  if(active==='storage')void storageView.refresh?.();
  void refreshPki();
  void refreshMetrics();
  void refreshProxy();
  if(focus){
    const title=active==='nodes'?$('node-details-title'):null;
    if(title){
      title.focus({preventScroll:true});
      title.closest('section').scrollIntoView({block:'nearest'});
    }else{
      $('page-title')?.focus({preventScroll:true});
      window.scrollTo(0,0);
    }
  }
}

function reportConnection() {
  const marker=online?'ok':loaded?'warn':'';
  const status=online?'Связь с PNT':stateIssue||'Подключение…';
  $('connection-status').title=status;
  patch('connection-status','<i class="status-dot '+marker+'" aria-hidden="true"></i><span>'+esc(status)+'</span>');
}

function applyState(data, onlineNow=false) {
  if(onlineNow){
    receivedAt=Date.now();
    online=true;
    loaded=true;
    stateIssue='';
  }
  state=data;
  nodeById=new Map(state.nodes.map(n=>[n.id,n]));
  syncRoute();
  if(onlineNow)updateTrafficHistory();
  const self=node(state.self);
  if(self){
    $('local-node').title=self.name+' — локальный узел';
    patch('local-node','<span class="avatar avatar-sm">'+esc(Array.from(self.name)[0]?.toUpperCase()??'?')+'</span><div><strong>'+
      esc(self.name)+'</strong><small>Локальный узел</small></div>');
  }
  reportConnection();
  if(active==='pki'&&!pkiAvailable(targetId)){
    renderPage();
    return;
  }
  updateNavigation();
  updateTargetContext();
  if(targetId)document.title=pageTitle(active)+' · '+nodeName(targetId)+' · PNT';
  updateVisiblePage();
  if(detailNodeId()&&metricsNode!==detailNodeId())void refreshMetrics();
  if(active==='pki'&&!pkiData&&!pkiIssue)void refreshPki();
}

async function refreshState() {
  try{applyState(await request('/api/state'),true);}
  catch(error){
    online=false;
    stateIssue=error.message;
    reportConnection();
    updateVisiblePage();
  }
}

document.querySelectorAll('[data-icon]').forEach(el=>{el.innerHTML=icon(el.dataset.icon);});
document.addEventListener('click',event=>{
  const $link=event.target.closest('a[href]');
  if(!$('globe-context')?.contains(event.target))hideContext();
  const key=event.target.closest('button[data-do]');
  if(key){
    if(!key.disabled)action(key.dataset.do,key.dataset.id);
    hideContext();
    return;
  }
  if(event.target.closest('#collapse-menu')){
    if(active==='map')globeCollapsed=!globeCollapsed;
    else regularCollapsed=!regularCollapsed;
    updateSidebar();
  }
  if(event.target.closest('#mobile-menu')){
    const open=$('sidebar').classList.toggle('open');
    $('mobile-menu').setAttribute('aria-expanded',String(open));
  }
  if(event.target.closest('#mobile-backdrop'))closeMobileMenu();
  if(!$link||event.defaultPrevented||event.button||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey||$link.target||$link.download)return;
  const target=new URL($link.href,location.href);
  if(target.origin!==location.origin||!activePath(target.pathname))return;
  event.preventDefault();
  if($link.dataset.group){
    groupId=proxyData?.groups.find(g=>g.name===$link.dataset.group)?.id??groupId;
    if(target.pathname===location.pathname)updateProxy();
  }
  navigate(target.pathname);
});
document.addEventListener('input',event=>{
  if(active==='storage')storageView.input?.(event.target);
  if(event.target.id==='node-query'){nodeQuery=event.target.value;fillNodes();}
});
document.addEventListener('change',event=>{
  if(active==='storage')storageView.change?.(event.target);
  const {id,value,checked}=event.target;
  if(id==='route-from'||id==='route-to'){
    routeState[id==='route-from'?'from':'to']=value;
    routeState.hops=routeState.hops.filter(hop=>hop!==value);
    updateRoutes();
  }
  if(id==='graph-link'){routeState.channel=value;updateRoutes();}
  if(id==='globe-node'&&value)selectGlobeNode(value);
  if(id==='proxy-enabled'&&targetId)void changeProxy(proxyTargetUrl('/enabled'),'PUT',{enabled:checked},
    checked?'Проксирование включено.':'Проксирование выключено.').catch(error=>showToast(error.message,true));
});
document.addEventListener('keydown',event=>{
  if(event.key!=='Escape')return;
  if($('sidebar').classList.contains('open')){closeMobileMenu();$('mobile-menu').focus();}
  hideContext();
});
window.addEventListener('popstate',()=>{
  if($('dialog').classList.contains('show'))modal.hide();
  renderPage(true);
});
window.addEventListener('resize',()=>{
  if(detailNodeId())updateMonitor();
  if(active==='routes')updateRoutes();
});
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden){void refreshMetrics();void refreshProxy();void refreshPki();}
});
renderPage();
void refreshState();
const events=new EventSource('/api/events');
events.onmessage=event=>{
  try{applyState(JSON.parse(event.data),true);}
  catch(error){console.error('PNT state:',error);}
};
events.onerror=()=>{
  online=false;
  stateIssue='Соединение прервано · переподключение…';
  reportConnection();
};
window.setInterval(()=>{
  if(document.hidden)return;
  void refreshMetrics();
  void refreshProxy();
  void refreshPki();
},5000);
