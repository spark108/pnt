const api = '/api/storage';
const policies = {
  capacity:['Ёмкость',1,1], balanced:['Баланс',1,2], protected:['Защита',1,3], strict:['Строгая',2,2]
};
const volumeModes = {
  'read-write':['Чтение и запись','green'], 'read-only':['Только чтение','blue'],
  draining:['Без новых блоков','orange'], offline:['Отключён','secondary'], error:['Ошибка','red']
};
const balanceModes = {
  'same-volume':'Предпочитать один том для файла',
  'most-free':'По свободному месту', priority:'По приоритету томов'
};
const units = ['Б','КиБ','МиБ','ГиБ','ТиБ','ПиБ'];
const number = new Intl.NumberFormat('ru-RU',{maximumFractionDigits:1});
const deletedTime = new Intl.DateTimeFormat('ru-RU',{dateStyle:'medium',timeStyle:'short'});
const bytes = value => {
  if(!Number.isFinite(value))return '—';
  const power=Math.min(units.length-1,Math.floor(Math.log(Math.max(1,value))/Math.log(1024)));
  return number.format(value/1024**power)+' '+units[power];
};
const sizeValue = value => Number.isSafeInteger(value) ? String(value) : '';
function readSize(value) {
  const text=String(value??'').trim();
  if(!text)return undefined;
  const match=/^(\d+(?:[.,]\d+)?)\s*(б|киб|миб|гиб|тиб|пиб|b|kib|mib|gib|tib|pib)?$/i.exec(text);
  const power=match?['б b','киб kib','миб mib','гиб gib','тиб tib','пиб pib'].findIndex(
    names=>names.split(' ').includes((match[2]??'б').toLowerCase())):0;
  const result=match?Number(match[1].replace(',','.'))*1024**power:NaN;
  if(!Number.isSafeInteger(result))throw new Error('Укажите целое число байт или размер с единицей, например 50 ГиБ.');
  return result;
}

export function createStoragePage(ui) {
  const {patch,request,header,cardHead,button,iconButton,link,icon,badge,label,select,option,input,esc,
    viewportEmpty,showModal,showToast,navigate,scopePath,nodeName,getState}=ui;
  const segment = encodeURIComponent;
  const areaPath = id=>api+'/areas/'+segment(id);
  const nodePath = id=>api+'/nodes/'+segment(id);
  const areaHref = id=>'/storage/area/'+segment(id);
  const row = (key,value)=>'<dt>'+esc(key)+'</dt><dd>'+value+'</dd>';
  const stats = rows=>'<dl class="detail-dl storage-values">'+rows+'</dl>';
  let view=null;
  let read=null;

  function dispose(){
    read?.abort();
    read=null;
    view=null;
  }

  function render({target,detail=[]}){
    dispose();
    const clusterPage=detail[0]==='area'?(detail[2]==='trash'?'trash':'area'):'areas';
    view={target,detail,kind:target?(detail[0]==='blocks'?'blocks':'volumes'):clusterPage,
      areas:[],data:null,error:'',area:'',volume:detail[0]==='blocks'?detail[1]??'':'',cursors:['']};
    return header()+'<div id="storage-nav"></div><div id="storage-content" aria-live="polite">'+
      viewportEmpty('Загрузка хранилища…')+'</div>';
  }

  function controls(current){
    const {kind,target}=current;
    const refresh=button('Обновить','refresh','storage-refresh','','btn-outline-secondary');
    let actions=refresh;
    if(current.data){
      if(kind==='areas')actions+=button('Создать область','plus','storage-area-create');
      if(kind==='volumes')actions+=button('Добавить том','plus','storage-volume-create');
      if(kind==='blocks')actions+=button('Проверить блоки','check','storage-scrub','','btn-outline-secondary');
    }
    if(target){
      const tabs=[['volumes','Тома',scopePath('storage')],['blocks','Блоки',scopePath('storage','blocks')]];
      return '<div class="storage-header"><nav class="nav nav-pills compact-tabs" aria-label="Хранилище узла">'+
        tabs.map(([id,title,href])=>'<a class="nav-link'+(kind===id?' active':'')+'" href="'+esc(href)+'"'+
          (kind===id?' aria-current="page"':'')+'>'+title+'</a>').join('')+'</nav><div class="storage-actions">'+actions+'</div></div>';
    }
    const area=kind==='trash'?current.data?.area:kind==='area'?current.data:null;
    const title=area?'<h2 class="h2 mb-0">'+esc(area.name)+'</h2>':'';
    if(kind==='area')actions=link('/storage','К областям','layers')+
      (area&&area.name!=='system'?link(areaHref(area.id)+'/trash','Корзина','delete'):'')+refresh;
    if(kind==='trash')actions=link(areaHref(current.detail[1]),'К области','layers')+refresh;
    return '<div class="storage-header">'+title+'<div class="storage-actions ms-auto">'+actions+'</div></div>';
  }

  function areaMetrics(area){
    const saved=Math.max(0,area.logicalBytes-area.uniqueBytes);
    return stats(row('Логический размер',bytes(area.logicalBytes))+row('Уникальные блоки',esc(area.blocks))+
      row('Экономия от дедупликации',bytes(saved)+(area.logicalBytes?' · '+number.format(saved/area.logicalBytes*100)+' %':''))+
      row('Блоки ниже цели репликации',area.underReplicatedBlocks?badge(area.underReplicatedBlocks,'orange'):'0'));
  }

  function areaList(areas){
    return areas.length?'<div class="storage-grid">'+areas.map(area=>
      '<section class="card storage-card">'+cardHead(area.name,area.fixed?badge('Встроенная','secondary'):'')+
      '<div class="card-body">'+areaMetrics(area)+'</div><div class="card-footer justify-content-between">'+
      '<span class="text-secondary">'+esc(policies[area.policy]?.[0]??area.policy)+' · Цель по копиям '+esc(area.target)+'</span>'+
      link(areaHref(area.id),'Открыть','arrow','btn-sm btn-outline-secondary')+'</div></section>').join('')+'</div>':
      viewportEmpty('Областей пока нет.');
  }

  function areaDetails(area){
    const system=area.name==='system';
    const changePolicy=system?'':button('Изменить','edit','storage-policy','','btn-sm btn-outline-secondary');
    const remove=area.canRemove&&!area.fixed?button('Удалить область','delete','storage-area-remove','','btn-sm btn-outline-danger'):'';
    const memberActions=system?'':button('Добавить узел','plus','storage-member-add','','btn-sm btn-outline-secondary');
    const members=(area.members??[]).map(id=>'<li><a href="/node/'+segment(id)+'/storage">'+esc(nodeName(id))+'</a>'+
      (system?'':iconButton('delete','Отозвать доступ узла '+nodeName(id),'storage-member-remove',id))+'</li>').join('');
    return '<div class="split-layout"><div class="stack-cards"><section class="card storage-card">'+cardHead('Репликация',changePolicy)+
      '<div class="card-body">'+stats(row('Политика',esc(policies[area.policy]?.[0]??area.policy))+row('Минимум копий',esc(area.minimum))+
      row('Цель по копиям',esc(area.target))+(system?row('Запись','Только PNT'):''))+'</div>'+
      (remove?'<div class="card-footer">'+remove+'</div>':'')+'</section><section class="card">'+cardHead('Использование')+
      '<div class="card-body">'+areaMetrics(area)+'</div></section></div><section class="card storage-card">'+cardHead('Доступ узлов',memberActions)+
      (members?'<ul class="storage-rows">'+members+'</ul>':'<div class="card-body text-secondary">Нет назначений.</div>')+'</section></div>';
  }

  function trashList(current){
    const {page}=current.data;
    const rows=page.items.map(item=>'<li class="storage-trash-row"><div class="storage-trash-info">'+
      '<strong class="storage-path">'+esc(item.path)+'</strong><div class="text-secondary">'+
      (item.directory?'Папка':'Файл · '+bytes(item.size))+' · Удалено '+deletedTime.format(item.deletedAt)+
      ' · '+esc(nodeName(item.node))+'</div></div><div class="storage-actions">'+
      button('Восстановить','refresh','storage-trash-restore',item.id,'btn-sm btn-outline-secondary')+
      button('Удалить навсегда','delete','storage-trash-purge',item.id,'btn-sm btn-outline-danger')+'</div></li>').join('');
    const empty=page.items.length||current.cursors.length>1?
      button('Очистить корзину','delete','storage-trash-empty','','btn-sm btn-outline-danger'):'';
    return '<section class="card storage-card">'+cardHead('Корзина',empty)+
      (rows?'<ul class="storage-rows">'+rows+'</ul>':'<div class="card-body text-secondary">Корзина пуста.</div>')+
      paging(current)+'</section>';
  }

  function paging({cursors,data}){
    return cursors.length>1||data.page.next?'<div class="card-footer justify-content-between">'+
      button('Назад','chevron','storage-previous','','btn-sm btn-outline-secondary',cursors.length<2)+
      button('Далее','chevron','storage-next','','btn-sm btn-outline-secondary',!data.page.next)+'</div>':'';
  }

  function volumeList(data){
    const {volumes,capacity,free,freeAfterReserve,pressureDisabled,defaultVolumeError,poolReservePercent}=data;
    const options='<div class="card mb-3"><div class="card-body storage-section">'+
      '<div><h2 class="h3 mb-1">Место и размещение</h2><div class="text-secondary">Свободно '+bytes(free)+
      ' из '+bytes(capacity)+(freeAfterReserve==null?'':' · После резерва '+bytes(freeAfterReserve))+
      '</div><div class="text-secondary">Резерв узла '+esc(poolReservePercent)+' % · '+esc(balanceModes[data.balance]??data.balance)+'</div></div>'+
      '<div class="storage-actions">'+button('Резерв узла','edit','storage-node-reserve','','btn-sm btn-outline-secondary')+
      button('Балансировка','layers','storage-balance','','btn-sm btn-outline-secondary')+'</div></div></div>';
    const alerts=(pressureDisabled?'<div class="alert alert-warning">Недостаточно свободного места. Размещение новых блоков ограничено.</div>':'')+
      (defaultVolumeError?'<div class="alert alert-warning">'+esc(defaultVolumeError)+'</div>':'');
    return options+alerts+(volumes.length?'<div class="storage-grid">'+volumes.map(volume=>{
      const state=volumeModes[volume.state]??['Недоступен','secondary'];
      const message=volume.remaining!=null?'Ожидают переноса · '+volume.remaining:
        volume.state==='offline'&&volume.default?'Том продолжает обслуживать область system.':'';
      return '<section class="card storage-card">'+cardHead(volume.default?'Том по умолчанию':'Том данных',badge(...state))+
        '<div class="card-body"><div class="mono storage-path mb-3">'+esc(volume.path)+'</div>'+
        stats(row('Занято блоками',bytes(volume.used))+row('Можно записать',bytes(volume.writable))+
          row('Квота',Number.isSafeInteger(volume.limit)?bytes(volume.limit):'Без ограничения')+
          row('Резерв тома',bytes(volume.reserve))+row('Резерв для system',bytes(volume.systemReserve))+row('Приоритет тома',esc(volume.priority)))+
        (message?'<div class="text-secondary mt-2">'+esc(message)+'</div>':'')+(volume.error?'<div class="text-warning mt-2">'+esc(volume.error)+'</div>':'')+'</div>'+
        '<div class="card-footer">'+link(scopePath('storage','blocks',volume.id),'Блоки','layers','btn-sm btn-outline-secondary')+
        button('Настроить','edit','storage-volume-edit',volume.id,'btn-sm btn-outline-secondary')+
        (volume.mode!=='offline'?button(volume.mode==='draining'?'Продолжить перенос':'Отключить','arrow',
          'storage-volume-offline',volume.id,'btn-sm btn-outline-secondary'):'')+
        (!volume.default&&volume.state==='offline'&&volume.blockCount===0?
          iconButton('delete','Убрать отключённый том','storage-volume-remove',volume.id):'')+'</div></section>';
    }).join('')+'</div>':viewportEmpty('На узле нет зарегистрированных томов.'));
  }

  function blockList(current){
    const {data,area,volume,areas}=current;
    const local=data.volumes;
    const list=data.page.items;
    const availableAreas=new Map([...areas.map(item=>[item.id,item.name]),...list.map(item=>[item.area,item.areaName])]);
    const areaOptions=option('','Все области',area)+[...availableAreas].map(([id,name])=>option(id,name,id===area?id:'')).join('');
    const volumeOptions=option('','Все тома',volume)+local.map(item=>option(item.id,item.path,item.id===volume?item.id:'')).join('');
    const rows=list.map(block=>{
      const paths=block.volumes.map(id=>local.find(item=>item.id===id)?.path??id);
      const copies=block.remoteNodes.length;
      const status=copies?badge('Копий на других узлах · '+copies):badge('Других копий не найдено','orange');
      return '<li><button type="button" class="storage-block" data-do="storage-block-open" data-id="'+esc(block.area+'/'+block.hash)+
        '" aria-label="Открыть блок '+esc(block.hash.slice(0,12))+'"><span><strong class="mono">'+esc(block.hash.slice(0,12))+
        '</strong><span class="node-meta d-block">'+esc(block.areaName)+' · '+bytes(block.size)+'</span></span>'+
        '<span class="mono storage-path storage-block-path">'+esc(paths.join(', '))+'</span>'+status+icon('chevron')+'</button></li>';
    }).join('');
    return '<section class="card storage-card">'+cardHead('Локальные блоки')+'<div class="card-body storage-filters">'+
      label('Область',select('storage-area-filter',areaOptions))+label('Том',select('storage-volume-filter',volumeOptions))+'</div>'+
      (rows?'<ul class="storage-rows">'+rows+'</ul>':'<div class="card-body text-secondary">Подходящих блоков нет.</div>')+
      paging(current)+'</section>';
  }

  function paint(current) {
    if(view!==current)return;
    patch('storage-nav',controls(current));
    if(current.error){patch('storage-content',viewportEmpty(current.error));return;}
    if(!current.data)return;
    const pages={areas:()=>areaList(current.data),area:()=>areaDetails(current.data),trash:()=>trashList(current),
      volumes:()=>volumeList(current.data),blocks:()=>blockList(current)};
    patch('storage-content',pages[current.kind]());
  }

  async function refresh(){
    const current=view;
    if(!current)return;
    read?.abort();
    const controller=new AbortController();
    read=controller;
    const get=path=>request(path,{signal:controller.signal});
    const base=nodePath(current.target);
    try{
      let result;
      if(current.kind==='areas')result=await get(api+'/areas');
      if(current.kind==='area')result=await get(areaPath(current.detail[1]));
      if(current.kind==='trash'){
        const path=areaPath(current.detail[1]), query=new URLSearchParams();
        if(current.cursors.at(-1))query.set('after',current.cursors.at(-1));
        const [area,page]=await Promise.all([get(path),get(path+'/trash?'+query)]);
        result={area,page};
      }
      if(current.kind==='volumes')result=await get(base+'/volumes');
      if(current.kind==='blocks'){
        const query=new URLSearchParams({limit:'24'});
        if(current.area)query.set('area',current.area);
        if(current.volume)query.set('volume',current.volume);
        if(current.cursors.at(-1))query.set('after',current.cursors.at(-1));
        const [volumes,page,areas]=await Promise.all([get(base+'/volumes'),get(base+'/blocks?'+query),
          get(api+'/areas').catch(()=>current.areas)]);
        result={volumes:volumes.volumes,page};
        current.areas=areas;
      }
      if(view!==current||controller.signal.aborted)return;
      current.data=result;
      current.error='';
    }catch(error){
      if(view!==current||controller.signal.aborted)return;
      current.data=null;
      current.error=error.message;
    }finally{
      if(read===controller)read=null;
    }
    paint(current);
  }

  async function save(current,path,method,body,message,next){
    const result=await request(path,{method,body});
    if(view===current){
      if(current.kind==='trash')current.cursors=[''];
      if(next)navigate(next(result));
      else await refresh();
    }
    showToast(message);
    return result;
  }

  function trashEditor(current,kind,id){
    const {area,page}=current.data;
    const path=areaPath(area.id)+'/trash';
    if(kind==='storage-trash-empty'){
      showModal('Очистить корзину?', '<p class="mb-0">Все записи корзины области '+esc(area.name)+
        ' будут удалены без возможности восстановления из корзины.</p>',
      {action:'Очистить',danger:true,onSave:()=>save(current,path,'DELETE',undefined,'Корзина очищена.')});
      return;
    }
    const item=page.items.find(item=>item.id===id);
    if(!item)return;
    const target=path+'/'+segment(id);
    if(kind==='storage-trash-purge'){
      showModal('Удалить навсегда?', '<p class="storage-path mb-2">'+esc(item.path)+
        '</p><p class="mb-0">Восстановить запись из корзины будет невозможно.</p>',
      {action:'Удалить навсегда',danger:true,onSave:()=>save(current,target,'DELETE',undefined,'Запись удалена из корзины.')});
      return;
    }
    showModal('Восстановить из корзины',
      label('Путь восстановления',input('storage-restore-path',item.path,'maxlength="4096"'))+
      '<div class="form-hint">Измените путь, если нужно восстановить запись в другое место той же области.</div>',
      {action:'Восстановить',onSave:fields=>{
        const path=fields.get('storage-restore-path');
        return save(current,target+'/restore','POST',{path:path&&path!==item.path?path:null},'Запись восстановлена.');
      }});
  }

  function areaEditor(current,area){
    const policy=area?.policy??'balanced';
    const choices=Object.entries(policies).map(([id,[name]])=>option(id,name,policy)).join('');
    const counts='<div class="row g-2 mt-1"><div class="col">'+label('Минимум копий',input('storage-minimum',
      area?.minimum??policies[policy][1],'type="number" min="1" required'))+'</div><div class="col">'+
      label('Цель по копиям',input('storage-target',area?.target??policies[policy][2],'type="number" min="1" required'))+'</div></div>';
    const name=area?'':label('Имя области',input('storage-name','','required maxlength="64"'))+'<div class="mt-3"></div>';
    showModal(area?'Политика области '+area.name:'Создать область',name+label('Политика',select('storage-policy',choices))+counts,{
      action:area?'Сохранить':'Создать',attach:form=>{
        form.elements['storage-policy'].onchange=event=>{
          const [,minimum,target]=policies[event.target.value];
          form.elements['storage-minimum'].value=minimum;
          form.elements['storage-target'].value=target;
        };
      },onSave:fields=>{
        const body={policy:fields.get('storage-policy'),minimum:Number(fields.get('storage-minimum')),target:Number(fields.get('storage-target'))};
        if(body.minimum>body.target||body.policy==='strict'&&body.minimum!==body.target)
          throw new Error('Для строгой политики минимум и цель совпадают. Для других политик цель должна быть не ниже минимума.');
        return area?save(current,areaPath(area.id)+'/policy','PATCH',body,'Политика сохранена.'):
          save(current,api+'/areas','POST',{...body,name:fields.get('storage-name').trim()},'Область создана.',
            result=>result?.id?areaHref(result.id):'/storage');
      }
    });
  }

  function volumeEditor(current,volume){
    const settings=label('Квота',input('storage-limit',sizeValue(volume?.limit),'placeholder="Без ограничения"'))+
      label('Резерв тома',input('storage-reserve',sizeValue(volume?.reserve),'placeholder="0"'),'mt-2')+
      label('Резерв для system',input('storage-system-reserve',sizeValue(volume?.systemReserve),'placeholder="0"'),'mt-2')+
      label('Приоритет тома',input('storage-priority',volume?.priority??0,'type="number" required'),'mt-2')+
      '<div class="form-hint">Для размеров можно указать байты или значение вроде 50 ГиБ.</div>';
    const path=volume?'<div class="mono storage-path mb-3">'+esc(volume.path)+'</div>':
      label('Абсолютный путь к пустому каталогу',input('storage-path','','required'),'mb-3');
    const editableMode=volume?.mode==='read-write'||volume?.mode==='read-only';
    const modes=volume?option('','Сохранить текущий режим',editableMode?volume.mode:'')+
      ['read-write','read-only'].map(id=>option(id,volumeModes[id][0],volume.mode)).join(''):'';
    showModal(volume?'Настройки тома':'Добавить том',path+settings+
      (volume?label('Режим',select('storage-mode',modes),'mt-3'):''),
    {
      action:volume?'Сохранить':'Добавить',onSave:fields=>{
        const mode=fields.get('storage-mode')??undefined;
        const body={limit:readSize(fields.get('storage-limit'))??0,reserve:readSize(fields.get('storage-reserve'))??0,
          systemReserve:readSize(fields.get('storage-system-reserve'))??0,priority:Number(fields.get('storage-priority'))};
        if(!volume)body.path=fields.get('storage-path').trim();
        if(mode&&mode!==volume?.mode)body.mode=mode;
        return save(current,nodePath(current.target)+'/volumes'+(volume?'/'+segment(volume.id):''),volume?'PATCH':'POST',body,
          volume?'Настройки тома сохранены.':'Том добавлен.');
      }
    });
  }

  async function blockDetails(current,id){
    const [area,hash]=id.split('/');
    const volumes=current.data.volumes;
    const result=await request(nodePath(current.target)+'/blocks/'+segment(area)+'/'+segment(hash));
    if(view!==current)return;
    const copies=result.volumes.map(volume=>'<li><div><strong>'+esc(nodeName(current.target))+'</strong><div class="mono storage-path">'+
      esc(volumes.find(item=>item.id===volume)?.path??volume)+'</div></div>'+badge('На этом узле')+'</li>').join('')+
      result.remoteNodes.map(host=>'<li><span>'+esc(nodeName(host))+'</span>'+badge('Известная копия','secondary')+'</li>').join('');
    const references=(result.files??[]).map(file=>'<li class="storage-path">'+esc(file.path)+(file.priority?' · '+esc(file.priority):'')+'</li>').join('');
    showModal('Блок '+result.hash.slice(0,12),'<div class="mono storage-path mb-3">'+esc(result.hash)+'</div>'+
      stats(row('Область',esc(result.areaName))+row('Размер',bytes(result.size))+
        (result.priority?row('Приоритет репликации',esc(result.priority)):''))+
      '<h3 class="h4 mt-3">Размещение</h3><ul class="storage-rows border rounded">'+copies+'</ul>'+
      '<h3 class="h4 mt-3">Файлы с этим блоком</h3>'+(references?'<ul class="mb-0">'+references+'</ul>':'<p class="text-secondary mb-0">Нет доступных ссылок на файлы.</p>')+
      (result.moreFiles?'<div class="text-secondary mt-2">Показана часть ссылок.</div>':''),{wide:true});
  }

  async function action(name,id){
    const current=view;
    if(!current||!name?.startsWith('storage-'))return;
    const {data,target}=current;
    if(name==='storage-refresh'){await refresh();return;}
    if(!data)return;
    const base=nodePath(target);
    try{
      switch(name){
        case 'storage-area-create': areaEditor(current); break;
        case 'storage-policy': areaEditor(current,data); break;
        case 'storage-area-remove':
          ui.confirm('Удалить область?', 'Пустая область '+data.name+' будет исключена.',
            ()=>save(current,areaPath(data.id),'DELETE',undefined,'Область удалена.',()=>'/storage'));
          break;
        case 'storage-member-add': {
          const options=(getState().nodes??[]).filter(node=>!(data.members??[]).includes(node.id));
          if(!options.length){showToast('Все известные узлы уже имеют доступ.');break;}
          showModal('Разрешить доступ к области',label('Узел',select('storage-member',
            options.map(node=>option(node.id,node.name,'')).join(''))),{action:'Разрешить',onSave:values=>
              save(current,areaPath(data.id)+'/members/'+segment(values.get('storage-member')),'PUT',undefined,'Доступ предоставлен.')});
          break;
        }
        case 'storage-member-remove':
          showModal('Отозвать доступ?', '<p class="mb-0">'+esc(nodeName(id))+' потеряет доступ к области '+esc(data.name)+'.</p>',{
            action:'Отозвать',danger:true,onSave:()=>save(current,areaPath(data.id)+'/members/'+segment(id),'DELETE',undefined,'Доступ отозван.')});
          break;
        case 'storage-trash-restore':
        case 'storage-trash-purge':
        case 'storage-trash-empty':
          if(current.kind==='trash')trashEditor(current,name,id);
          break;
        case 'storage-volume-create': volumeEditor(current); break;
        case 'storage-volume-edit': {
          const volume=data.volumes.find(volume=>volume.id===id);
          if(volume)volumeEditor(current,volume);
          break;
        }
        case 'storage-volume-offline': {
          const volume=data.volumes.find(item=>item.id===id);
          if(!volume)break;
          const title=volume.mode==='draining'?'Продолжить перенос блоков?':'Отключить том?';
          showModal(title,'<p class="mono storage-path">'+esc(volume.path)+'</p>'+
            '<p class="mb-0">PNT сохранит единственные копии до подтверждения переноса.'+
            (volume.default?' Том по умолчанию продолжит обслуживать system.':'')+'</p>',
            {action:volume.mode==='draining'?'Продолжить':'Отключить',danger:true,onSave:()=>
              save(current,base+'/volumes/'+segment(id),'PATCH',{mode:'offline'},'Запрос на отключение тома выполнен. Проверьте его состояние.')});
          break;
        }
        case 'storage-volume-remove':
          ui.confirm('Убрать отключённый том?', 'Пустой том будет исключён из конфигурации хранилища.',
            ()=>save(current,base+'/volumes/'+segment(id),'DELETE',undefined,'Том исключён.'));
          break;
        case 'storage-balance':
          showModal('Балансировка томов',label('Размещение новых блоков',select('storage-balance',
            Object.entries(balanceModes).map(([id,name])=>option(id,name,data.balance)).join(''))),{onSave:values=>
              save(current,base+'/balance','PATCH',{mode:values.get('storage-balance')},'Балансировка сохранена.')});
          break;
        case 'storage-node-reserve':
          showModal('Резерв узла',label('Процент свободного пространства',input('storage-percent',data.poolReservePercent,
            'type="number" min="0" max="100" required')),{onSave:values=>
              save(current,base+'/reserve','PATCH',{percent:Number(values.get('storage-percent'))},'Резерв узла сохранён.')});
          break;
        case 'storage-block-open': await blockDetails(current,id); break;
        case 'storage-next':
          if(data.page.next){current.cursors.push(data.page.next);await refresh();}
          break;
        case 'storage-previous':
          if(current.cursors.length>1){current.cursors.pop();await refresh();}
          break;
        case 'storage-scrub':
          showModal('Проверить блоки', '<p class="mb-0">'+(current.volume?'PNT проверит хеши блоков выбранного тома.':
            'PNT проверит хеши блоков на томах выбранного узла.')+'</p>',{action:'Проверить',onSave:async()=>{
              const result=await request(base+'/scrub',{method:'POST',body:{volume:current.volume||undefined}});
              const items=Array.isArray(result)?result:[];
              const total=key=>items.reduce((sum,item)=>sum+(item[key]??0),0);
              showToast('Проверено '+total('verified')+' · Восстановлено '+total('recovered')+
                ' · Отсутствует '+total('missing')+' · Повреждено '+total('damaged'),total('missing')+total('damaged')>0);
              if(view===current)await refresh();
            }});
          break;
      }
    }catch(error){
      if(view===current)showToast(error.message,true);
    }
  }

  function change(element){
    if(view?.kind!=='blocks')return;
    const key={'storage-area-filter':'area','storage-volume-filter':'volume'}[element.name];
    if(!key)return;
    view[key]=element.value;
    view.cursors=[''];
    void refresh();
  }

  return {render,refresh,dispose,action,change,onState:()=>view&&paint(view)};
}
