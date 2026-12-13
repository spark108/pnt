let cesiumLoad;
function loadCesium() {
  if (window.Cesium) return Promise.resolve();
  if (!cesiumLoad) {
    window.CESIUM_BASE_URL = '/assets/cesium/';
    if (!document.getElementById('cesium-css')) {
      const stylesheet = document.createElement('link');
      stylesheet.id = 'cesium-css';
      stylesheet.rel = 'stylesheet';
      stylesheet.href = '/assets/cesium/Widgets/widgets.css';
      document.head.append(stylesheet);
    }
    cesiumLoad = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = '/assets/cesium/Cesium.js';
      script.onload = resolve;
      script.onerror = () => {
        script.remove();
        cesiumLoad = undefined;
        reject(new Error('Не удалось загрузить Cesium.'));
      };
      document.head.append(script);
    });
  }
  return cesiumLoad;
}

function readSetting(key, fallback) {
  try { return localStorage.getItem(key) ?? fallback; }
  catch { return fallback; }
}

function saveSetting(key, value) {
  try { localStorage.setItem(key, value); }
  catch { /* Браузер может запретить сохранение настроек. */ }
}

export function mountGlobe(host, status, onSelect, onContext) {
  const settings = document.createElement('div');
  settings.innerHTML =
    '<label class="form-label" for="map-surface">Поверхность</label>' +
    '<select class="form-select mb-2" id="map-surface" name="surface"><option value="nasa">NASA Blue Marble</option><option value="local">Встроенная карта</option></select>' +
    '<p id="surface-status" class="map-layer-state" role="status"></p>' +
    '<label class="form-check mt-3"><input id="map-geography" name="borders" class="form-check-input" type="checkbox"><span class="form-check-label">Границы и названия</span></label>' +
    '<p id="geography-status" class="map-layer-state" role="status"></p><h3 class="h4 mt-3">Cesium ion</h3><div id="cesium-assets" class="map-layer-list"></div>';
  const $ = id => settings.querySelector('#' + id);

  let state = {nodes:[]}, edges = [], route = null, selectedNodeId = null;
  let linkLabel = edge => edge.ms.toFixed(1) + ' мс';
  let receivedAt = Date.now(), viewer = null, firstView = true, satelliteLayer = null;
  let ionRevision = null, ionGeneration = 0;
  const ionLayers = new Map();
  let geographicLayer = null, geographicLabels = [];
  let surfaceChoice = readSetting('pnt.mapSurface', 'nasa'), appliedSurface = 'local';
  let borders = readSetting('pnt.mapGeography', 'on') !== 'off';
  let disposed = false, imageryReady = false;
  const lifetime = new AbortController();
  const now = () => state.time ? state.time + Date.now() - receivedAt : Date.now();
  const pairs = graph => {
    const found = new Map();
    for (const edge of graph) {
      const key = [edge.a, edge.b].sort().join('|');
      if (!found.has(key) || found.get(key).ms > edge.ms) found.set(key, edge);
    }
    return [...found.values()];
  };

  async function init() {
    try {
      await loadCesium();
      if (disposed) return;
      Cesium.Ion.defaultAccessToken='';
      viewer=new Cesium.Viewer(host,{
        baseLayer:false,baseLayerPicker:false,geocoder:false,homeButton:false,
        sceneModePicker:false,navigationHelpButton:false,animation:false,timeline:false,
        fullscreenButton:false,infoBox:false,selectionIndicator:false,skyBox:false,
        scene3DOnly:true,requestRenderMode:true,automaticallyTrackDataSourceClocks:false,maximumRenderTimeChange:60
      });
      viewer.canvas.setAttribute('aria-label','Интерактивный глобус PNT');
      viewer.scene.screenSpaceCameraController.enableCollisionDetection=true;
      viewer.scene.backgroundColor=Cesium.Color.fromCssColorString('#050b16');
      viewer.scene.globe.baseColor=Cesium.Color.fromCssColorString('#16384b');
      viewer.scene.globe.enableLighting=true;
      viewer.scene.light=new Cesium.SunLight();
      viewer.clock.clockStep=Cesium.ClockStep.SYSTEM_CLOCK;
      viewer.scene.globe.dynamicAtmosphereLighting=true;
      viewer.scene.globe.dynamicAtmosphereLightingFromSun=true;
      viewer.scene.globe.lightingFadeOutDistance=0;
      viewer.scene.globe.lightingFadeInDistance=1;
      viewer.scene.atmosphere.dynamicLighting=Cesium.DynamicAtmosphereLightingType.SUNLIGHT;
      viewer.camera.setView({destination:Cesium.Cartesian3.fromDegrees(35,40,18000000)});
      viewer.camera.percentageChanged=.02;
      viewer.camera.changed.addEventListener(render);
      viewer.screenSpaceEventHandler.removeInputAction(Cesium.ScreenSpaceEventType.LEFT_DOUBLE_CLICK);
      const idAt = screenPoint => {
        const id = viewer.scene.pick(screenPoint)?.id?.id;
        return typeof id === 'string' && id.startsWith('node:') ? id.slice(5) : null;
      };
      viewer.screenSpaceEventHandler.setInputAction(event => {
        const id = idAt(event.position);
        if (id) onSelect(id);
      }, Cesium.ScreenSpaceEventType.LEFT_CLICK);
      viewer.canvas.addEventListener('contextmenu', event => event.preventDefault());
      viewer.screenSpaceEventHandler.setInputAction(event => {
        const id = idAt(event.position);
        if (!id) return;
        const box = viewer.canvas.getBoundingClientRect();
        onContext(id, box.left + event.position.x, box.top + event.position.y);
      }, Cesium.ScreenSpaceEventType.RIGHT_CLICK);
      const imagery = await Cesium.TileMapServiceImageryProvider.fromUrl(
        '/assets/cesium/Assets/Textures/NaturalEarthII/', {maximumLevel:2}
      );
      if (disposed) return;
      viewer.imageryLayers.addImageryProvider(imagery,0);
      imageryReady=true;
      syncCesium();
      void loadGeography();
      render();
    } catch(error) {
      if (disposed) return;
      status.textContent='Глобус недоступен: '+error.message;
      status.hidden=false;
    }
  }


function position(n,height=50){return Cesium.Cartesian3.fromDegrees(n.location.longitude,n.location.latitude,height)}
function groundHeight(n){return (viewer?.scene.globe.getHeight(Cesium.Cartographic.fromDegrees(n.location.longitude,n.location.latitude))??0)+50}
const vpnPins=new Map();
function vpnPin(color){if(!vpnPins.has(color))vpnPins.set(color,new Cesium.PinBuilder().fromText('VPN',Cesium.Color.fromCssColorString(color),44).toDataURL());return vpnPins.get(color)}
function located(n){return n.location&&Number.isFinite(n.location.latitude)&&Number.isFinite(n.location.longitude)&&Math.abs(n.location.latitude)<=90&&Math.abs(n.location.longitude)<=180}
function fitGlobe(){if(!viewer)return;const points=state.nodes.filter(located).map(n=>position(n));if(points.length)viewer.camera.flyToBoundingSphere(Cesium.BoundingSphere.fromPoints(points),{duration:1.1,offset:new Cesium.HeadingPitchRange(0,-1.2,Math.max(9000000, Cesium.BoundingSphere.fromPoints(points).radius*3))})}

function surfaceOptions(){
 const select=$('map-surface'),choice=surfaceChoice;select.querySelectorAll('[data-ion]').forEach(option=>option.remove());
 for(const asset of (state.cesium?.configured?state.cesium.assets:[]).filter(a=>a.enabled&&['IMAGERY','3DTILES'].includes(a.type))){const entry=document.createElement('option');entry.value='cesium:'+asset.id;entry.textContent='Cesium · '+asset.name;entry.dataset.ion='true';select.append(entry)}
 select.value=[...select.options].some(o=>o.value===choice)?choice:'local';
}
function surfaceVisibility(){
 if(!viewer)return;const choice=appliedSurface;
 for(const [id,item] of ionLayers)if(item.object&&['imagery','tiles'].includes(item.kind))item.object.show=choice==='cesium:'+id;
 if(choice.startsWith('cesium:')){const item=ionLayers.get(Number(choice.slice(7)));$('surface-status').textContent=item?.error?'Cesium недоступен — используется встроенная карта.':item?.object?'':'Загрузка Cesium…'}
 viewer.scene.requestRender();
}
function nightShader(){return new Cesium.CustomShader({lightingModel:Cesium.LightingModel.UNLIT,fragmentShaderText:`
 void fragmentMain(FragmentInput fsInput, inout czm_modelMaterial material) {
  vec3 worldPosition = (czm_inverseView * vec4(fsInput.attributes.positionEC, 1.0)).xyz;
  vec3 surfaceNormalEC = czm_viewRotation * normalize(worldPosition);
  float daylight = smoothstep(-0.12, 0.15, dot(surfaceNormalEC, czm_sunDirectionEC));
  float illumination = mix(0.12, 1.0, daylight);
  material.diffuse *= illumination;
  material.emissive *= illumination;
 }
 `})}
function applySurface(){
 if(!viewer||!imageryReady)return;
 if(satelliteLayer){viewer.imageryLayers.remove(satelliteLayer,true);satelliteLayer=null}
 appliedSurface=$('map-surface').value;surfaceVisibility();const detailed=appliedSurface==='nasa';
 if(!appliedSurface.startsWith('cesium:'))$('surface-status').textContent='';
 if(detailed){
  const provider=new Cesium.UrlTemplateImageryProvider({url:'/api/imagery/nasa/{z}/{y}/{x}.jpg',maximumLevel:8,enablePickFeatures:false,credit:'NASA GIBS · Blue Marble'});
  const layer=viewer.imageryLayers.addImageryProvider(provider,1);satelliteLayer=layer;
  const fallback=error=>{if(error)error.retry=false;if(satelliteLayer!==layer)return;clearTimeout(timeout);satelliteLayer=null;setTimeout(()=>{if(viewer&&!viewer.isDestroyed()&&viewer.imageryLayers.contains(layer))viewer.imageryLayers.remove(layer,true);viewer?.scene.requestRender()},0);$('surface-status').textContent='NASA недоступен — используется встроенная карта.'};
  let failures=0,timeout=null,requested=false;const requestImage=provider.requestImage.bind(provider);
  provider.requestImage=(...args)=>{const pending=requestImage(...args);if(pending){if(!requested){requested=true;timeout=setTimeout(()=>fallback(),20000);if(satelliteLayer===layer)$('surface-status').textContent='Загрузка снимков…'}Promise.resolve(pending).then(()=>{clearTimeout(timeout);if(satelliteLayer===layer)$('surface-status').textContent=''},()=>{})}return pending};
  provider.errorEvent.addEventListener(error=>{if(satelliteLayer!==layer)return;error.retry=(error.timesRetried??0)<1;if(++failures>=4)fallback(error)});
 }
 viewer.scene.requestRender();
}
function ionList(){
 const root=$('cesium-assets');root.replaceChildren();const config=state.cesium;
 if(!config?.assets?.length){root.textContent='Нет подключённых датасетов';return}
 for(const asset of config.assets){const row=document.createElement('div');row.className='ion-asset';const title=document.createElement('b');title.textContent=asset.name;const info=document.createElement('div');info.textContent=asset.id+' · '+asset.type;const item=ionLayers.get(asset.id),status=document.createElement('div');status.textContent=!asset.enabled?'Выключен':!config.configured?'Токен не задан':item?.error?'Ошибка загрузки':item?.object?'Подключён':'Загрузка…';status.className=item?.error?'error':item?.object?'notice':'small';row.append(title,info,status);
  if(item?.object&&['tiles','data'].includes(item.kind)){const button=document.createElement('button');button.type='button';button.className='btn btn-sm btn-outline-secondary';button.textContent='Показать';button.onclick=()=>viewer.flyTo(item.object,{duration:1});row.append(button)}root.append(row);
 }
}
function releaseIon(item){
 if(!viewer||!item?.object)return;const object=item.object;
 if(item.kind==='imagery')viewer.imageryLayers.remove(object,true);
 else if(item.kind==='tiles'){const shader=object.customShader;if(!viewer.scene.primitives.remove(object)&&!object.isDestroyed())object.destroy();if(shader&&!shader.isDestroyed())shader.destroy()}
 else if(item.kind==='data')viewer.dataSources.remove(object,true);
 else if(item.kind==='terrain'&&viewer.terrainProvider===object)viewer.terrainProvider=new Cesium.EllipsoidTerrainProvider();
 for(const credit of item.credits||[])viewer.creditDisplay.removeStaticCredit(credit);
}
function syncCesium(){
 if(!viewer||!imageryReady)return;const config=state.cesium||{revision:'',configured:false,assets:[]};if(ionRevision===config.revision)return;ionRevision=config.revision;const generation=++ionGeneration;
 for(const item of ionLayers.values())releaseIon(item);ionLayers.clear();
 if(config.configured)for(const asset of config.assets.filter(a=>a.enabled)){const item={};ionLayers.set(asset.id,item);loadIon(asset,item,generation)}surfaceOptions();applySurface();ionList();viewer.scene.requestRender();
}
async function loadIon(asset,item,generation){
 try{
  const options={server:location.origin+'/api/cesium/ion/?revision='+encodeURIComponent(ionRevision),accessToken:''};let resource,object,kind;
  if(asset.type==='IMAGERY'){const provider=await Cesium.IonImageryProvider.fromAssetId(asset.id,options);object=new Cesium.ImageryLayer(provider);kind='imagery'}
  else {
   resource=await Cesium.IonResource.fromAssetId(asset.id,options);
   if(asset.type==='TERRAIN'){object=await Cesium.CesiumTerrainProvider.fromUrl(resource,{requestVertexNormals:true});kind='terrain'}
   else if(asset.type==='3DTILES'){object=await Cesium.Cesium3DTileset.fromUrl(resource,{maximumScreenSpaceError:24});object.customShader=nightShader();kind='tiles'}
   else if(asset.type==='GEOJSON'){object=await Cesium.GeoJsonDataSource.load(resource);kind='data'}
   else if(asset.type==='CZML'){object=await Cesium.CzmlDataSource.load(resource);kind='data'}
   else if(asset.type==='KML'){object=await Cesium.KmlDataSource.load(resource,{camera:viewer.camera,canvas:viewer.canvas});kind='data'}
   else throw Error('Unsupported asset type');
  }
  if(generation!==ionGeneration){const shader=object.customShader;if(typeof object.destroy==='function'&&!object.isDestroyed?.())object.destroy();if(shader&&!shader.isDestroyed())shader.destroy();return}
  item.object=object;item.kind=kind;
  if(kind==='imagery'){object.show=appliedSurface==='cesium:'+asset.id;viewer.imageryLayers.add(object)}
  else if(kind==='tiles'){object.show=appliedSurface==='cesium:'+asset.id;viewer.scene.primitives.add(object)}
  else if(kind==='terrain')viewer.terrainProvider=object;
  else {object.name=asset.name;await viewer.dataSources.add(object);if(generation!==ionGeneration)return}
  if(resource?.credits){item.credits=resource.credits;for(const credit of item.credits)viewer.creditDisplay.addStaticCredit(credit)}
 }catch(e){if(generation!==ionGeneration)return;releaseIon(item);item.object=null;item.error=true;console.error('Cesium asset '+asset.id+': load failed')}
 if(generation===ionGeneration){surfaceVisibility();ionList();viewer.scene.requestRender()}
}
async function loadGeography(){try{
 const response=await fetch('/assets/geography.json',{signal:lifetime.signal});if(!response.ok)throw Error('HTTP '+response.status);const data=await response.json();
 if(disposed||!viewer)return;
 geographicLayer=new Cesium.CustomDataSource('geography');geographicLayer.show=borders;
 const labels=[];geographicLayer.entities.suspendEvents();
 const text=(name,city)=>({text:name,font:(city?'11px':'bold 13px')+' sans-serif',fillColor:Cesium.Color.fromCssColorString(city?'#d1deea':'#f5ead2'),outlineColor:Cesium.Color.fromCssColorString('#101c28'),outlineWidth:3,style:Cesium.LabelStyle.FILL_AND_OUTLINE,pixelOffset:new Cesium.Cartesian2(0,city?-13:0)});
 data.countries.forEach((country,index)=>{
  country.borders.forEach((ring,i)=>geographicLayer.entities.add({id:`border:${index}:${i}`,polyline:{positions:Cesium.Cartesian3.fromDegreesArrayHeights(ring.flatMap(p=>[p[0],p[1],1000])),width:1,arcType:Cesium.ArcType.GEODESIC,material:Cesium.Color.fromCssColorString('#e8f2ff88')}}));
  const entity=geographicLayer.entities.add({id:'country:'+index,position:Cesium.Cartesian3.fromDegrees(country.lon,country.lat,2500),label:text(country.name,false)});
  labels.push({entity,city:false,rank:country.rank,maxHeight:country.rank<=2?30000000:country.rank<=4?14000000:5000000});
 });
 data.cities.forEach((city,index)=>{
  const entity=geographicLayer.entities.add({id:'city:'+index,position:Cesium.Cartesian3.fromDegrees(city.lon,city.lat,2000),point:{pixelSize:city.capital?4:3,color:Cesium.Color.fromCssColorString('#d1deea'),outlineColor:Cesium.Color.fromCssColorString('#132337'),outlineWidth:1},label:text(city.name,true)});
  labels.push({entity,city:true,rank:-city.population,maxHeight:city.population>=5000000?13000000:city.population>=1000000?6000000:2500000});
 });
 geographicLayer.entities.resumeEvents();geographicLabels=labels.sort((a,b)=>Number(a.city)-Number(b.city)||a.rank-b.rank);
 await viewer.dataSources.add(geographicLayer);layoutLabels();
 }catch(e){if(!disposed){$('geography-status').textContent='Не удалось загрузить границы и названия.';console.error(e)}}}

function arc(a,b){const start=Cesium.Cartographic.fromDegrees(a.location.longitude,a.location.latitude),end=Cesium.Cartographic.fromDegrees(b.location.longitude,b.location.latitude);try{const startHeight=groundHeight(a),endHeight=groundHeight(b),geodesic=new Cesium.EllipsoidGeodesic(start,end),height=Math.max(60000,Math.min(1800000,geodesic.surfaceDistance*.15));return Array.from({length:49},(_,i)=>{const t=i/48,p=geodesic.surfaceDistance>1?geodesic.interpolateUsingFraction(t):start;return Cesium.Cartesian3.fromRadians(p.longitude,p.latitude,startHeight*(1-t)+endHeight*t+Math.sin(Math.PI*t)*height)})}catch{return [position(a,groundHeight(a)),position(b,groundHeight(b))]}}
const geometryKeys=new Map();
let displayNodes=new Map();
function spreadNodes(){
 const items=state.nodes.filter(located).slice().sort((a,b)=>a.id.localeCompare(b.id)),groups=[],pixels=new Map(),occluder=new Cesium.EllipsoidalOccluder(Cesium.Ellipsoid.WGS84,viewer.camera.positionWC);
 for(const item of items){const point=position(item,groundHeight(item)),p=occluder.isPointVisible(point)&&Cesium.SceneTransforms.worldToWindowCoordinates(viewer.scene,point);if(p)pixels.set(item.id,p)}
 const pending=new Set(items);
 while(pending.size){const group=[pending.values().next().value];pending.delete(group[0]);for(let i=0;i<group.length;i++)for(const item of pending){const a=pixels.get(group[i].id),b=pixels.get(item.id);if(a&&b&&Math.hypot(a.x-b.x,a.y-b.y)<70){group.push(item);pending.delete(item)}}groups.push(group)}
 displayNodes=new Map(items.map(n=>[n.id,n]));
 for(const group of groups){if(group.length<2)continue;group.sort((a,b)=>a.id.localeCompare(b.id));const center=Cesium.BoundingSphere.fromPoints(group.map(n=>position(n,0))).center,origin=Cesium.Ellipsoid.WGS84.scaleToGeodeticSurface(center);if(!origin)continue;
  const frame=Cesium.Transforms.eastNorthUpToFixedFrame(origin),meters=viewer.camera.getPixelSize(new Cesium.BoundingSphere(origin,1),viewer.scene.drawingBufferWidth,viewer.scene.drawingBufferHeight)*(viewer.scene.drawingBufferHeight/viewer.canvas.clientHeight),radius=Math.max(65,group.length*18)*meters;
  group.forEach((n,i)=>{const angle=2*Math.PI*i/group.length,point=Cesium.Matrix4.multiplyByPoint(frame,new Cesium.Cartesian3(Math.cos(angle)*radius,Math.sin(angle)*radius,0),new Cesium.Cartesian3()),c=Cesium.Cartographic.fromCartesian(point);displayNodes.set(n.id,{...n,location:{...n.location,longitude:Cesium.Math.toDegrees(c.longitude),latitude:Cesium.Math.toDegrees(c.latitude)}})})
 }
}
function render(){const graph=edges,selected=route;const unknown=state.nodes.filter(n=>!located(n));
 if(!viewer)return;
 spreadNodes();
 const marked=new Set();if(selected)for(let i=0;i<selected.path.length-1;i++)marked.add([selected.path[i],selected.path[i+1]].sort().join('|'));
 viewer.entities.suspendEvents();const keep=new Set();

 for(const item of displayNodes.values()){
  const id='node:'+item.id,selectedNode=item.id===selectedNodeId,key=JSON.stringify([item.location.latitude,item.location.longitude]);keep.add(id);
  const color=Cesium.Color.fromCssColorString(selectedNode?'#f8c66a':item.vpn?'#60a5fa':'#67e8c4'),text=item.name+(item.updating&&now()-item.updatingSince<3600000?' · update':'');
  let entity=viewer.entities.getById(id);
  if(!entity)entity=viewer.entities.add({id,position:position(item),label:{text,font:'13px sans-serif',heightReference:Cesium.HeightReference.RELATIVE_TO_GROUND,fillColor:Cesium.Color.WHITE,outlineColor:Cesium.Color.fromCssColorString('#071020'),outlineWidth:4,style:Cesium.LabelStyle.FILL_AND_OUTLINE,pixelOffset:new Cesium.Cartesian2(0,-35),showBackground:true,backgroundColor:Cesium.Color.fromCssColorString('#0b1428dd')}});
  entity.label.text=text;if(geometryKeys.get(id)!==key)entity.position=position(item);
  if(item.vpn){entity.point=undefined;const image=vpnPin(selectedNode?'#f8c66a':'#60a5fa');if(!entity.billboard)entity.billboard={image,width:44,height:44,verticalOrigin:Cesium.VerticalOrigin.BOTTOM,heightReference:Cesium.HeightReference.RELATIVE_TO_GROUND};else entity.billboard.image=image}
  else {entity.billboard=undefined;if(!entity.point)entity.point={pixelSize:12,color,outlineColor:Cesium.Color.fromCssColorString('#102338'),outlineWidth:3,heightReference:Cesium.HeightReference.RELATIVE_TO_GROUND};else entity.point.color=color}
  geometryKeys.set(id,key);
 }
 let visibleLinks=0;
 for(const e of pairs(graph)){
  const a=displayNodes.get(e.a),b=displayNodes.get(e.b);if(!a||!b)continue;
  const id='link:'+e.a+':'+e.b,key=JSON.stringify([a.location.latitude,a.location.longitude,b.location.latitude,b.location.longitude,groundHeight(a),groundHeight(b)]),selectedEdge=marked.has([e.a,e.b].sort().join('|')),color=Cesium.Color.fromCssColorString(selectedEdge?'#f8c66a':'#55d2c0');keep.add(id);
  let entity=viewer.entities.getById(id);
  if(!entity){const points=arc(a,b);entity=viewer.entities.add({id,polyline:{positions:points,width:selectedEdge?4:2,arcType:Cesium.ArcType.NONE,material:color},position:points[Math.floor(points.length/2)],label:{text:linkLabel(e),font:'12px sans-serif',fillColor:color,showBackground:true,backgroundColor:Cesium.Color.fromCssColorString('#071020dd'),pixelOffset:new Cesium.Cartesian2(0,-8),style:Cesium.LabelStyle.FILL_AND_OUTLINE,outlineWidth:2,outlineColor:Cesium.Color.BLACK}})}
  else {if(geometryKeys.get(id)!==key){const points=arc(a,b);entity.polyline.positions=points;entity.position=points[Math.floor(points.length/2)]}entity.polyline.width=selectedEdge?4:2;entity.polyline.material=color;entity.label.text=linkLabel(e);entity.label.fillColor=color}
  geometryKeys.set(id,key);visibleLinks++;
 }
 for(const entity of [...viewer.entities.values])if(!keep.has(entity.id)){viewer.entities.remove(entity);geometryKeys.delete(entity.id)}
 viewer.entities.resumeEvents();layoutLabels();viewer.scene.requestRender();status.textContent=`${state.nodes.length-unknown.length} узлов на глобусе · ${visibleLinks} прямых связей`+(unknown.length?` · ${unknown.length} без координат`:'');
 if(firstView&&state.nodes.some(located)){firstView=false;fitGlobe()}
}

function layoutLabels(){
 if(!viewer)return;const occupied=[],time=viewer.clock.currentTime;
 const screen=entity=>{const n=displayNodes.get(entity.id.slice(5));return Cesium.SceneTransforms.worldToWindowCoordinates(viewer.scene,n?position(n,groundHeight(n)):entity.position.getValue(time))};
 const nodes=viewer.entities.values.filter(e=>e.id.startsWith('node:')).sort((a,b)=>a.id.localeCompare(b.id)),links=viewer.entities.values.filter(e=>e.id.startsWith('link:')).sort((a,b)=>a.id.localeCompare(b.id));
 const overlaps=rect=>occupied.some(r=>rect.x<r.x+r.w+6&&rect.x+rect.w+6>r.x&&rect.y<r.y+r.h+5&&rect.y+rect.h+5>r.y);
 for(const entity of nodes){const p=screen(entity);if(p)occupied.push(entity.billboard?{x:p.x-22,y:p.y-44,w:44,h:44}:{x:p.x-10,y:p.y-10,w:20,h:20})}
 const measure=document.createElement('canvas').getContext('2d');
 for(const entity of [...nodes,...links]){const isLink=entity.id.startsWith('link:'),points=isLink?entity.polyline.positions.getValue(time):null;let placed=false;
  measure.font=isLink?'12px sans-serif':'13px sans-serif';const w=measure.measureText(entity.label.text.getValue(time)).width+20,h=26;
  const anchors=isLink?[.5,.35,.65,.2,.8].map(t=>points[Math.round((points.length-1)*t)]):[null];
  for(const anchor of anchors){const p=anchor?Cesium.SceneTransforms.worldToWindowCoordinates(viewer.scene,anchor):screen(entity);if(!p)continue;
   const offsets=isLink?[[0,-8],[0,-36],[0,24],[0,-64],[0,52]]:Array.from({length:16},(_,i)=>[i<8?0:(i%2?-1:1)*(w/2+30),(i%8%2?1:-1)*(Math.floor(i%8/2)*30+(entity.billboard?62:30))]);
   for(const [x,y] of offsets){const rect={x:p.x+x-w/2,y:p.y+y-h/2,w,h};if(rect.x<0||rect.y<0||rect.x+w>viewer.canvas.clientWidth||rect.y+h>viewer.canvas.clientHeight||overlaps(rect))continue;
    if(anchor)entity.position=anchor;entity.label.pixelOffset=new Cesium.Cartesian2(x,y);occupied.push(rect);placed=true;break}
   if(placed)break;
  }
  entity.label.show=placed;
 }
 if(geographicLayer?.show){const height=viewer.camera.positionCartographic.height,occluder=new Cesium.EllipsoidalOccluder(Cesium.Ellipsoid.WGS84,viewer.camera.positionWC);
  for(const item of geographicLabels){const entity=item.entity,position=entity.position.getValue(time);entity.show=false;if(height>item.maxHeight||!occluder.isPointVisible(position))continue;const p=screen(entity);if(!p||p.x<0||p.y<0||p.x>viewer.canvas.clientWidth||p.y>viewer.canvas.clientHeight)continue;
   const value=entity.label.text.getValue(time),w=Math.min(260,value.length*(item.city?6.5:8)+10),h=item.city?17:21,rect={x:p.x-w/2,y:p.y-(item.city?13:0)-h/2,w,h};
   if(occupied.some(r=>rect.x<r.x+r.w+5&&rect.x+rect.w+5>r.x&&rect.y<r.y+r.h+4&&rect.y+rect.h+4>r.y))continue;entity.show=true;occupied.push(rect);
  }
 }
 viewer.scene.requestRender();
}

  function settingsForm() {
    surfaceOptions();
    $('map-geography').checked=borders;
    ionList();
    return settings;
  }

  function applySettings(values) {
    surfaceChoice=String(values.get('surface') ?? 'local');
    borders=values.has('borders');
    saveSetting('pnt.mapSurface',surfaceChoice);
    saveSetting('pnt.mapGeography',borders?'on':'off');
    if (geographicLayer) geographicLayer.show=borders;
    applySurface();
    layoutLabels();
  }

  function update(nextState, graph, selected, path, label) {
    if (state!==nextState) receivedAt=Date.now();
    state=nextState;
    edges=graph;
    route=path;
    selectedNodeId=selected;
    linkLabel=label;
    if (!viewer||!imageryReady) return;
    syncCesium();
    render();
  }

  void init();
  return {
    settingsForm,
    applySettings,
    update,
    fit:fitGlobe,
    resize() {
      if (!viewer) return;
      viewer.resize();
      layoutLabels();
    },
    zoom(inward) {
      if (!viewer) return;
      const camera = viewer.camera;
      const step = Math.max(3000,camera.positionCartographic.height*.2);
      if (inward) camera.zoomIn(step);
      else camera.zoomOut(step);
      viewer.scene.requestRender();
    },
    dispose() {
      disposed=true;
      lifetime.abort();
      ionGeneration++;
      if (viewer) viewer.destroy();
      viewer=null;
    }
  };
}
