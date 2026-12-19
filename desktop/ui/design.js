'use strict';
// 16 px masters. Stroke, caps and joins are shared by all controls.
const glyphs={
  "home": "M2 3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1zM6 2v12M6 7h8",
  "reports": "M3 2h7l3 3v9H3zM9 2v4h4M5.5 9h5m-5 2.5H9",
  "notes": "M3 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H3zM6 2v12M8.5 5.5h2",
  "graph": "M2 6.5h3v3H2zM11 2h3v3h-3zM11 11h3v3h-3zM5 8h3m3-4.5H9a1 1 0 0 0-1 1v7a1 1 0 0 0 1 1h2",
  "binary": "M4 3.5h8a.5.5 0 0 1 .5.5v8a.5.5 0 0 1-.5.5H4a.5.5 0 0 1-.5-.5V4a.5.5 0 0 1 .5-.5ZM6 1.5v2m4-2v2m-4 9v2m4-2v2M1.5 6h2m-2 4h2m9-4h2m-2 4h2M6.5 6.5h3v3h-3z",
  "events": "M1.5 8H5l2-5.5L9.5 13l2-5h3",
  "rules": "M8 1.5 13.5 4v3q0 5-5.5 7.5Q2.5 12 2.5 7V4zM5.5 7.5l1.8 1.8 3.4-3.4",
  "lab": "M5.5 1.75h5m-4 0v4L2.3 13q-.6 1 .7 1h10q1.3 0 .7-1L9.5 5.75v-4M5 9h6",
  "projects": "M1.5 4a1 1 0 0 1 1-1H6l1.75 2h5.75a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1zM2 7.5h12",
  "crashes": "M7 2.8q1-1.6 2 0L14.2 12q.8 1.5-.9 1.5H2.7Q1 13.5 1.8 12zM8 6.2v2.6m0 2.1v.15",
  "telemetry": "M2 3.5h1m2.5 0H14M2 8h1m2.5 0H14M2 12.5h1m2.5 0H11",
  "fleet": "M2.5 12a6.25 6.25 0 1 1 11 0zM8 9l3-3M4 9h.4M8 4.5V5",
  "jobs": "M14 8a6 6 0 1 1-12 0 6 6 0 0 1 12 0ZM8 4.5V8l2.5 1.5",
  "settings": "M2 5h3m3 0h6M2 11h6m3 0h3M8 5a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Zm3 6a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0Z",
  "search": "M11.5 6.75a4.75 4.75 0 1 1-9.5 0 4.75 4.75 0 0 1 9.5 0ZM10.25 10.25 14 14",
  "plus": "M8 2.5v11M2.5 8h11",
  "close": "M4 4l8 8M12 4l-8 8",
  "down": "M4 6l4 4 4-4",
  "right": "M6 4l4 4-4 4",
  "arrow": "M2 8h11.5M9 3.5 13.5 8 9 12.5",
  "run": "M4 2.5 13 8l-9 5.5z",
  "pin": "M8 1.5l6.5 6.5M9 2.5 5 6.5 2 7l7 7 .5-3 4-4M5.5 10.5 2 14",
  "export": "M8 10V2M5 5l3-3 3 3M2.5 9v4.5h11V9",
  "import": "M8 2v8M5 7l3 3 3-3M2.5 9v4.5h11V9",
  "compare": "M2 5h11l-3-3M14 11H3l3 3",
  "camera": "M2 5h2.5L6 3h4l1.5 2H14v8H2zM10.5 8.75a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0",
  "plugins": "M5 2v3m6-3v3M3.5 5h9v2a4.5 4.5 0 0 1-9 0zM8 11.5V14",
  "panel": "M2 3h12v10H2zM6.5 3v10",
  "check": "M2.5 8l3.75 3.75 7.25-7.5",
  "copy": "M5.5 5.5H14V14H5.5zM2 10V2h8",
  "edit": "M2 14l3.3-.8 8.5-8.5-2.5-2.5-8.5 8.5zM9.5 4l2.5 2.5",
  "database": "M2.5 4a5.5 2 0 1 1 11 0 5.5 2 0 1 1-11 0Zm0 0v8a5.5 2 0 0 0 11 0V4M2.5 8a5.5 2 0 0 0 11 0",
  "menu": "M2 8h1.5M7.25 8h1.5M12.5 8H14",
  "expand": "M6 2H2v4m8-4h4v4M2 10v4h4m4 0h4v-4",
  "newfile": "M9 14H3V2h7l3 3v3m-4-6v4h4m-1 4v4m-2-2h4",
  "history": "M2 3v4h4M2.2 7a6 6 0 1 1 1 4.5M8 5v3l2 1",
  "filter": "M2 3h12L9.5 8v4L6.5 14V8z",
  "grid": "M2 2h4.5v4.5H2zM9.5 2H14v4.5H9.5zM2 9.5h4.5V14H2zM9.5 9.5H14V14H9.5z"
};

function icon(k){
  if(!Object.hasOwn(glyphs,k))return '';
  return '<svg class="symbol" aria-hidden="true" viewBox="0 0 16 16" stroke="currentColor" fill="none" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"><path d="'+glyphs[k]+'"/></svg>';
}
const actionIcons={create:'plus',new:'plus',openCrash:'projects',scan:'binary',pe:'compare',against:'rules',ruleDiff:'compare',compare:'compare',similarity:'compare',lineage:'history',restore:'import',bundle:'export',paper:'reports',pdf:'export',snapshot:'camera',export:'export',csv:'export',sbom:'export',pin:'pin',plugins:'plugins',testRule:'run',validate:'check',save:'check',study:'run',repeat:'history',sample:'run',crash:'import',eventlog:'import',logs:'compare',groups:'grid',apply:'check',lookup:'search',window:'panel',settings:'settings',close:'close',attach:'plus',rates:'fleet',regression:'compare',start:'plus',dense:'grid'};
const kindIcons={'PE':'binary','PE diff':'compare',Inspector:'binary',Timeline:'events',Sysmon:'events',Alerts:'rules',Study:'lab',Benchmark:'fleet',Crash:'crashes','Crash groups':'crashes',Plugin:'plugins','Event log':'telemetry',Reproducibility:'history','Rule diff':'compare','Behavior diff':'compare',Similarity:'compare',Regression:'fleet',Provenance:'history'};
function control(a,label,v='',cl=''){
  let k=a==='goto'&&pages[v]?v:a==='timeline'?(v?'import':'run'):a==='new'&&v==='Note'?'edit':actionIcons[a];
  const clean=String(label).replace(/^\+ /,'');
  return '<button class="'+cl+'" data-a="'+a+'" data-v="'+h(v)+'">'+icon(k)+h(clean)+'</button>';
}
let firstTab=0;
function fitTabs(){
  const width=$('#tabStrip').clientWidth,buttons=$('#tabs').children;
  const overflow=buttons.length*132>width;
  $('#tabPicker').hidden=!overflow;
  const available=width-$('#tabPicker').offsetWidth;
  const count=overflow?Math.max(1,Math.floor(available/132)):buttons.length;
  const active=tabs.indexOf(current);
  firstTab=Math.max(0,active-count+1,Math.min(firstTab,active,buttons.length-count));
  for(let i=0;i<buttons.length;i++)buttons[i].hidden=i<firstTab||i>=firstTab+count;
}
function shellNav(){

  document.body.dataset.view=doc?'report':current;
  $('#project').innerHTML=state.projects.map(p=>opt(p.id,p.name,project)).join('');
  const groups=[['Workspace',['home','reports','notes','graph']],['Analysis',['binary','crashes','events','telemetry','rules']],['Research',['lab','fleet']]];
  const title=k=>pages[k]?.[0]??report(k)?.title??k;
  const counts={reports:state.reports.length,notes:state.items.filter(x=>x.kind!=='Rule').length};
  const itemView=k=>'<button data-a="go" data-v="'+k+'" title="'+h(title(k))+'" class="'+(current===k?'active':'')+'">'+icon(k)+'<span>'+h(title(k))+'</span>'+(counts[k]?'<small>'+counts[k]+'</small>':'')+'</button>';
  $('#nav').innerHTML=groups.map(([group,keys])=>'<div class="group">'+group+'</div>'+keys.map(itemView).join('')).join('');
  $('#utility').innerHTML=itemView('projects')+itemView('jobs')+'<button data-a="settings">'+icon('settings')+'<span>'+'Settings'+'</span></button>';
  $('#tabs').innerHTML=tabs.map(k=>'<button draggable="true" class="'+(k===current?'active':'')+'" data-a="go" data-v="'+h(k)+'" title="'+h(title(k))+'">'+icon(pages[k]?k:kindIcons[report(k)?.kind]||'reports')+'<span>'+h(title(k))+'</span>'+(k==='home'?'':'<i data-a="drop" role="button" aria-label="'+'Close'+'" data-v="'+h(k)+'">'+icon('close')+'</i>')+'</button>').join('');
  const picker=$('#openTabs');
  picker.innerHTML=tabs.map(k=>opt(k,title(k),current)).join('');
  picker.title='Open tabs';
  picker.setAttribute('aria-label',picker.title);
  $('#collapse').innerHTML=icon('panel');
  $('#collapse').title='Sidebar';
  $('#palette').innerHTML=icon('search')+'<span>'+'Search and commands'+'</span><kbd>'+h(prefs.shortcut||'Ctrl+Shift+P')+'</kbd>';
  $('#palette').title='Search and commands'+' ('+(prefs.shortcut||'Ctrl+Shift+P')+')';
  fitTabs();
  const projectName=h($('#project').selectedOptions[0]?.textContent);
  $('#statusline').innerHTML='<span class="online"></span>'+'Local'+'<em></em>'+icon('database')+'<span class="projectName" title="'+projectName+'">'+projectName+'</span><div></div><span id="jobcount"></span>'+ (doc? h(doc.kind)+'<em></em> '+doc.rows.length+' rows'+'<em></em>':'')+'Windows x64<em></em>v3.1';
}
function stamp(raw){
  const d=new Date(raw);
  if(!Number.isFinite(d.getTime()))return h(raw);
  return d.toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric',timeZone:'UTC'})+'<span>'+d.toISOString().slice(11,16)+'</span>';
}
function reportList(rs){
  if(!rs.length)return '<div class="empty">'+icon('reports')+'Reports will appear here after your first analysis.'+'</div>';
  return '<div class="records">'+table(['Name','Type','Created'+' · UTC',''],rs.map(r=>row([
    '<div class="filename">'+icon(kindIcons[r.kind]||'reports')+'<b title="'+h(r.title)+'">'+h(r.title)+'</b></div>',
    h(r.kind),stamp(r.created),icon('right')],'go',r.id)))+'</div>';
}
function toolList(){
  const tools=[
    ['scan','binary','Open PE file','EXE, DLL, SYS',''],
    ['crash','crashes','Analyze crash','DMP, JSON',''],
    ['timeline','events','Import Sysmon','EVTX, XML','pick'],
    ['eventlog','telemetry','Open trace','ETL, EVTX, XML',''],
    ['pe','compare','Compare builds','PE ↔ PE','']];
  return '<div class="tools">'+tools.map(([a,k,title,sub,v])=>'<button data-a="'+a+'" data-v="'+v+'">'+icon(k)+'<span>'+title+'</span><small>'+sub+'</small>'+icon('right')+'</button>').join('')+'</div>';
}
function overview(){
  const recent=state.reports.slice(0,8);
  return heading('Research overview','',btn('new','Note','Note')+btn('start','New analysis','','primary'))+
    '<div class="overview"><section class="pane plot"><div class="pair"><h2>'+'Build profile'+'</h2><div class="switcher">'+btn('series','Time','wall_ms')+btn('series','Memory','peak_bytes')+btn('series','DLL','observations')+'</div></div><div id="plot"></div></section>'+
    '<section class="pane shortcuts"><h2>'+'Quick access'+'</h2>'+toolList()+'</section></div>'+
    '<section class="pane recent"><div class="pair"><h2>'+'Recent reports'+'</h2><button class="link" data-a="go" data-v="reports">'+'All reports'+icon('arrow')+'</button></div>'+reportList(recent)+'</section>';
}
let selectedSeries='wall_ms';
function drawSeries(key){
  selectedSeries=key;
  const host=$('#plot');
  if(!host||!fleet)return;
  host.parentElement.querySelectorAll('.switcher button').forEach(b=>b.classList.toggle('active',b.dataset.v===key));
  const memory=key==='peak_bytes',dll=key==='observations';
  const unit=memory?'MiB':dll?'DLL':'ms';
  const data=fleet.results, nums=data.map(d=>memory?d[key]/1048576:dll?d[key]/d.repeats:d[key]);
  const fmt=x=>x.toFixed(memory?2:1);
  const mid=[...nums].sort((a,b)=>a-b)[Math.floor(nums.length/2)];
  const step=memory?.5:dll?4:100,low=Math.floor(Math.min(...nums)/step)*step,high=Math.ceil(Math.max(...nums)/step)*step;
  const w=Math.max(280,host.clientWidth-38),ht=126;
  const x=i=>i*w/(nums.length-1),y=n=>(high-n)*ht/(high-low);
  const path=nums.map((n,i)=>(i?'L':'M')+x(i).toFixed(2)+' '+y(n).toFixed(2)).join('');
  const lines=Array.from({length:Math.round((high-low)/step)+1},(_,i)=>'<div class="tick" style="top:'+100*i*step/(high-low)+'%"><span>'+(high-i*step)+'</span></div>').join('');
  host.innerHTML='<div class="plot-caption">'+'MSYS2 dataset'+' · '+data.length+' builds'+' · '+(dll?'mean per run':'median of 24 runs')+'</div>'+
    '<div class="trace">'+lines+'<svg viewBox="0 0 '+w+' '+ht+'" preserveAspectRatio="none" role="img" aria-label="MSYS2 · '+unit+'"><defs><linearGradient id="warm" x1="0" x2="0" y1="0" y2="1"><stop stop-color="currentColor" stop-opacity=".28"/><stop offset="1" stop-color="currentColor" stop-opacity=".025"/></linearGradient></defs><path d="'+path+'L'+w+' '+ht+'H0Z" fill="url(#warm)"/><path d="'+path+'" stroke="currentColor" fill="none" stroke-linejoin="round" stroke-width="1.4" vector-effect="non-scaling-stroke"/></svg><div class="cursor" hidden></div></div>'+
    '<div class="legend"><span>'+unit+'</span><div class="traceRead">'+'Median across builds'+' <b>'+fmt(mid)+' '+unit+'</b></div><button class="link" data-a="go" data-v="fleet">'+'Details'+icon('arrow')+'</button></div>';
  const chart=$('.trace'),cursor=$('.cursor'),read=$('.traceRead'),initial=read.innerHTML;
  chart.tabIndex=0;
  let idx=0;
  function show(i){
    idx=Math.max(0,Math.min(i,data.length-1));
    cursor.hidden=false;cursor.style.left=100*idx/(data.length-1)+'%';cursor.style.setProperty('--pos',100*y(nums[idx])/ht+'%');
    read.innerHTML=h(data[idx].tool+'  ·  '+data[idx].package.split('-x86')[0])+' <b>'+fmt(nums[idx])+' '+unit+'</b>';
  }
  chart.onpointermove=e=>show(Math.round((e.clientX-chart.getBoundingClientRect().left)/chart.clientWidth*(data.length-1)));
  chart.onpointerleave=chart.onblur=()=>{read.innerHTML=initial;cursor.hidden=true};
  chart.onfocus=()=>show(idx);
  chart.onclick=async()=>{if(locked)return;await go('fleet');$('#tool').value=data[idx].tool;performanceView();$('#perf').scrollIntoView({block:'center'})};
  chart.onkeydown=e=>{if(e.key==='ArrowRight')show(idx+1);if(e.key==='ArrowLeft')show(idx-1);if(e.key==='Enter')chart.click()};
}
function properties(value){
  if(value===null||typeof value!=='object')return pre(value);
  return '<dl class="props">'+Object.entries(value).map(([k,v])=>'<dt>'+h(k)+'</dt><dd>'+(v&&typeof v==='object'?fold(Array.isArray(v)?'['+v.length+']':'{…}',pre(v)):h(v??'—'))+'</dd>').join('')+'</dl>'+fold('JSON',pre(value));
}
function reportExtras(d){
  const m=d.evidence;
  if(d.kind==='Inspector')return peWorkspace(m);
  let html=extraReport(d);
  if(d.kind==='Timeline')html+=processes();
  return html;
}
function reportPage(){
  const m=doc.evidence;
  const buttons=btn('new','Note','Note')+btn('pin','Pin')+btn('export','Export','','primary');
  let tools=btn('snapshot','Snapshot')+btn('plugins','Plugins');
  if(doc.kind==='Study')tools+=btn('benchmark','Metrics')+btn('repeat','Repeat');
  if(['Event log','Timeline','Sysmon'].includes(doc.kind))tools+=btn('csv','CSV');
  return heading(doc.title,'',buttons)+'<div class="context">'+tag(doc.kind)+stamp(doc.created)+' UTC<span>'+h(doc.summary)+'</span></div>'+
    '<div class="toolbar">'+tools+(m.links||[]).map(link).join('')+'</div>'+
    reportExtras(doc)+
    '<div class="workspace"><div class="finder">'+icon('search')+'<input id="search" placeholder="'+'Filter observations'+'">'+tag(doc.rows.length+' rows')+'</div>'+
    '<div class="split"><div class="box" id="rows"></div><div class="box" id="detail"></div></div></div>'+
    fold('Source information',pre(m))+fold('Notes and assessments',(doc.notes?.length?pre(doc.notes):'')+entries(state.items.filter(x=>x.links.includes(doc.id))));
}
function startDialog(){
  popup('New analysis',toolList()+bar(btn('timeline','Sysmon demo')+btn('sample','Sample dump')+btn('study','DLL study')));
}
function designAction(a,v){
  if(a==='peInfo'){peInfo(doc.evidence,v);return true}
  switch(a){
    case 'series':drawSeries(v);return true;
    case 'collapse':localStorage.collapsed=document.body.classList.toggle('collapsed')?'1':'0';return true;
    case 'start':startDialog();return true;
    default:return false;
  }
}
function captionState(maximized){
  document.body.classList.toggle('windowed',!maximized);
  const button=$('#caption [data-command=maximize]');
  button.textContent=maximized?'\uE923':'\uE922';
  button.title=maximized?'Restore':'Maximize';
  button.setAttribute('aria-label',button.title);
}
function prepareDesign(){
  for(const button of document.querySelectorAll('#caption button')){
    const command=button.dataset.command;
    if(command!=='maximize'){
      button.title=command==='minimize'?'Minimize':'Close';
      button.setAttribute('aria-label',button.title);
    }
    button.onclick=()=>web.postMessage({action:'caption',command});
  }
  captionState(env.maximized);
  web.addEventListener('message',({data})=>{
    if(typeof data.maximized==='boolean')captionState(data.maximized);
  });
  document.body.classList.toggle('collapsed',!env.test&&localStorage.collapsed==='1');
  $('#tabPicker').insertAdjacentHTML('afterbegin',icon('down'));
  $('#openTabs').onchange=e=>handle('go',e.target.value);
  new ResizeObserver(fitTabs).observe($('#tabStrip'));
  new ResizeObserver(()=>{if(current==='home'&&fleet)drawSeries(selectedSeries)}).observe($('#screen'));
  document.addEventListener('keydown',e=>{
    if(e.key==='Enter'&&e.target.matches('tr[data-a],.network g[data-a]'))e.target.dispatchEvent(new MouseEvent('click',{bubbles:true}));
  });
}
async function captureStudio(screen){
  $('#toast').hidden=true;
  await api('captureUI',{screen});
}
async function inspectIcons(){
  const sheet=document.createElement('div');
  sheet.style.cssText='position:fixed;inset:0;z-index:500;display:grid;grid-template-columns:repeat(4,1fr);grid-auto-rows:1fr;background:#19191c;font-size:13px';
  sheet.innerHTML=Object.keys(glyphs).map(k=>'<div style="display:flex;align-items:center;color:#dddde1;padding:0 10px;justify-content:space-between"><span>'+icon(k)+' '+k+'</span><span style="color:#19191c;background:#f6f6f7;padding:7px">'+icon(k)+' '+k+'</span>'+icon(k).replace('class="symbol"','style="width:44px;height:44px"')+'</div>').join('');
  document.body.append(sheet);
  await captureStudio('icons');sheet.remove();
}
function focusRows(){
  document.querySelectorAll('tr[data-a],.network g[data-a]').forEach(n=>n.tabIndex=0);
}

function peWorkspace(m){
  const sections=m.sections.filter(s=>s.size>0);
  const items=sections.map((s,i)=>{
    const text=h(s.name)+' · '+h(s.file_offset);
    return '<button data-a="segment" data-v="'+h(s.file_offset)+'" title="'+text+'" aria-label="'+text+'" style="flex:'+s.size+'">'+(s.size/m.size>.12?h(s.name):'')+'</button>';
  });
  return '<div class="peStrip"><div class="segments">'+items.join('')+'</div><div class="keys">'+sections.map(s=>btn('segment',s.name+' '+s.file_offset,s.file_offset)).join('')+'</div></div>'+
    '<div class="bar peTools">'+btn('page','Hex','hex')+btn('page','Strings','strings')+btn('peInfo','Headers and signature','meta')+btn('peInfo','PDB / RTTI','debug')+btn('peInfo','Entropy','entropy')+btn('peInfo','Dependencies','deps')+btn('sbom','SBOM')+'</div>';
}
function peInfo(m,view){
  if(view==='meta')return popup('Headers and signature',properties(m.authenticode)+Object.entries({...m.headers,Version:m.versions}).map(([k,v])=>fold(k,properties(v))).join(''));
  if(view==='debug')return popup('PDB / RTTI',properties(m.toolchain||{})+pre(m.pdb||[])+table(['RTTI','Section','Offset'],(m.rtti||[]).map(r=>row([h(r.type),h(r.section),btn('hex',r.file_offset,Number(r.file_offset))]))));
  if(view==='deps')return popup('Direct dependencies'+' · '+m.dependencies.length,'<div class="tree">'+m.dependencies.map(d=>fold(d.library+' · '+d.symbols.length,pre(d.type+'\n'+d.symbols.join('\n')))).join('')+'</div>');
  const pts=m.entropy.map((n,i)=>i*800/Math.max(1,m.entropy.length-1)+','+(105-n*12)).join(' ');
  popup('Entropy'+' · 0–8 bit/byte · '+m.block+' B','<svg class="chart" viewBox="0 0 800 110"><polygon points="0,105 '+pts+' 800,105"/><polyline points="'+pts+'" fill="none" stroke-width="2"/></svg>');
}
function ruleEditor(){
  const area=$('#body');
  area.spellcheck=false;area.wrap='off';
  const lines=document.createElement('pre');
  lines.className='gutter';lines.setAttribute('aria-hidden','true');
  const wrapper=document.createElement('div');wrapper.className='sourceEdit';
  area.before(wrapper);wrapper.append(lines,area);
  function number(){lines.textContent=Array.from({length:area.value.split('\n').length},(_,i)=>String(i+1)).join('\n');lines.scrollTop=area.scrollTop}
  number();area.addEventListener('input',number);
  area.addEventListener('scroll',()=>lines.scrollTop=area.scrollTop);
}
function archiveView(){
  const kinds=[...new Set(state.reports.map(r=>r.kind))].sort();
  return heading('Reports','',btn('crash','Import crash')+btn('start','New analysis','','primary'))+
    '<div class="pane"><div class="finder archive">'+icon('search')+'<input id="archiveQuery" placeholder="'+'Find report'+'">'+
    '<select id="archiveKind">'+opt('','All types')+options(kinds)+'</select>'+
    '<select id="order">'+opt('new','Newest first')+opt('old','Oldest first')+opt('title','By name')+'</select></div>'+
    '<div id="archiveList">'+reportList(state.reports)+'</div></div>';
}
function filterArchive(){
  const q=$('#archiveQuery').value.toLowerCase(),kind=$('#archiveKind').value;
  const rs=state.reports.filter(d=>(!kind||d.kind===kind)&&(d.kind+' '+d.title).toLowerCase().includes(q));
  if($('#order').value==='old')rs.reverse();
  if($('#order').value==='title')rs.sort((a,b)=>a.title.localeCompare(b.title));
  $('#archiveList').innerHTML=rs.length?reportList(rs):'<div class="empty">'+'No results'+'</div>';
  focusRows();
}
function editPreferences(){
  const field=(title,key,list)=>'<div><label for="'+key+'">'+title+'</label><select id="'+key+'">'+list.map(([id,text])=>opt(id,text,prefs[key])).join('')+'</select></div>';
  popup('Settings',
    '<div class="fields">'+field('Theme','theme',[['dark','Graphite'],['light','Light']])+
    field('Pinned panel','side',[['right','Right'],['left','Left'],['bottom','Bottom']])+'</div>'+
    '<div class="fields"><div><label for="shortcut">'+'Command palette'+'</label><input id="shortcut" value="'+h(prefs.shortcut||'Ctrl+Shift+P')+'"></div>'+
    '<div><label for="searchkey">'+'Global search'+'</label><input id="searchkey" value="'+h(prefs.searchkey||'Ctrl+K')+'"></div></div>'+
    '<div class="options">'+btn('dense','Compact mode','',document.body.classList.contains('dense')?'active':'')+btn('window','New window')+'</div>'+
    '<div class="flex">'+btn('apply','Save','','primary right')+'</div>');
}
function entryList(items){
  if(!items.length)return '<div class="empty">'+icon('notes')+'No entries yet.'+'</div>';
  return '<div class="pane journal">'+items.map(x=>'<div class="line">'+icon(x.kind==='Rule'?'rules':'notes')+'<div>'+btn('edit',x.title,x.id)+'<small>'+h(x.type||x.kind)+' · '+stamp(x.created)+' UTC · '+x.attachments.length+' files'+'</small></div>'+tag(x.verdict||x.status)+btn('history','v'+x.rev,x.id)+'</div>').join('')+'</div>';
}
function projectList(){
  return heading('Projects','',btn('restore','Import .tgproject')+btn('create','New project','','primary'))+
    '<div class="pane projectList">'+state.projects.map(p=>'<button data-a="project" data-v="'+h(p.id)+'" class="'+(p.id===project?'active':'')+'">'+icon('projects')+'<b>'+h(p.name)+'</b>'+icon(p.id===project?'check':'right')+'</button>').join('')+'</div>'+
    box('Export current project','<p>'+'Check paths, command lines and attachments before sharing.'+'</p>'+bar(btn('bundle','Project archive')+btn('paper','Article HTML + MD')+btn('pdf','PDF')));
}
document.addEventListener('input',e=>{
  if(['archiveQuery','archiveKind','order'].includes(e.target.id))filterArchive();
});
