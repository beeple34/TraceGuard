'use strict';
const proPages={
 crashes:()=>heading('Crash analysis','CRASH FORENSICS',btn('sample','Demo dump')+btn('crash','Import crash','','primary')+btn('groups','Group crashes'))+
   box('Compare builds','<p>Specify the build on import. Signatures are compared in the order each version was first imported. Review each new signature.</p>'+list(state.reports.filter(d=>['Crash','Crash groups','Regression'].includes(d.kind)))),
 telemetry:()=>heading('Telemetry','ETW   /   WINDOWS EVENT LOG',btn('eventlog','Open ETL / EVTX / XML','','primary'))+
   box('Logs',list(state.reports.filter(d=>d.kind==='Event log')))+box('Compare logs',pair('compare',['Event log'])),
 fleet:()=>heading('Performance','MSYS2   /   WINDOWS X64')+'<div id="fleet"></div>',
 jobs:()=>heading('Background tasks','STUDIO   /   SESSION')+jobsView()
};
Object.assign(pages,{
 crashes:['Crash analysis','M2 12h5l4-9 3 18 4-9h4'],
 telemetry:['Telemetry','M3 19V5M7 17v-6m5 6V3m5 14V8m4 11H3'],
 fleet:['Performance','M3 18a10 10 0 1 1 18 0H3M12 14l5-6'],
 jobs:['Tasks','M4 5h16M4 12h16M4 19h16']});
const jobs=[],prefs=JSON.parse(localStorage.studioPrefs||'{}');
let fleet,dragTab,pluginList=[];
const actions=[['home','Overview'],['reports','Reports'],['graph','Graph'],['binary','PE explorer'],['events','Sysmon events'],['crashes','Crash analysis'],['telemetry','Telemetry'],['notes','Notebook'],['fleet','Performance'],['rules','Rules'],['projects','Projects'],['jobs','Tasks'],['lab','Experiments']];
function appearance(){
  document.documentElement.classList.toggle('light',prefs.theme==='light'&&prefs.appearanceVersion===31);
  document.body.classList.toggle('flip',prefs.side==='left');
  document.body.classList.toggle('stack',prefs.side==='bottom');
}
async function resumeStudio(){
  if(prefs.appearanceVersion!==31)prefs.theme='dark';
  appearance();
  const old=env.test?{}:JSON.parse(localStorage.workspace||'{}');
  await restoreWorkspace(old);
}
async function restoreWorkspace(old){
  if(old.project&&state.projects.some(p=>p.id===old.project)){project=old.project;await refresh()}
  tabs=(old.tabs||['home']).filter(k=>Object.hasOwn(pages,k)||report(k));
  if(!tabs.includes('home'))tabs.unshift('home');
  await go(tabs.includes(old.current)?old.current:'home');
  if(old.pin&&report(old.pin))pin(await api('open',{id:old.pin}));
}
function saveSession(){
  if(!env.test)localStorage.workspace=JSON.stringify({project,current,tabs,pin:$('#pinned').dataset.id});
}
async function mounted(){
  saveSession();
  focusRows();
  if(current==='home'){
    fleet=fleet||await api('performance');
    drawSeries(selectedSeries);
  }
  if(current==='fleet'){
    fleet=fleet||await api('performance');
    const f=fleet;
    $('#fleet').innerHTML=cards([['Tools',f.tools,f.groups+' families'],['Builds',f.builds,'SHA-256'],['Launches',f.runs,'--version'],['Observations DLL',f.dll,'Windows + MSYS2']])+
      box('Held-out families',table(['Family','Runs','DLL','Unseen','Outside imports'],Object.entries(f.held).map(([k,x])=>row([h(k),x.runs,x.total,x.unseen,x.outside_imports])))+pre(f.scores))+
      box('Build medians',bar('<select id="tool">'+[...new Set(f.results.map(x=>x.tool))].sort().map(k=>opt(k,k,'cat')).join('')+'</select>')+'<div id="perf"></div>');
    performanceView();
  }
  
}
function performanceView(){
  const data=fleet.results.filter(r=>r.tool===$('#tool').value);
  $('#perf').innerHTML=['wall_ms','cpu_ms','peak_bytes'].map((k,i)=>{
    const max=Math.max(...data.map(x=>x[k]),1);
    return '<h3>'+['Wall time · ms','CPU · ms','Peak working set · MiB'][i]+'</h3>'+data.map(x=>'<div class="metric" title="'+h(x.exe)+'">'+h(x.package.split('-x86')[0])+'<strong>'+(x[k]/(i===2?1048576:1)).toFixed(2)+'</strong></div><div class="meter"><div style="width:'+100*x[k]/max+'%"></div></div>').join('');
  }).join('')+fold('SHA-256',pre(data));
}
function graphTools(){
  return bar('<input id="filterGraph" placeholder="Search"><select id="kindGraph"><option value="">All</option>'+[...new Set([...state.items,...state.reports].map(x=>x.kind))].map(k=>opt(k,k)).join('')+'</select><label class="flex" style="margin:0">'+'Zoom'+'<input id="zoom" type="range" min="60" max="220" value="100"></label>');
}
function updateGraph(){
  const q=$('#filterGraph').value.toLowerCase(),kind=$('#kindGraph').value;
  document.querySelectorAll('.network svg').forEach(el=>{
    const id=el.querySelector('g:last-child').dataset.v;
    const d=item(id)||report(id);
    el.style.display=(el.textContent.toLowerCase().includes(q)&&(!kind||d.kind===kind))?'block':'none';
    el.style.width=$('#zoom').value+'%';
  });
}
function extraReport(d){
  const m=d.evidence;
  if(d.kind==='Crash groups')return box('Build comparison',bar(btn('rates','Crash rates'))+table(['Signature',...m.versions.map(h)],d.rows.map((r,i)=>row([h(r.name),...m.versions.map(v=>h(r.detail.counts[v]))],'row',i))));
  if(d.kind==='Crash'){
    const regions=d.rows.map((r,i)=>({...r,i})).filter(r=>r.status==='Region');
    return bar(tag(m.build)+tag(m.symbol_status||'JSON'))+fold('Registers',pre(m.registers||{}))+
      fold('Memory map · '+regions.length,'<div class="regions">'+regions.map(r=>'<button data-a="row" data-v="'+r.i+'" class="'+h(r.info)+'" title="'+h(r.name+' · '+r.info+' · '+r.detail.bytes)+'"></button>').join('')+'</div><small>Commit · Reserve · Free</small>')+
      bar(['Frame','Thread','Region','Event',''].map(k=>btn('filterType',k||'All',k)).join(''));
  }
  if(['Event log','Timeline'].includes(d.kind)){
    const buckets=new Map();
    for(const [i,r] of d.rows.entries()){
      const key=(r.detail.utc||'?').slice(0,19);
      if(!buckets.has(key))buckets.set(key,{i,n:0});
      buckets.get(key).n++;
    }
    const max=Math.max(...[...buckets.values()].map(x=>x.n),1);
    return fold('Events per second','<div class="histogram">'+[...buckets].map(([s,x])=>'<button title="'+h(s)+' · '+x.n+'" data-a="row" data-v="'+x.i+'" style="height:'+Math.max(4,x.n*96/max)+'px"></button>').join('')+'</div>');
  }
  return '';
}
const snippets={
 template:'# Research question\n\n## Method\n\n## Evidence\n\n## Results\n\n## Limitations\n',
 table:'| Build | Count |\n| --- | ---: |\n| A | 0 |\n| B | 0 |\n',
 chart:'~~~chart\nA | 10\nB | 20\n~~~\n',
 math:'~~~math\nF_1 = \\frac{2 P R}{P + R}\n~~~\n'
};
function noteTools(x){
  return bar(Object.keys(snippets).map(k=>btn('insert',k,k)).join(''))+
    '<label>Confidence, %</label><input id="confidence" type="number" min="0" max="100" value="'+h(x.confidence??0)+'">'+fold('References','<textarea id="references" maxlength="6000">'+h(x.references)+'</textarea>');
}
function jobsView(){
  return box('Session',jobs.slice().reverse().map(x=>bar(tag(x.status)+h(x.action)+' '+h(x.time)+' '+(x.id&&x.project===project?link(x.id):h(x.error||'')))).join('')||'<p>—</p>');
}
function schedule(action,args={}){
  const job={action,project,status:'Running',time:new Date().toLocaleTimeString()};
  jobs.push(job);modal.close();notice('Task started');
  api(action,args).then(async d=>{
    job.status='Done';job.id=d.id;
    if(project===job.project){await refresh();notice(d.title+' · '+job.status);if(!modal.open&&['jobs','crashes','lab','telemetry','reports','home'].includes(current))await go(current)}
  }).catch(e=>{job.status='Error';job.error=e.message;notice(e.message);if(current==='jobs')$('#screen').innerHTML=proPages.jobs()});
}
function pin(d){
  const el=$('#pinned');el.hidden=false;el.dataset.id=d.id;
  el.innerHTML=bar(btn('unpin','×')+btn('dock','⇄')+link(d.id))+box(d.kind,'<p>'+h(d.summary)+'</p>'+d.rows.slice(0,500).map(r=>fold(r.name,pre(r.detail))).join('')+(d.rows.length>500?tag('500 / '+d.rows.length):''));
  saveSession();
}
function unpin(){const el=$('#pinned');el.hidden=true;el.innerHTML='';delete el.dataset.id;saveSession()}
const settings=editPreferences;
async function proAction(a,v){
  switch(a){
    case 'pin':pin(doc);break;
    case 'unpin':unpin();break;
    case 'dock':prefs.side=({left:'bottom',bottom:'right',right:'left'})[prefs.side||'right'];appearance();localStorage.studioPrefs=JSON.stringify(prefs);break;
    case 'settings':settings();break;
    case 'window':await api('window');break;
    case 'apply':{
      const keys=['shortcut','searchkey'].map(k=>$('#'+k).value);
      if(keys[0]===keys[1]||keys.some(k=>!/^Ctrl\+(Shift\+)?[A-Z]$/.test(k)))throw Error('Use two different keys, e.g. Ctrl+K and Ctrl+Shift+P');
      for(const k of ['theme','side','shortcut','searchkey'])prefs[k]=$('#'+k).value;
      prefs.appearanceVersion=31;localStorage.studioPrefs=JSON.stringify(prefs);saveSession();location.reload();break;
    }
    case 'palette':case 'find':
      popup('Commands and search',bar('<input id="global" placeholder="Search">'+btn('lookup','Search'))+'<div id="commands">'+actions.map(([k,name])=>bar(btn('goto',name,k))).join('')+'</div>');$('#global').focus();break;
    case 'lookup':{
      const r=await api('search',{query:$('#global').value});
      $('#commands').innerHTML=r.matches.map(x=>bar(tag(x.kind)+btn(x.rev?'edit':'goto',x.title,x.id))).join('')||'0';break;
    }
    case 'goto':modal.close();await go(v);break;
    case 'insert':{const el=$('#body');el.setRangeText('\n'+snippets[v]+'\n',el.selectionStart,el.selectionEnd,'end');el.focus();break}
    case 'pdf':case 'csv':notice((await api(a,{id:doc?.id})).file);break;
    case 'plugins':{
      pluginList=(await api('plugins')).items;
      popup('Plugins',pluginList.map((p,i)=>box(p.title,tag('API '+p.api+' · '+p.permission)+pre(p.sha)+btn('grant','Allow once',i))).join(''));break;
    }
    case 'grant':{const p=pluginList[+v];await result('plugin',{plugin:p.id,approved:p.sha,id:doc.id});break}
    case 'segment':await filePage('hex',Number(v));break;
    case 'filterType':$('#search').value=v?'"status":"'+v+'"':'';populate();break;
    case 'sample':case 'repeat':case 'study':schedule(a,{id:doc?.id});break;
    case 'crash':popup('Import crash','<label>Build</label><input id="build" maxlength="100"><label><input id="online" type="checkbox"> Microsoft Symbol Server · Download and cache public PDBs</label><p>Place local PDBs in the symbols folder next to TraceGuard.exe.</p>'+bar(btn('openCrash','DMP / JSON')));break;
    case 'openCrash':{
      const f=await pick('Crash','Crash|*.dmp;*.mdmp;*.json');if(f)schedule('crash',{files:[f.token],build:$('#build').value,online:$('#online').checked});break;
    }
    case 'rates':
      popup('Crash rates','<p>'+'One dump per failure. Count all launches including failures.'+'</p>'+[0,1].map(i=>'<label>'+(i?'After':'Before')+'</label><select id="side'+i+'">'+options(doc.evidence.versions,doc.evidence.versions[i])+'</select><input id="total'+i+'" type="number" min="1" placeholder="Launches">').join('')+bar(btn('regression','Compare')));break;
    case 'regression':await result(a,{exposures:[0,1].map(i=>({build:$('#side'+i).value,launches:Number($('#total'+i).value)}))});break;
    case 'groups':case 'lineage':await result(a);break;
    case 'eventlog':{const f=await pick('Windows Event Log','Events|*.etl;*.evtx;*.xml');if(f)schedule(a,{files:[f.token]});break}
    case 'similarity':await result(a,{left:$('#left').value,right:$('#right').value});break;
    default:return false;
  }
  return true;
}

document.addEventListener('keydown',e=>{
  if(modal.open){
    if(e.key==='Enter'&&e.target.id==='global'){e.preventDefault();handle('lookup')}
    return;
  }
  const key=(e.ctrlKey?'Ctrl+':'')+(e.shiftKey?'Shift+':'')+e.code.replace(/^Key/,'');
  if(key===(prefs.shortcut||'Ctrl+Shift+P')||key===(prefs.searchkey||'Ctrl+K')){
    e.preventDefault();handle('palette');
  }
});
document.addEventListener('input',e=>{
  if(['filterGraph','zoom','kindGraph'].includes(e.target.id))updateGraph();
  if(e.target.id==='global')document.querySelectorAll('#commands .bar').forEach(x=>x.hidden=!x.textContent.toLowerCase().includes(e.target.value.toLowerCase()));
  if(e.target.id==='tool')performanceView();
});
$('#tabs').addEventListener('dragstart',e=>{dragTab=e.target.closest('button')?.dataset.v;e.dataTransfer.setData('text/plain',dragTab)});
for(const el of [$('#tabs'),$('#dock')]){
  el.addEventListener('dragover',e=>{if(dragTab)e.preventDefault()});
  el.addEventListener('drop',async e=>{
    e.preventDefault();const k=dragTab;dragTab=null;
    if(!tabs.includes(k))return;
    if(el.id==='dock'){if(report(k))pin(await api('open',{id:k}));return}
    const to=e.target.closest('button')?.dataset.v;
    if(!to||to===k)return;
    const pos=tabs.indexOf(to);
    tabs.splice(tabs.indexOf(k),1);tabs.splice(pos,0,k);nav();saveSession();
  });
}
document.addEventListener('dragend',()=>dragTab=null);
async function checkPro(ok,pe,timeline){
  await go(pe.id,pe);
  ok('PE map',$('.segments button'));pin(pe);ok('dock',!$('#pinned').hidden);unpin();
  ok('search',(await api('search',{query:'probe1.exe'})).matches.length);
  const x=await api('plugins'),p=x.items.find(x=>x.id==='overview');
  ok('plugin',(await api('plugin',{plugin:p.id,approved:p.sha,id:timeline.id})).rows.length);
  ok('csv',(await api('csv',{id:timeline.id})).file.endsWith('.csv'));
  const d=await result('sample');
  ok('dump',d.evidence.registers.rip&&d.evidence.events.length===3&&$('.regions button'));
  ok('group',(await api('groups')).rows.length);
  ok('notebook',(await api('markdown',{text:snippets.math+snippets.table+snippets.chart})).html.includes('<mfrac>'));
  ok('pdf',(await api('pdf')).file.endsWith('.pdf'));
  await go('fleet');ok('performance',$('#perf .meter'));
  await go('graph');$('#zoom').value=150;updateGraph();ok('zoom',$('.network svg').style.width==='150%');
  const remembered={project,current,tabs:tabs.slice(),pin:pe.id};
  await restoreWorkspace(remembered);ok('restore',current==='graph'&&$('#pinned').dataset.id===pe.id);unpin();
  await go('home');ok('English',$('h1').textContent==='Research overview');
}
