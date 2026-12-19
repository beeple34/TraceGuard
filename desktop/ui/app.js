'use strict';
const $=s=>document.querySelector(s), web=window.chrome.webview, pending=new Map(), modal=$('#modal');
let seq=0,project='default',state,env,corpus,current='home',tabs=['home'],doc,index=0,timer,editor,files=[],notifyTimer;
const sources=new Map();
function api(action,args={}){
  return new Promise((resolve,reject)=>{
    pending.set(++seq,{resolve,reject}); if(action!=='captureUI')$('#busy').hidden=false;
    web.postMessage({...args,action,project,seq});
  });
}
web.addEventListener('message',({data:{seq,value,error}})=>{
  const p=pending.get(seq); if(!p)return;
  pending.delete(seq); $('#busy').hidden=!pending.size;
  if(error)p.reject(Error(error));else p.resolve(value);
});
const h=x=>String(x??'').replace(/[<>"'&]/g,c=>({'<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','&':'&amp;'}[c]));
const btn=control;
const opt=(v,t,sel)=>'<option value="'+h(v)+'" '+(v===sel?'selected':'')+'>'+h(t)+'</option>';
const options=(list,sel)=>list.map(x=>opt(x,x,sel)).join('');
const box=(t,b)=>'<div class="box"><h2>'+h(t)+'</h2>'+b+'</div>';
const bar=b=>'<div class="bar">'+b+'</div>';
const pre=v=>'<pre>'+h(typeof v==='string'?v:JSON.stringify(v,null,2))+'</pre>';
const fold=(t,b)=>'<details><summary>'+h(t)+'</summary>'+b+'</details>';
const tag=t=>'<span class="tag '+(['Review','Removed','Rejected','False positive','Hypothesis'].includes(t)?'warn':['Match','Reproduced','Verified','Observed'].includes(t)?'good':'')+'">'+h(t)+'</span>';
const heading=(t,s,b='')=>'<div class="heading"><h1>'+h(t)+'</h1><div class="flex">'+b+'</div></div>';
const cards=ls=>'<div class="cards">'+ls.map(([t,v,d])=>'<div class="card"><small>'+h(t)+'</small><b>'+h(v)+'</b><small>'+h(d)+'</small></div>').join('')+'</div>';
const table=(heads,rows)=>'<table><thead><tr>'+heads.map(t=>'<th>'+h(t)+'</th>').join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table>';
const row=(cols,a='',v='')=>'<tr '+(a?'data-a="'+a+'" data-v="'+h(v)+'"':'')+'>'+cols.map(c=>'<td>'+c+'</td>').join('')+'</tr>';
const pct=n=>n==null?'—':(100*n).toFixed(2)+'%';
const short=s=>String(s||'').split(/[\\/]/).pop();
const pick=(title,filter='All files|*.*')=>api('pick',{title,filter});
const peFilter='Windows x64|*.exe;*.dll;*.sys|All files|*.*',logFilter='Sysmon|*.xml;*.evtx';
function notice(s){
  clearTimeout(notifyTimer);const el=modal.open?$('#err'):$('#toast');
  el.textContent=s;el.hidden=false;notifyTimer=setTimeout(()=>el.hidden=true,7000);
}
function popup(t,b){
  modal.innerHTML='<div class="heading"><h2>'+h(t)+'</h2>'+btn('close','Close')+'</div><div id="err" class="alert" hidden></div>'+b;
  if(!modal.open)modal.showModal();modal.scrollTop=0;
}
const pages={
 home:['Overview','M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z'],
 reports:['Reports','M4 3h16v18H4z M8 8h8M8 12h8M8 16h5'],
 notes:['Notebook','M5 3h14v18H5z M3 7h4M3 12h4M3 17h4M11 8h5'],
 graph:['Graph','M3 9h6v6H3zM15 3h6v6h-6zM15 15h6v6h-6z M9 12l6-6M9 12l6 6'],
 binary:['PE explorer','M7 5l-5 7 5 7M17 5l5 7-5 7M14 3l-4 18'],
 events:['Sysmon events','M2 12h5l3-9 4 18 3-9h5'],
 rules:['Rules','M4 4h16v10l-8 7-8-7zM8 11l3 3 5-6'],
 lab:['Experiments','M8 3h8M10 3v7L3 21h18l-7-11V3M7 15h10'],
 projects:['Projects','M2 5h8l2 3h10v12H2z']
};
const report=id=>state.reports.find(r=>r.id===id), item=id=>state.items.find(i=>i.id===id);
const link=id=>btn('go',report(id)?.title||id,id);
const nav=shellNav, list=reportList;
const entries=entryList;
function stats(){
  const c=corpus.counts;
  return cards([['Tools',corpus.tools.length,'GNU Coreutils · 2 versions'],['Launches',corpus.launches,corpus.calibration+' for calibration'],['DLL loads',corpus.modules,c.total+' in evaluation'],['Median',corpus.median_ms.toFixed(1)+' ms','per launch']]);
}
function rates(){
  const c=corpus.counts;
  return box('False positives', [['Import table',c.imports],['First release profile',c.first],['Per-release profile',c.scoped]].map(([t,n])=>'<div class="metric">'+t+'<strong>'+n+' · '+pct(n/c.total)+'</strong></div><div class="meter"><div style="width:'+100*n/c.total+'%"></div></div>').join('')+'<small>This sample contains only normal local DLL loads. It cannot measure recall.</small>');
}
function graph(){
  const nodes=[...state.items,...state.reports];
  if(!nodes.length)return box('Sources','<p>Reports and linked notes will appear here.</p>');
  const map=new Map(nodes.map(x=>[x.id,x]));
  function node(x,pos,y){
    const meta=x.kind+(x.rev?' · v'+x.rev+' · '+x.status+(x.confidence!=null?' · '+x.confidence+'%':''):'');
    return '<g data-a="'+(x.rev?'edit':'go')+'" data-v="'+h(x.id)+'" transform="translate('+pos+' '+y+')"><title>'+h(x.title)+' · '+h(meta)+'</title><rect width="280" height="48"/>'+
      '<foreignObject x="10" width="260" height="48"><div class="nodeLabel"><span>'+h(meta)+'</span><span>'+h(x.title)+'</span></div></foreignObject></g>';
  }
  const spans=nodes.map(x=>{
    const refs=(x.links||[]).map(id=>map.get(id)).filter(Boolean);
    const height=60*Math.max(1,refs.length);
    return '<svg viewBox="0 0 740 '+height+'">'+refs.map((r,i)=>'<path d="M288 '+height/2+' C370 '+height/2+' 370 '+(30+60*i)+' 452 '+(30+60*i)+'" fill="none" stroke="#527b91"/>'+node(r,452,i*60+6)).join('')+node(x,8,height/2-24)+'</svg>';
  });
  return box('Entries and reports on the left, sources on the right','<div class="graph network">'+spans.join('')+'</div>');
}
const home=overview;
const selector=(id,kinds)=>'<select id="'+id+'">'+state.reports.filter(d=>kinds.includes(d.kind)).map(d=>opt(d.id,d.title+' · '+d.created.slice(0,16).replace('T',' '))).join('')+'</select>';
function pair(action,kinds){
  return bar(selector('left',kinds)+selector('right',kinds)+btn(action,'Compare'));
}
function page(){
  if(proPages[current])return proPages[current]();
  switch(current){
    case 'home':return home();
    case 'reports':return archiveView();
    case 'projects':return projectList();
    case 'notes':return heading('Notebook','MARKDOWN   /   VERSIONS',btn('new','New note','Note','primary'))+entries(state.items.filter(x=>x.kind!=='Rule'));
    case 'graph':return heading('Graph','PROJECT   /   SOURCES')+graphTools()+graph();
    case 'binary':return heading('PE explorer','AMD64   /   STATIC ANALYSIS',btn('scan','Sample EXE','demo')+btn('pe','Compare builds')+btn('scan','Open EXE / DLL','','primary'))+box('Jaccard · PE',pair('similarity',['Inspector'])+btn('lineage','File history'))+box('History',list(state.reports.filter(r=>r.kind==='Inspector'||r.kind.includes('PE'))));
    case 'events':return heading('Sysmon events','OFFLINE   /   1 · 5 · 7',btn('timeline','Demo')+btn('logs','Compare DLL logs')+btn('timeline','Import log','pick','primary'))+box('Behavior comparison',pair('compare',['Timeline']))+box('Baseline profiles',bar('<select id="base">'+state.items.filter(x=>x.kind==='Baseline').map(x=>opt(x.links[0],x.title)).join('')+'</select>'+selector('observed',['Timeline'])+btn('against','Check'))+'<small>Open a timeline to save a profile.</small>')+list(state.reports.filter(r=>['Timeline','Sysmon','Behavior diff'].includes(r.kind)));
    case 'rules':return heading('Rules','DETECTION',btn('new','+ Sigma','Sigma','primary')+btn('new','+ YARA','YARA'))+box('Compare hits on the same input',pair('ruleDiff',['Alerts']))+entries(state.items.filter(x=>x.kind==='Rule'))+list(state.reports.filter(r=>r.kind==='Alerts'));
    case 'lab':return heading('Experiments','CONTROLLED RUNS',btn('study','Run DLL experiment','','primary'))+box('Teaching builds',list(state.reports.filter(r=>['Study','Benchmark','Reproducibility'].includes(r.kind))))+stats()+rates()+box('Coreutils version changes',table(['Tool','Changed DLLs','Output digests'],corpus.tools.map(x=>row([h(x.name),h(x.changed.join(', ')),h(x.output_variants)])))+pre(corpus.sha256));
    default:return details();
  }
}

function processes(){
  const nodes=new Map();
  doc.rows.forEach(({detail:d},i)=>{
    const prefix=(d.machine||'')+'/',key=prefix+(d.process_guid||'event'+i);
    if(!nodes.has(key))nodes.set(key,{label:short(d.application)+' · '+(d.pid||'?'),i,loads:[],kids:[]});
    const n=nodes.get(key);
    if(d.parent_guid)n.parent=prefix+d.parent_guid;
    if(d.module)n.loads.push(btn('row',short(d.module),i));
  });
  const seen=new Set(), roots=[];
  for(const n of nodes.values()){
    const p=nodes.get(n.parent);if(p)p.kids.push(n);else roots.push(n);
  }
  function draw(n,depth=0){
    if(seen.has(n)||depth>64)return '';
    seen.add(n);return '<div class="tree">'+btn('row',n.label,n.i)+bar(n.loads.join(''))+n.kids.map(k=>draw(k,depth+1)).join('')+'</div>';
  }
  return fold('Process tree and DLL history',[...roots,...nodes.values()].map(n=>draw(n)).join(''))+
    bar(btn('play','▶ Play')+'<input id="seek" type="range" min="0" max="'+Math.max(0,doc.rows.length-1)+'" value="0">'+btn('new','Save baseline','Baseline'));
}
function matrix(m){
  return '<div class="matrix">'+['tp','fp','fn','tn'].map(k=>'<span class="'+(k[0]==='t'?'good':'warn')+'">'+k.toUpperCase()+' '+h(m[k])+'</span>').join('')+'</div>'+table(['Precision','Recall','F1','FPR'],[row([m.precision,m.recall,m.f1,m.false_positive_rate].map(pct))]);
}
const details=reportPage;
let filtered=[];
function populate(start=0){
  const q=$('#search').value.toLowerCase();
  filtered=doc.rows.map((r,i)=>i).filter(i=>!q||JSON.stringify(doc.rows[i]).toLowerCase().includes(q));
  $('#rows').innerHTML=table(['№','Type','Observation'],filtered.slice(start,start+200).map(i=>{
    const r=doc.rows[i];return row([i+1,tag(r.status),h(r.name)+'<small>'+h(r.info)+'</small>'],'row',i);
  }))+bar((start?btn('chunk','Previous',start-200):'')+(start+200<filtered.length?btn('chunk','Next',start+200):'')+h(filtered.length));
  focusRows();$('#rows').scrollTop=0;
  if(filtered.length)selectRow(filtered[start]);else $('#detail').textContent='No results';
}
function selectRow(i){
  const r=doc.rows[i];if(!r)return;
  index=i;
  let tr=$('#rows tr[data-v="'+i+'"]');
  if(!tr){
    if(!filtered.includes(i)){$('#search').value='';populate()}
    populate(Math.floor(filtered.indexOf(i)/200)*200);
    tr=$('#rows tr[data-v="'+i+'"]');
  }
  $('#rows .chosen')?.classList.remove('chosen');tr.classList.add('chosen');$('#detail').scrollTop=0;
  const pane=$('#rows'),bounds=pane.getBoundingClientRect(),line=tr.getBoundingClientRect();
  if(line.top<bounds.top+28)pane.scrollTop+=line.top-bounds.top-30;
  else if(line.bottom>bounds.bottom)pane.scrollTop+=line.bottom-bounds.bottom;
  if($('#seek'))$('#seek').value=i;
  $('#detail').innerHTML=bar(tag(r.status)+(doc.kind==='Alerts'?btn('new','Assess','Assessment'):''))+'<h2>'+h(r.name)+'</h2><p>'+h(r.info)+'</p>'+
    (doc.kind==='Benchmark'?matrix(r.detail):'')+
    (doc.kind==='Crash groups'?bar(r.detail.links.map(link).join('')):'')+
    (doc.kind==='Provenance'?link(r.detail.id):'')+
    (doc.kind==='Alerts'?'<p>'+h(r.detail.matched_query?'Event # '+(r.detail.index+1)+' matches the Sigma query.':'A YARA rule matched. String IDs and file offsets in bytes are listed below.')+'</p>':'')+properties(r.detail);
}
async function filePage(mode,offset=0,query=''){
  let token=sources.get(doc.id);
  if(!token){const f=await pick('Select the original file',peFilter);if(!f)return;token=f.token}
  let d;
  try{d=await api('page',{files:[token],id:doc.id,mode,offset,query})}catch(e){sources.delete(doc.id);throw e}
  sources.set(doc.id,token);
  if(mode==='hex'){
    let lines=[];
    for(let i=0;i<d.hex.length;i+=32){
      const bytes=d.hex.slice(i,i+32).match(/../g);
      lines.push((offset+i/2).toString(16).padStart(8,'0')+'  '+bytes.join(' ').padEnd(48)+' '+bytes.map(b=>{const n=parseInt(b,16);return n<32||n>126?'.':String.fromCharCode(n)}).join(''));
    }
    popup('Hex · file offset',bar('<input id="offset" value="0x'+offset.toString(16)+'">'+btn('jump','Jump')+(offset?btn('hex','Previous',Math.max(0,offset-1024)):'')+(offset+1024<d.size?btn('hex','Next',offset+1024):''))+'<pre class="hex">'+lines.join('\n').split('\n').map(h).join('\n')+'</pre>');
  }else popup('ASCII / UTF-16LE · file offset',bar('<input id="query" placeholder="Substring" value="'+h(query)+'">'+btn('strings','Search',0)+(d.next!=null?btn('strings','Next',d.next):''))+table(['Offset','Type','Text'],d.items.map(x=>row([btn('hex','0x'+x.offset.toString(16),x.offset),h(x.encoding),h(x.text)]))));
}
function edit(x){
  editor=x;files=[];
  const rule=x.kind==='Rule',assessment=x.kind==='Assessment';
  popup((x.type||x.kind)+' · '+(x.rev?'v'+x.rev:'New entry'),
    '<div class="fields"><div><label>Title</label><input id="title" maxlength="180" value="'+h(x.title)+'"></div><div><label>Status</label><select id="status">'+options(state.states,x.status)+'</select></div></div>'+
    (rule?'<label>Priority in TraceGuard</label><select id="level">'+options(['low','medium','high','critical'],x.level||'medium')+'</select>':'')+
    (assessment?'<label>Assessment</label><select id="verdict">'+options(['Unresolved','False positive','True positive'],x.verdict)+'</select>':'')+
    (rule?'':noteTools(x))+
    '<label>'+(rule?'Rule text':'Markdown')+'</label><textarea id="body" maxlength="32000" class="'+(rule?'codeedit':'')+'">'+h(x.body)+'</textarea>'+
    (x.kind==='Note'?'<label>Reports · Hold Ctrl to select multiple</label><select multiple id="links">'+state.reports.map(r=>opt(r.id,r.title,x.links.includes(r.id)?r.id:null)).join('')+'</select>':bar(x.links.map(id=>btn('source',report(id)?.title||id,id)).join('')))+
    (rule&&x.type==='Sigma'?'<label>Log to check</label>'+selector('inputLog',['Timeline','Sysmon']):'')+
    bar(btn('save','Save','','primary')+(rule?btn('validate','Syntax')+btn('testRule','Run'):btn('md','Preview'))+btn('attach','+ Attachment'))+
    '<div id="attached">'+(x.attachments||[]).map(f=>btn('attachment',f.name,f.sha256)).join('')+'</div><div id="preview"></div>');
  if(rule)ruleEditor();
}
async function refresh(){state=await api('state')}
function stop(){clearInterval(timer);timer=null;if($('#screen [data-a="play"]'))$('#screen [data-a="play"]').textContent='▶ Play'}
async function go(k,loaded=null){
  stop();
  doc=pages[k]?null:loaded||await api('open',{id:k});
  current=k;if(!tabs.includes(k))tabs.push(k);nav();$('#screen').innerHTML=page();$('#screen').scrollTo(0,0);
  if(doc)populate();
  await mounted();
}
async function result(a,args={}){
  const d=await api(a,args);if(a==='scan')sources.set(d.id,args.files[0]);
  modal.close();await refresh();await go(d.id,d);return d;
}
async function change(id){
  unpin();project=id;tabs=['home'];sources.clear();modal.close();await refresh();await go('home');
}

async function act(a,v){
  if(a!=='play')stop();
  if(modal.open&&modal.querySelector('.tools')&&a!=='close')modal.close();
  if(designAction(a,v)||await proAction(a,v))return;
  switch(a){
    case 'go':return go(v);
    case 'close':return modal.close();
    case 'drop':tabs=tabs.filter(k=>k!==v);if(current===v)return go(tabs.at(-1));return nav();
    case 'dense':document.body.classList.toggle('dense');modal.querySelector('[data-a=dense]').classList.toggle('active',document.body.classList.contains('dense'));localStorage.dense=document.body.classList.contains('dense')?'1':'0';return;
    case 'project':return change(v);
    case 'create':return popup('New project','<input id="name" maxlength="80" placeholder="Title">'+bar(btn('createNow','Create','','primary')));
    case 'createNow':return change((await api('create',{name:$('#name').value})).id);
    case 'restore':{
      const f=await pick('Project archive','TraceGuard|*.tgproject');if(f)return change((await api('restore',{files:[f.token]})).id);return;
    }
    case 'export':case 'sbom':case 'paper':case 'bundle':case 'attachment':return notice((await api(a,{id:doc?.id,sha:v})).file);
    case 'study':case 'repeat':case 'benchmark':return result(a,{id:doc?.id});
    case 'compare':case 'ruleDiff':case 'against':{
      const left=$(a==='against'?'#base':'#left').value,right=$(a==='against'?'#observed':'#right').value;
      if(!left||!right)throw Error('Select two reports');return result(a,{left,right});
    }
    case 'scan':case 'pe':case 'timeline':case 'logs':case 'crash':{
      if(a==='timeline'&&!v)return result(a);
      if(v==='demo')return result(a,{files:[env.probe]});
      const filter=a==='crash'?'Crash|*.dmp;*.json':['timeline','logs'].includes(a)?logFilter:peFilter;
      const pair=['logs','pe'].includes(a);
      const f=await pick(pair?'Baseline':'Select a file',filter);if(!f)return;
      const tokens=[f.token];
      if(pair){const g=await pick('Version to compare',filter);if(!g)return;tokens.push(g.token)}
      return result(a,{files:tokens});
    }
    case 'page':return filePage(v);
    case 'hex':return filePage(a,+v);
    case 'jump':return filePage('hex',Number($('#offset').value));
    case 'strings':return filePage(a,+v,$('#query').value);
    case 'chunk':return populate(+v);
    case 'row':return selectRow(+v);
    case 'play':{
      if(timer)return stop();
      if(index===doc.rows.length-1)selectRow(0);
      $('[data-a="play"]').textContent='Ⅱ Pause';
      timer=setInterval(()=>index+1<doc.rows.length?selectRow(index+1):stop(),850);return;
    }
    case 'new':{
      const rule=Object.hasOwn(state.templates,v);
      return edit({kind:rule?'Rule':v,type:rule?v:undefined,links:doc?[doc.id]:[],status:v==='Baseline'?'Observed':'Hypothesis',index:v==='Assessment'?index:undefined,
        title:v==='Assessment'?'#'+(index+1)+' · '+doc.rows[index].name:v==='Baseline'?doc.title:'',
        body:rule?state.templates[v]:v==='Baseline'?'Sysmon · '+doc.evidence.sha256:''});
    }
    case 'edit':return edit(item(v));
    case 'history':return popup('Revisions',(await api('history',{id:v})).items.map(x=>fold('v'+x.rev+' · '+x.created,pre(x))).join(''));
    case 'source':modal.close();return go(v);
    case 'snapshot':{
      const f=await api('snapshot');await act('new','Note');
      $('#title').value='Snapshot · '+doc.title;$('#body').value='Observation #'+(index+1);
      files.push(f.token);$('#attached').textContent=f.name;return;
    }
    case 'attach':{
      const f=await pick('Screenshot or attachment · up to 8 MiB');if(f){files.push(f.token);$('#attached').append(' '+f.name)}return;
    }
    case 'md':$('#preview').innerHTML=(await api('markdown',{text:$('#body').value})).html;return;
    case 'save':{
      const x={...editor,title:$('#title').value,body:$('#body').value,status:$('#status').value,files};
      if($('#confidence')){x.confidence=Number($('#confidence').value);x.references=$('#references').value}
      if($('#links'))x.links=[...$('#links').selectedOptions].map(o=>o.value);
      if($('#level'))x.level=$('#level').value;
      if($('#verdict'))x.verdict=$('#verdict').value;
      await api('save',x);modal.close();await refresh();await go(current);return notice('Revision saved');
    }
    case 'testRule':case 'validate':{
      const args={source:$('#body').value,type:editor.type,title:$('#title').value,level:$('#level').value};
      if(a==='validate'){$('#preview').innerHTML=pre((await api('testRule',{...args,check:true})).translation);return}
      if(editor.type==='YARA'){const f=await pick('File for YARA');if(!f)return;args.files=[f.token]}
      else{args.id=$('#inputLog').value;if(!args.id)throw Error('First import Sysmon')}
      return result('testRule',args);
    }
  }
}
let locked=false;
async function handle(a,v){
  if(locked)return;
  locked=true;$('#project').disabled=true;
  try{await act(a,v)}catch(e){notice(e.message)}finally{saveSession();locked=false;$('#project').disabled=false}
}
document.addEventListener('click',e=>{const el=e.target.closest('[data-a]');if(el)handle(el.dataset.a,el.dataset.v)});
$('#project').onchange=e=>handle('project',e.target.value);
document.addEventListener('input',e=>{
  if(e.target.id==='seek'){stop();selectRow(+e.target.value)}
  if(e.target.id==='search'){
    stop();if(doc)populate();else document.querySelectorAll('#screen tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(e.target.value.toLowerCase()));
  }
});
async function check(){
  const checks=[];
  await inspectIcons();
  function ok(t,b){if(!b)throw Error(t);checks.push(t)}
  for(const name of Object.keys(pages))await go(name);
  ok('views',tabs.length===Object.keys(pages).length);
  const pe=await result('scan',{files:[env.probe]});
  await captureStudio('inspector');
  ok('report tools',!!$('.toolbar [data-a=snapshot]')&&!!$('.toolbar [data-a=plugins]'));
  await act('peInfo','debug');ok('PE metadata',modal.open&&modal.querySelector('.props'));modal.close();
  await filePage('hex');ok('hex',$('.hex').textContent.includes('4d 5a'));
  await filePage('strings');ok('strings',modal.querySelector('tbody tr'));modal.close();
  await act('snapshot');ok('snapshot',files.length===1);await act('save');
  const t=await result('timeline');ok('timeline',t.rows.length===6&&$('.tree'));
  await captureStudio('timeline');
  await act('play');await new Promise(r=>setTimeout(r,950));stop();ok('replay',index===1);
  await act('new','Note');$('#title').value='Example';$('#body').value='**OK**';await act('md');ok('Markdown',$('#preview strong'));await act('save');
  ok('journal',state.items.length===2);await go('graph');ok('graph',$('.graph svg path'));
  for(const type of ['Sigma','YARA']){
    const r=await result('testRule',{type,source:state.templates[type],id:t.id,files:[env.sensor]});ok(type,r.rows.length);
  }
  await checkPro(ok,pe,t);
  await go('reports');$('#archiveKind').value='Inspector';filterArchive();
  ok('type filter',$('#archiveList tbody').children.length===1);
  await act('settings');await captureStudio('settings');modal.close();
  await go('graph');await captureStudio('graph');
  await go('rules');await act('new','Sigma');await captureStudio('editor');ok('editor gutter',$('.gutter')?.textContent.includes('3'));modal.close();
  await go('home');ok('corpus',corpus.launches===1054);
  tabs=['home',pe.id,t.id,'lab'];nav();$('#toast').hidden=true;
  await captureStudio('home');
  await act('series','peak_bytes');ok('plot',!!$('.trace svg')&&$('.tick span').clientHeight<20);
  await act('series','wall_ms');
  await act('collapse');ok('rail',document.body.classList.contains('collapsed'));await act('collapse');
  await act('start');ok('analysis menu',modal.open&&modal.querySelectorAll('.tools button').length===5);modal.close();
  await api('captureUI',{screen:'compact'});ok('compact view',document.documentElement.scrollWidth<=innerWidth);
  const screen=$('#screen'),pane=$('#pinned'),side=prefs.side;
  const fits=el=>el.scrollWidth<=el.clientWidth+1;
  const caption=$('#caption').getBoundingClientRect(),tab=$('#tabs .active').getBoundingClientRect();
  ok('caption layout',caption.top===tab.top&&caption.bottom===tab.bottom&&caption.right<=innerWidth&&
    $('#palette').getBoundingClientRect().right<=caption.left&&document.querySelectorAll('#caption button').length===3);
  ok('drag regions',getComputedStyle($('.brand')).getPropertyValue('app-region')==='drag'&&
    getComputedStyle($('#caption button')).getPropertyValue('app-region')==='no-drag');
  ok('compact navigation',innerHeight<600||$('#nav').scrollHeight<=$('#nav').clientHeight+1);
  screen.scrollTop=screen.scrollHeight;
  ok('fixed shell',screen.getBoundingClientRect().bottom<=$('footer').getBoundingClientRect().top+1&&$('header').getBoundingClientRect().top===0);
  await go('graph');pin(pe);
  for(const position of ['left','bottom','right']){
    prefs.side=position;appearance();
    const a=screen.getBoundingClientRect(),b=pane.getBoundingClientRect();
    const separate=position==='bottom'?a.bottom<=b.top:position==='left'?b.right<=a.left:a.right<=b.left;
    ok('compact dock '+position,separate&&a.width>0&&a.height>0&&fits($('.network'))&&fits(pane));
  }
  prefs.side=side;appearance();
  for(const key of [...Object.keys(pages),pe.id,t.id]){
    await go(key);
    if(!fits(screen)||!fits($('#tabs'))||!$('#tabs .active').offsetWidth)throw Error('Compact layout: '+key);
  }
  ok('pinned views',screen.scrollTop===0);
  unpin();
  const picker=$('#openTabs');
  ok('tab overflow',!$('#tabPicker').hidden&&picker.options.length===tabs.length);
  picker.value='home';await picker.onchange({target:picker});
  ok('switch hidden tab',current==='home'&&$('#tabs .active').offsetWidth>0);
  tabs=['home',pe.id,t.id,'lab'];await go('home');
  await api('captureUI',{screen:'restored'});
  ok('restored layout',fits(screen)&&fits($('#tabs'))&&$('#tabs .active').offsetWidth>0);
  await new Promise(r=>setTimeout(r,350));web.postMessage({action:'testDone',seq:++seq,checks});
}
(async()=>{
  env=await api('init');document.body.classList.toggle('dense',localStorage.dense==='1');
  await refresh();corpus=await api('corpus');prepareDesign();await resumeStudio();
  if(env.test)await check();
})().catch(e=>{
  $('#screen').innerHTML=pre(e.message);
  if(env?.test)web.postMessage({action:'testDone',seq:++seq,error:e.message+'\n'+e.stack});
});
