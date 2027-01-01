// Run with node tests/test_dashboard.js. Simulate viewport geometry and delegated DOM events.
const assert=require('node:assert/strict')
const fs=require('node:fs'),vm=require('node:vm')
const code=fs.readFileSync('dashboard.js','utf8')
const css=fs.readFileSync('dashboard.css','utf8')
const widths=[[320,568],[390,844],[720,540],[768,1024],[1024,768],[1366,768],[1440,900],[1600,900],[1920,1080]]
for(const [width,height] of widths){
  const events={},windowEvents={},store={},classes=new Set(),sections={}
  let jumpLinks=[]
  function node(){
    return {style:{},attrs:{},getAttribute(k){return this.attrs[k]},setAttribute(k,v){this.attrs[k]=v},removeAttribute(k){delete this.attrs[k]},
      matches(){return false},closest(){return null},contains(e){return this===e}}
  }
  const railTip=node(),root=node(),tip=node(),toggle=node(),shade=node(),links=node()
  root.classList={toggle(k,v){if(v)classes.add(k);else classes.delete(k)},contains:k=>classes.has(k)}
  root.clientWidth=width;root.clientHeight=height
  tip.firstElementChild={};tip.lastElementChild={}
  Object.defineProperties(tip,{
    offsetWidth:{get(){return Math.min(330,parseFloat(this.style.maxWidth))}},
    offsetHeight:{get(){return Math.min(211,parseFloat(this.style.maxHeight))}}
  })
  const document={documentElement:root,body:node(),getElementById:k=>({tip,toggle,shade,'rail-tip':railTip,'side-links':links}[k]||sections[k]),querySelector(){return null},
    querySelectorAll:s=>s==='.jump a[data-section]'?jumpLinks:[],
    addEventListener(k,f){(events[k]??=[]).push(f)}}
  const window={innerHeight:height,innerWidth:width,addEventListener(k,f){(windowEvents[k]??=[]).push(f)}}
  const sandbox={window,document,location:{pathname:'/',search:''},sessionStorage:{getItem(){return null},setItem(){}},glossary:{CVSS:['Full name','Interpretation']},
    clearTimeout,setTimeout,requestAnimationFrame:f=>f(),MutationObserver:class{observe(){}},
    localStorage:{getItem:k=>store[k],setItem:(k,v)=>store[k]=v},
    matchMedia:s=>({matches:width<=Number(s.match(/\d+/)[0]),addEventListener(){}})}
  vm.runInNewContext(code,sandbox)
  jumpLinks=['overview','affected','technical'].map((id,i)=>{
    const link=node();link.dataset={section:id};sections[id]={getBoundingClientRect:()=>({top:[-300,-100,500][i]})}
    return link
  })
  events.DOMContentLoaded?.forEach(f=>f())
  assert.equal(jumpLinks[1].attrs['aria-current'],'location')
  assert.equal(jumpLinks[0].attrs['aria-current'],undefined)
  sections.technical.getBoundingClientRect=()=>({top:80})
  windowEvents.scroll?.forEach(f=>f())
  assert.equal(jumpLinks[2].attrs['aria-current'],'location')
  const emit=(event,target,fields={})=>events[event].forEach(f=>f({target,...fields}))
  const compact=()=>classes.has('compact')
  assert.equal(compact(),width<=720)
  toggle.onclick()
  assert.equal(compact(),width>720)
  assert.equal(store[width<=720?'cve.mobile':'cve.sidebar'],compact()?'closed':'open')
  if(width<=720){assert.equal(shade.hidden,false);shade.onclick();assert.equal(compact(),true)}
  else toggle.onclick()
  if(!compact())toggle.onclick()
  const link=node()
  link.setAttribute('aria-label','Threat Intelligence')
  link.closest=s=>s==='#side-links a,#toggle'?link:null
  link.getBoundingClientRect=()=>({top:height-15,right:48})
  railTip.offsetHeight=28
  for(const action of ['focusin','pointerover']){
    emit(action,link)
    assert.equal(railTip.textContent,'Threat Intelligence')
    assert.equal(railTip.hidden,false)
    assert(parseFloat(railTip.style.top)+28<=height)
    emit('keydown',link,{key:'Escape'})
    assert(railTip.hidden)
  }
  toggle.onclick()
  emit('focusin',link)
  assert(railTip.hidden)
  if(width<=720)shade.onclick()
  const button=node()
  button.isConnected=true;button.dataset={help:'CVSS'}
  button.closest=button.matches=s=>s==='.help'?button:null
  for(const left of [0,width-26])for(const top of [0,height-26]){
    button.getBoundingClientRect=()=>({left,top,bottom:top+26,width:26})
    emit('pointerover',button,{pointerType:'mouse'})
    assert.equal(tip.hidden,false)
    assert.equal(tip.firstElementChild.textContent,'Full name')
    assert(parseFloat(tip.style.top)>=10 && parseFloat(tip.style.top)+tip.offsetHeight<=height-10)
    assert(parseFloat(tip.style.left)>=10 && parseFloat(tip.style.left)+tip.offsetWidth<=width-10)
    emit('keydown',button,{key:'Escape'})
    assert(tip.hidden)
    emit('focusin',button)
    assert.equal(button.attrs['aria-describedby'],'tip')
    emit('focusout',button)
    assert(tip.hidden)
    emit('click',button)
    assert(!tip.hidden)
    emit('click',document.body)
    assert(tip.hidden)
  }
  const rail=width<=720?54:228
  const content=Math.min(width-rail,1600)-2*(width<=720?12:Math.max(18,Math.min(width*.026,42)))
  assert(content>200)
  if(width>1230)assert(content-335-20>500)
  console.log(width+'x'+height,'OK')
}
assert(css.includes('max-width:1600px'))
assert(css.includes('@media(max-width:720px)'))

assert(css.includes('.compact #sidebar span{display:none}'))
assert(css.includes('.compact #sidebar .local,.compact #sidebar .tagline{display:none}'))
assert(!/data-theme|prefers-color-scheme|gradient\(/.test(css+code))

// Exercise the exact predicate embedded by both standalone browser verifiers.
const predicate=fs.readFileSync('tools/metric_check.js','utf8')
const validCard=vm.runInNewContext('('+predicate+')')
assert(validCard('EPSS','EPSS ?\n>99.99%\nFIRST','>99.99%'))
assert(validCard('EPSS','EPSS ?\nUnknown\nFIRST','Unknown'))
for(const leaked of ['<small>', '&lt;div&gt;', '{escape(note)}','help_for("NVD")','>']){
  assert(!validCard('EPSS','EPSS ?\n>99.99%\n'+leaked,'>99.99%'))
}

// Simulate the refresh form and polling with a cached page already on screen.
async function refreshTest(){
  const first=code.indexOf('// Keep cached stories')
  const last=code.indexOf("document.addEventListener('DOMContentLoaded',()=>{\n  const back=",first)
  assert(first>=0 && last>first)
  let start,submit,poll,requests=0,reloads=0
  const button={},status={},progress={removeAttribute(){}},caption={}
  const area={querySelector:()=>caption}
  const form={querySelector:()=>button,addEventListener:(k,fn)=>submit=fn}
  const bar={dataset:{active:'0',start:'0',stored:'12'},querySelector:key=>
    ({form,progress,strong:status,'[data-progress]':area}[key]||{})}
  const ready={enabled:17,stored:12,done:17,total:17,active:false,started:0,label:'Ready',tone:'success'}
  const busy={...ready,active:true,started:10,done:7,label:'Refreshing news sources…',progress:'Updating 8 of 17 sources'}
  const warning={...ready,started:10,label:'16 of 17 sources updated · 1 source needs attention',tone:'warning'}
  const answers=[ready,busy,warning]
  const context={document:{getElementById:id=>id==='news-sync'?bar:null,
      addEventListener:(key,fn)=>{if(key==='DOMContentLoaded')start=fn}},
    location:{reload:()=>reloads++},setTimeout:fn=>poll=fn,clearTimeout(){},FormData:class{},URLSearchParams,
    fetch:async()=>{const state=answers[requests++];return {ok:true,json:async()=>state}}}
  vm.runInNewContext(code.slice(first,last),context)
  start()
  await new Promise(resolve=>setImmediate(resolve))
  assert(!button.disabled && area.hidden)
  submit({preventDefault(){}})
  assert(button.disabled && !area.hidden)
  submit({preventDefault(){}})
  await new Promise(resolve=>setImmediate(resolve))
  assert.equal(requests,2)
  assert.equal(status.textContent,busy.label)
  assert.equal(caption.textContent,busy.progress)
  assert.equal(reloads,0)
  await poll()
  assert(!button.disabled && area.hidden)
  assert.equal(status.textContent,warning.label)
  assert.equal(reloads,1)
  console.log('Refresh, progress and recovery OK')
}
refreshTest().catch(error=>{console.error(error);process.exitCode=1})

// Model the overview's grid and vertical budget. Chrome measures actual boxes in verify_browser.py.
const opsCss=fs.readFileSync('overview.css','utf8')
const feedCss=fs.readFileSync('dashboard.css','utf8')
assert(opsCss.includes('repeat(12,minmax(0,1fr))'))
assert(opsCss.includes('#briefing-widget{grid-column:1/-1'))
for(const columns of ['repeat(5,minmax(0,1fr))','repeat(4,minmax(0,1fr))','repeat(2,minmax(0,1fr))']){
  assert(feedCss.includes('grid-template-columns:'+columns))
}
assert(feedCss.includes('.category-options{grid-template-columns:minmax(0,1fr)'))
assert(opsCss.includes('.overview-metric{grid-column:span 6}'))
assert(opsCss.includes('.widget{grid-column:span 12;grid-row:auto}'))
for(const [width,height] of widths){
  const desktop=width>1120
  const gap=Math.min(16,Math.max(12,.0086*width))
  const padding=width<=620?10:Math.min(28,Math.max(16,.0155*width))
  const available=width-(width<=720?54:228)-padding*2
  const columns=desktop?4:2
  const tile=(available-gap*(columns-1))/columns
  assert(tile>=110)
  if(!desktop)continue
  const right=(available-11*gap)*5/12+4*gap
  assert(right>320)
  const header=54+8,briefing=width>=1440?Math.min(230,Math.max(210,height*.1+120)):140,summary=95
  const panelHeader=45
  const priority=panelHeader+3*48
  const sources=panelHeader+72,watch=panelHeader+1*29
  const topics=panelHeader+5*26
  const priorityBottom=padding+header+briefing+gap+summary+gap+priority
  const bottom=padding+header+briefing+gap+summary+gap+Math.max(priority,sources+gap+watch)+gap+topics
  assert(bottom<height)
  console.log(width+'x'+height,'estimated priority bottom',Math.ceil(priorityBottom),'px, topic bottom',Math.ceil(bottom),'px')
}
