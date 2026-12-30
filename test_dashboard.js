// Run with node test_dashboard.js. Simulate viewport geometry and delegated DOM events.
const assert=require('node:assert/strict')
const fs=require('node:fs'),vm=require('node:vm')
const code=fs.readFileSync('dashboard.js','utf8')
const css=fs.readFileSync('dashboard.css','utf8')
const widths=[[320,568],[390,844],[720,540],[768,1024],[1024,768],[1366,768],[1600,900],[1920,1080]]
for(const [width,height] of widths){
  const events={},windowEvents={},store={},classes=new Set(),sections={}
  let jumpLinks=[]
  function node(){
    return {style:{},attrs:{},getAttribute(k){return this.attrs[k]},setAttribute(k,v){this.attrs[k]=v},removeAttribute(k){delete this.attrs[k]},
      matches(){return false},closest(){return null},contains(e){return this===e}}
  }
  const root=node(),tip=node(),toggle=node(),shade=node(),links=node()
  root.classList={toggle(k,v){if(v)classes.add(k);else classes.delete(k)},contains:k=>classes.has(k)}
  root.clientWidth=width;root.clientHeight=height
  tip.firstElementChild={};tip.lastElementChild={}
  Object.defineProperties(tip,{
    offsetWidth:{get(){return Math.min(330,parseFloat(this.style.maxWidth))}},
    offsetHeight:{get(){return Math.min(211,parseFloat(this.style.maxHeight))}}
  })
  const document={documentElement:root,body:node(),getElementById:k=>({tip,toggle,shade,'side-links':links}[k]||sections[k]),querySelector(){return null},
    querySelectorAll:s=>s==='.jump a[data-section]'?jumpLinks:[],
    addEventListener(k,f){(events[k]??=[]).push(f)}}
  const window={addEventListener(k,f){(windowEvents[k]??=[]).push(f)}}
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
