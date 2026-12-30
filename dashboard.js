(() => {
  const root=document.documentElement, toggle=document.getElementById('toggle')
  const shade=document.getElementById('shade'), mobile=matchMedia('(max-width: 720px)')
  const preference=()=>mobile.matches?'cve.mobile':'cve.sidebar'
  function expand(open,save=true){
    root.classList.toggle('compact',!open)
    toggle.setAttribute('aria-expanded',String(open))
    toggle.setAttribute('aria-label',open?'Collapse sidebar':'Expand sidebar')
    toggle.title=toggle.getAttribute('aria-label')
    shade.hidden=!open || !mobile.matches
    if(save)try{localStorage.setItem(preference(),open?'open':'closed')}catch{}
  }
  function restore(){
    let value
    try{value=localStorage.getItem(preference())}catch{}
    expand(value?value==='open':!mobile.matches,false)
  }
  restore()
  mobile.addEventListener('change',restore)
  toggle.onclick=()=>expand(root.classList.contains('compact'))
  shade.onclick=()=>expand(false)
  document.getElementById('side-links').onclick=()=>{if(mobile.matches)expand(false)}
  document.addEventListener('focusin',e=>{
    if(!shade.hidden && !e.target.closest('#sidebar'))expand(false)
  })

  const tip=document.getElementById('tip')
  let active=null,pinned=false,timer
  function hide(){
    clearTimeout(timer)
    if(active){
      active.setAttribute('aria-expanded','false')
      active.removeAttribute('aria-describedby')
    }
    active=null
    pinned=false
    tip.hidden=true
  }
  function position(){
    if(!active)return
    if(!active.isConnected)return hide()
    const box=active.getBoundingClientRect(), v=window.visualViewport
    const x=v?.offsetLeft||0,y=v?.offsetTop||0,w=v?.width||root.clientWidth,h=v?.height||root.clientHeight
    const pad=10
    tip.style.maxWidth=Math.max(1,w-2*pad)+'px'
    tip.style.maxHeight=Math.max(1,h-2*pad)+'px'
    const left=box.left+(box.width-tip.offsetWidth)/2
    const top=box.bottom+8+tip.offsetHeight<=y+h-pad?box.bottom+8:box.top-8-tip.offsetHeight
    tip.style.left=Math.max(x+pad,Math.min(left,x+w-pad-tip.offsetWidth))+'px'
    tip.style.top=Math.max(y+pad,Math.min(top,y+h-pad-tip.offsetHeight))+'px'
  }
  function show(button){
    clearTimeout(timer)
    if(button===active)return
    hide()
    active=button
    const [title,description]=glossary[button.dataset.help]
    tip.firstElementChild.textContent=title
    tip.lastElementChild.textContent=description
    tip.hidden=false
    button.setAttribute('aria-describedby','tip')
    button.setAttribute('aria-expanded','true')
    position()
  }
  document.addEventListener('pointerover',e=>{
    if(e.pointerType==='touch')return
    if(tip.contains(e.target))clearTimeout(timer)
    const b=e.target.closest('.help')
    if(b && !pinned)show(b)
  })
  document.addEventListener('pointerout',e=>{
    if(active && (e.target===active||tip.contains(e.target)) && !pinned)
      timer=setTimeout(()=>{if(!pinned && document.activeElement!==active)hide()},160)
  })
  document.addEventListener('focusin',e=>{
    if(e.target.matches('.help'))show(e.target)
    else if(!tip.contains(e.target))hide()
  })
  document.addEventListener('focusout',e=>{
    if(e.target===active && !pinned)hide()
  })
  document.addEventListener('click',e=>{
    const b=e.target.closest('.help')
    if(!b){if(!tip.contains(e.target))hide();return}
    if(b===active && pinned)return hide()
    show(b)
    pinned=true
  })
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'){
      if(active)hide()
      else if(!shade.hidden){expand(false);toggle.focus()}
    }
  })
  window.addEventListener('resize',position)
  document.addEventListener('scroll',position,true)
  window.visualViewport?.addEventListener('resize',position)
  window.visualViewport?.addEventListener('scroll',position)
  new MutationObserver(()=>{if(active&&!active.isConnected)hide()}).observe(document.body,{childList:true,subtree:true})
})()
document.addEventListener('click',async event=>{
  const full=event.target.closest('.fullscreen-code')
  if(full){
    const panel=full.closest('.technical-side, .comparison')
    if(document.fullscreenElement)await document.exitFullscreen()
    else if(panel.requestFullscreen)await panel.requestFullscreen()
  }
})

const aiPost=async(path,data)=>fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(data)})
async function aiStream(box,mode,question='',force=false){
  const result=mode==='chat'?box.querySelector('.ai-history'):box.querySelector('.ai-result')
  const status=box.querySelector('.ai-progress'),started=performance.now()
  let chunks=0
  const ticker=setInterval(()=>{status.textContent=`Generating with local Ollama · ${((performance.now()-started)/1000).toFixed(0)}s · ${chunks} chunks`},1000)
  const controls=box.querySelectorAll('button')
  box.classList.add('ai-busy')
  controls.forEach(b=>b.disabled=true)
  const stream=document.createElement('pre')
  stream.className='ai-stream'
  stream.textContent='Loading local model…'
  result.replaceChildren(stream)
  try{
    const response=await aiPost('/ai/stream',{id:box.dataset.cve,mode,question,force:force?'1':'0'})
    if(!response.ok){
      const state=await fetch('/ai/status').then(r=>r.json()).catch(()=>null)
      throw Error(state?.error||`Local Ollama request failed (HTTP ${response.status}). Check AI Settings.`)
    }
    const reader=response.body.getReader(),decoder=new TextDecoder()
    let buffer='',text='',done=false
    while(true){
      const part=await reader.read()
      if(part.done)break
      buffer+=decoder.decode(part.value,{stream:true})
      const lines=buffer.split('\n')
      buffer=lines.pop()
      for(const line of lines){
        if(!line)continue
        const event=JSON.parse(line)
        if(event.type==='chunk'){
          text+=event.text
          chunks++
          stream.textContent=text
        }else if(event.type==='done'){
          const wrapper=document.createElement('div')
          wrapper.className='ai-answer'
          wrapper.innerHTML='<small>AI-generated · verify against vendor sources</small>'+event.html
          const copy=document.createElement('button')
          copy.type='button';copy.className='ai-copy';copy.textContent='Copy response';copy.dataset.text=event.text
          wrapper.append(copy)
          result.replaceChildren(wrapper)
          done=true
        }else if(event.type==='error')throw Error(event.message)
      }
    }
    if(!done)throw Error('The model response ended early. Retry.')
    status.textContent=`Completed · ${((performance.now()-started)/1000).toFixed(1)}s · ${chunks} chunks`
    if(mode==='chat')await aiLoad(box)
  }catch(error){
    status.textContent=`Generation failed · ${((performance.now()-started)/1000).toFixed(1)}s`
    result.textContent=error.message||'Local AI request failed.'
  }
  finally{clearInterval(ticker);box.classList.remove('ai-busy');controls.forEach(b=>b.disabled=false)}
}
async function aiLoad(box){
  try{
    const state=await fetch('/ai/status').then(r=>r.json()).catch(()=>({connected:false,error:'Connection status unavailable'}))
    box.querySelector('.ai-status').textContent=state.connected?
      `Connected · ${state.selected||'No model selected'} · 127.0.0.1:11434`:
      `Disconnected · ${state.error||'Ollama is unavailable on 127.0.0.1:11434'}`
    const response=await fetch('/ai/cached?id='+encodeURIComponent(box.dataset.cve))
    if(!response.ok)return
    const data=await response.json()
    const context=box.querySelector('.ai-context')
    context.textContent=data.sources?.length?'CVE context · '+data.sources.join(', '):'CVE context has not loaded yet. Wait for the report to update.'
    if(data.cached){
      const result=box.querySelector('.ai-result')
      result.innerHTML='<small>Cached local analysis · verify against vendor sources</small>'+data.html
      const copy=document.createElement('button')
      copy.type='button';copy.className='ai-copy';copy.textContent='Copy response';copy.dataset.text=data.text
      result.append(copy)
    }
    const history=box.querySelector('.ai-history')
    history.replaceChildren()
    for(const [role,content] of data.history){
      const item=document.createElement('div')
      item.className='ai-message '+role
      const heading=document.createElement('strong')
      heading.textContent=role==='user'?'You':'Local AI'
      const body=document.createElement('p')
      body.textContent=content
      item.append(heading,body)
      if(role==='assistant'){
        const copy=document.createElement('button')
        copy.type='button';copy.className='ai-copy';copy.textContent='Copy response';copy.dataset.text=content
        item.append(copy)
      }
      history.append(item)
    }
  }catch{}
}
document.addEventListener('DOMContentLoaded',()=>{for(const box of document.querySelectorAll('.ai-workspace'))aiLoad(box)})
document.addEventListener('click',async event=>{
  const box=event.target.closest('.ai-workspace')
  if(event.target.matches('.ai-copy')){
    try{await navigator.clipboard.writeText(event.target.dataset.text);event.target.textContent='Copied'}catch{event.target.textContent='Copy failed'}
  }else if(box && event.target.matches('.ai-generate,.ai-regenerate')){
    aiStream(box,'analysis','',event.target.matches('.ai-regenerate'))
  }else if(box && event.target.matches('.ai-clear-chat')){
    const r=await aiPost('/ai/chat/clear',{id:box.dataset.cve})
    if(r.ok)box.querySelector('.ai-history').replaceChildren()
  }else if(event.target.id==='ai-test'){
    const result=document.getElementById('ai-test-result')
    try{const r=await fetch('/ai/status');const state=await r.json();result.textContent=state.connected?'Connected · '+state.selected:state.error||'Ollama is unavailable on localhost'}
    catch{result.textContent='Connection test failed'}
  }
})
document.addEventListener('submit',event=>{
  if(!event.target.matches('.ai-question'))return
  event.preventDefault()
  const form=event.target,box=form.closest('.ai-workspace'),question=form.elements.namedItem('question').value.trim()
  if(question){form.reset();aiStream(box,'chat',question)}
})

;(() => {
  const path=location.pathname,search=location.search
  if(path==='/' && search && !/^\?id=CVE-[0-9]{4}-[0-9]{4,19}(?:&|$)/i.test(search)){
    try{sessionStorage.setItem('cve.lastResults',path+search)}catch{}
  }
  const back=document.querySelector('.back-results')
  if(back){try{back.href=sessionStorage.getItem('cve.lastResults')||'/?sort=new'}catch{}}
})()

;(() => {
  let pending=false
  function activeSection(){
    pending=false
    const links=[...document.querySelectorAll('.jump a[data-section]')]
    if(!links.length)return
    let active=links[0]
    for(const link of links){
      const target=document.getElementById(link.dataset.section)
      if(target && target.getBoundingClientRect().top<=125)active=link
    }
    for(const link of links){
      if(link===active)link.setAttribute('aria-current','location')
      else link.removeAttribute('aria-current')
    }
  }
  function schedule(){if(!pending){pending=true;requestAnimationFrame(activeSection)}}
  window.addEventListener('scroll',schedule,{passive:true})
  window.addEventListener('resize',schedule)
  document.addEventListener('DOMContentLoaded',schedule)
  new MutationObserver(schedule).observe(document.body,{childList:true,subtree:true})
})()
