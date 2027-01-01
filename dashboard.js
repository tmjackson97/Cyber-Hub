(() => {
  const root=document.documentElement, toggle=document.getElementById('toggle')
  const shade=document.getElementById('shade'), mobile=matchMedia('(max-width: 720px)')
  const preference=()=>mobile.matches?'cve.mobile':'cve.sidebar'
  const railTip=document.getElementById('rail-tip')
  function closeRailTip(){if(railTip)railTip.hidden=true}
  function showRailTip(event){
    if(!railTip||!root.classList.contains('compact'))return
    const item=event.target.closest('#side-links a,#toggle')
    if(!item)return
    const rect=item.getBoundingClientRect()
    railTip.textContent=item.getAttribute('aria-label')
    railTip.hidden=false
    railTip.style.top=Math.max(6,Math.min(window.innerHeight-railTip.offsetHeight-6,rect.top))+'px'
    railTip.style.left=(rect.right+12)+'px'
  }
  if(railTip){
    for(const name of ['pointerover','focusin'])document.addEventListener(name,showRailTip)
    for(const name of ['pointerout','focusout'])document.addEventListener(name,closeRailTip)
    document.addEventListener('scroll',closeRailTip,true)
    document.addEventListener('keydown',e=>{if(e.key==='Escape')closeRailTip()})
  }
  function expand(open,save=true){
    closeRailTip()
    root.classList.toggle('compact',!open)
    toggle.setAttribute('aria-expanded',String(open))
    toggle.setAttribute('aria-label',open?'Collapse sidebar':'Expand sidebar')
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

class UserMessage extends Error {}
const aiPost=async(path,data)=>fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(data)})
async function aiStream(box,mode,question='',force=false){
  const result=mode==='chat'?box.querySelector('.ai-history'):box.querySelector('.ai-result')
  const status=box.querySelector('.ai-progress'),started=performance.now()
  const stages=['Collecting sources','Reviewing vulnerability record','Generating analysis','Formatting response']
  const ticker=setInterval(()=>{const elapsed=(performance.now()-started)/1000;status.textContent=`◌ ${stages[Math.min(3,Math.floor(elapsed/5))]} · ${elapsed.toFixed(0)}s`},1000)
  const controls=box.querySelectorAll('button')
  box.classList.add('ai-busy')
  controls.forEach(b=>b.disabled=true)
  status.textContent='◌ Analyzing verified vulnerability data…'
  try{
    const response=await aiPost('/ai/stream',{id:box.dataset.cve,mode,question,force:force?'1':'0'})
    if(!response.ok){
      const state=await fetch('/ai/status').then(r=>r.json()).catch(()=>null)
      throw new UserMessage(state?.error||'Local analysis is unavailable. Check AI Settings.')
    }
    const reader=response.body.getReader(),decoder=new TextDecoder()
    let buffer='',done=false
    while(true){
      const part=await reader.read()
      if(part.done)break
      buffer+=decoder.decode(part.value,{stream:true})
      const lines=buffer.split('\n')
      buffer=lines.pop()
      for(const line of lines){
        if(!line)continue
        const event=JSON.parse(line)
        if(event.type==='done'){
          const wrapper=document.createElement('div')
          wrapper.className='ai-answer'
          wrapper.innerHTML='<small>AI-generated · verify against vendor sources</small>'+event.html
          const copy=document.createElement('button')
          copy.type='button';copy.className='ai-copy';copy.textContent='Copy response';copy.dataset.text=event.text
          wrapper.append(copy)
          result.replaceChildren(wrapper)
          done=true
        }else if(event.type==='error')throw new UserMessage(event.message)
      }
    }
    if(!done)throw new UserMessage('The answer was interrupted. Please retry.')
    status.textContent=`Completed · ${((performance.now()-started)/1000).toFixed(1)}s · ${box.querySelector('.ai-status').textContent.replace('Connected · ','')} · ${box.dataset.sourceCount||'0'} sources`
    if(mode==='chat')await aiLoad(box)
  }catch(error){
    status.textContent=`Generation failed · ${((performance.now()-started)/1000).toFixed(1)}s`
    const retry=document.createElement('button');retry.type='button';retry.className=mode==='chat'?'ai-retry-chat':'ai-generate';retry.textContent='Retry analysis';
    status.append(' · '+(error instanceof UserMessage?error.message:'Could not complete the answer.'),' ',retry)
  }
  finally{clearInterval(ticker);box.classList.remove('ai-busy');controls.forEach(b=>b.disabled=false)}
}
async function aiLoad(box){
  try{
    const state=await fetch('/ai/status').then(r=>r.json()).catch(()=>({connected:false,error:'Connection status unavailable'}))
    box.querySelector('.ai-status').textContent=state.connected?
      `Connected · ${state.selected||'No model selected'}`:
      `Disconnected · ${state.error||'Check AI Settings'}`
    const response=await fetch('/ai/cached?id='+encodeURIComponent(box.dataset.cve))
    if(!response.ok)return
    const data=await response.json()
    const context=box.querySelector('.ai-context')
    context.textContent=data.sources?.length?'CVE context · '+data.sources.join(', '):'CVE context has not loaded yet. Wait for the report to update.'
    box.dataset.sourceCount=String(data.evidence?.length||0)
    const sources=box.querySelector('.ai-evidence')
    if(sources){sources.replaceChildren();for(const item of data.evidence||[]){const row=document.createElement('li'),link=document.createElement('a');link.textContent=item.name;link.href=item.url||'#';if(item.url){link.target='_blank';link.rel='noopener noreferrer'}row.append(link,document.createTextNode(' · '+item.evidence_used+' · '+(item.retrieved?new Date(item.retrieved*1000).toLocaleDateString():'Date unavailable')+' · '+item.confidence));sources.append(row)}if(data.missing?.length){const row=document.createElement('li');row.textContent='Missing sources · '+data.missing.join(', ');sources.append(row)}}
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
  if(event.target.matches('.daily-regenerate')){
    event.preventDefault();const form=event.target,button=form.querySelector('button'),widget=form.closest('#briefing-widget');button.disabled=true
    fetch('/briefing/daily',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'refresh=1'}).then(async r=>{
      if(!r.ok)throw new Error('unavailable');const data=await r.json();if(data.queued)widget.insertAdjacentHTML('beforeend','<small class="briefing-loading" role="status">Preparing today’s intelligence briefing…</small>');else button.disabled=false
    }).catch(()=>{button.textContent='Daily briefing unavailable · Retry';button.disabled=false});return
  }
  if(event.target.matches('.ai-issue')){
    event.preventDefault();const form=event.target,box=form.closest('.ai-workspace'),button=form.querySelector('button');button.disabled=true
    aiPost('/ai/issue',{id:box.dataset.cve,feedback:form.elements.feedback.value}).then(r=>{
      if(!r.ok)throw new Error('save failed');form.reset();button.textContent='Feedback saved locally'
    }).catch(()=>{button.textContent='Could not save feedback. Retry.'}).finally(()=>{button.disabled=false});return
  }
  if(!event.target.matches('.ai-question'))return
  event.preventDefault()
  const form=event.target,box=form.closest('.ai-workspace'),question=form.elements.namedItem('question').value.trim()
  if(question){form.reset();aiStream(box,'chat',question)}
})
document.addEventListener('DOMContentLoaded',()=>{
  if(location.pathname!=='/'||!document.getElementById('briefing-widget'))return
  const poll=async()=>{
    try{
      const response=await fetch('/',{cache:'no-store'});if(!response.ok)return
      const html=new DOMParser().parseFromString(await response.text(),'text/html')
      const next=html.getElementById('briefing-widget'),current=document.getElementById('briefing-widget')
      if(next&&current&&next.innerHTML!==current.innerHTML)current.replaceWith(next)
    }catch{}
  }
  setInterval(()=>{if(!document.hidden)poll()},15000)
})
document.addEventListener('click',async event=>{
  const action=event.target.closest('[data-news-action]')
  if(!action)return
  const id=action.dataset.id,kind=action.dataset.newsAction
  try{
    const response=await fetch('/news/action',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({id,action:kind})})
    if(!response.ok)throw Error()
    const saved=await response.json()
    if(kind==='read'){
      const card=action.closest('.news-card'),state=card.querySelector('.news-meta span')
      const read=saved.read;action.dataset.read=read?'1':'0'
      action.textContent=read?'Mark unread':'Mark read';state.textContent=read?'Read':'Unread'
    }else action.textContent=saved.bookmarked?'Remove bookmark':'Bookmark',action.dataset.bookmarked=saved.bookmarked?'1':'0'
  }catch{action.insertAdjacentText('afterend',' Could not save that change.')}
})

;(() => {
  const path=location.pathname,search=location.search
  if(path==='/' && search && !/^\?id=CVE-[0-9]{4}-[0-9]{4,19}(?:&|$)/i.test(search)){
    try{sessionStorage.setItem('cve.lastResults',path+search)}catch{}
  }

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

// Keep cached stories in place until the refresh has finished.
document.addEventListener('DOMContentLoaded',()=>{
  const bar=document.getElementById('news-sync')
  if(!bar)return
  const form=bar.querySelector('form'),button=form.querySelector('button')
  const system=document.getElementById('system-state'),clock=document.getElementById('local-clock')
  function systemState(tone){
    if(!system)return
    system.dataset.tone=tone
    system.textContent=({warning:'Source warning',offline:'Offline',success:'Sources healthy',busy:'Refreshing'})[tone]||'Local'
  }
  systemState(bar.dataset.tone)
  if(clock){
    const format=new Intl.DateTimeFormat(undefined,{weekday:'short',month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'})
    function tick(){const now=new Date();clock.textContent=format.format(now);clock.dateTime=now.toISOString()}
    tick()
    setInterval(tick,15000)
  }
  const progress=bar.querySelector('progress'),area=bar.querySelector('[data-progress]')
  const status=bar.querySelector('strong')
  let busy=bar.dataset.active==='1',timer,dirty=false,request=0
  document.addEventListener('input',()=>{dirty=true})
  async function update(start=false){
    clearTimeout(timer)
    const revision=++request
    if(start){
      button.disabled=true
      status.textContent='Refreshing news sources…'
      bar.dataset.tone='busy'
      area.hidden=false
      area.querySelector('small').textContent=''
      progress.removeAttribute('value')
    }
    try{
      if(start||!document.hidden){
        const response=start?await fetch(form.action,{method:'POST',headers:{Accept:'application/json'},
          body:new URLSearchParams(new FormData(form))}):await fetch('/news/status',{cache:'no-store'})
        if(!response.ok)throw Error()
        const state=await response.json()
        if(revision!==request)return
        const changed=busy || Number(bar.dataset.start)!==(state.started||0) || Number(bar.dataset.stored)!==state.stored
        busy=state.active
        button.disabled=busy||!state.enabled
        bar.dataset.tone=state.tone
        systemState(state.tone)
        status.textContent=system?state.health:state.label
        bar.querySelector('[data-counts]').textContent=system?state.availability:state.counts
        bar.querySelector('[data-last]').textContent=state.last
        area.hidden=!busy
        area.querySelector('small').textContent=state.progress
        progress.max=state.total||1
        progress.value=state.done
        if(!busy && changed && !dirty)return location.reload()
      }
    }catch{
      if(revision!==request)return
      status.textContent='Refresh status unavailable · Retrying soon'
      bar.dataset.tone='offline'
      systemState('offline')
      area.hidden=true
      button.disabled=busy
    }
    if(revision===request)timer=setTimeout(update,busy?1000:30000)
  }
  form.addEventListener('submit',event=>{
    event.preventDefault()
    if(!button.disabled)update(true)
  })
  update()
})


document.addEventListener('DOMContentLoaded',()=>{
  const back=document.querySelector('.back-results')
  try{
    const articleBack=document.querySelector('.article-back')
    const prior=sessionStorage.getItem('cve.lastResults')
    if(articleBack && prior && prior!==location.pathname+location.search && new URL(prior,location.origin).origin===location.origin){
      articleBack.href=prior
      if(history.length>1)articleBack.onclick=e=>{if(!e.ctrlKey && !e.metaKey){e.preventDefault();history.back()}}
    }
    if(!articleBack && ['/news','/search','/watchlists','/library','/threats','/'].includes(location.pathname) && !back){
      sessionStorage.setItem('cve.lastResults',location.pathname+location.search)
    }
    const last=sessionStorage.getItem('cve.lastResults')
    if(back && last && new URL(last,location.origin).origin===location.origin){
      back.href=last
      if(document.referrer && new URL(document.referrer).pathname===new URL(last,location.origin).pathname){
        back.onclick=e=>{if(!e.ctrlKey && !e.metaKey && history.length>1){e.preventDefault();history.back()}}
      }
    }
  }catch{}
})

document.addEventListener('DOMContentLoaded',async()=>{
  async function post(path,params){
    const response=await fetch(path,{method:'POST',body:new URLSearchParams(params),cache:'no-store'})
    const result=await response.json()
    if(!response.ok)throw new UserMessage(result.error||'The article is temporarily unavailable.')
    return result
  }
  const clear=document.getElementById('clear-articles')
  if(clear)clear.onclick=async()=>{
    try{
      await post('/news/article/clear',{clear:'yes'})
      clear.nextElementSibling.textContent='Temporary article cache cleared.'
    }catch{clear.nextElementSibling.textContent='Could not clear the article cache.'}
  }
  const form=document.querySelector('.article-ai')
  if(!form)return
  const panel=form.parentElement,button=form.querySelector('button'),id=form.dataset.id
  const save=panel.querySelector('[data-save-analysis]'),coverage=panel.querySelector('[data-coverage]')
  const output=panel.querySelector('.news-ai-result')
  let token=''
  function showBasis(result){
    coverage.textContent=result.coverage+(result.coverage===result.basis?'':' · '+result.basis)
  }
  form.onsubmit=async event=>{
    event.preventDefault()
    if(button.disabled)return
    const data=new URLSearchParams(new FormData(form)),question=data.get('question').trim()
    if(question)data.set('action','chat')
    if(!question && data.get('action')==='chat'){
      form.elements.namedItem('question').focus()
      return
    }
    data.set('id',id)
    if(token && question)data.set('previous',token)
    button.disabled=true
    save.hidden=true
    const start=Date.now(),tick=()=>{button.textContent='◌ Generating analysis · '+Math.floor((Date.now()-start)/1000)+' s'}
    tick()
    const timer=setInterval(tick,1000)
    try{
      const result=await post('/news/ai/analyze',data)
      showBasis(result)
      output.innerHTML='<small>Local AI · '+result.model+(result.segments>1?' · '+result.segments+' segments synthesized':'')+' · '+((Date.now()-start)/1000).toFixed(1)+'s</small>'+result.html
      token=result.token
      form.elements.namedItem('question').value=''
      save.textContent='Save to CVE Library'
      save.hidden=false
      save.disabled=false
    }catch(error){button.textContent='Retry analysis';output.setAttribute('data-error',error instanceof UserMessage?error.message:'Could not load the answer. Try again.')}
    finally{button.disabled=false;clearInterval(timer);if(button.textContent!=='Retry analysis')button.textContent='Analyze'}
  }
  save.onclick=async()=>{
    save.disabled=true
    const selected=token
    try{
      await post('/news/article/save',{id,token:selected})
      if(token===selected)save.textContent='Saved in CVE Library'
    }catch{
      if(token===selected){save.textContent='Save failed · check connection or regenerate';save.disabled=false}
    }
  }
  try{
    const result=await post('/news/article/load',{id})
    showBasis(result)
    button.disabled=!result.available
  }catch{
    coverage.textContent='Retrieval failed · retry when analyzing'
    button.disabled=false
  }
})

document.addEventListener('submit',async event=>{
  const form=event.target
  if(form.id!=='generate-briefing')return
  event.preventDefault()
  const button=form.querySelector('button'),out=document.getElementById('briefing-result')
  button.disabled=true
  out.textContent='Generating locally…'
  try{
    const response=await fetch('/briefing/generate',{method:'POST',body:new URLSearchParams(new FormData(form))})
    const result=await response.json()
    out.textContent=response.ok?result.text+'\n\nSaved in CVE Library with source citations.':result.error
  }catch{out.textContent='Could not generate the briefing. Check local Ollama and try again.'}
  finally{button.disabled=false}
})

document.addEventListener('change',event=>{
  const field=event.target
  if(field.matches('.news-filters input[type=date]')){
    const mode=field.form.elements.namedItem('range')||field.form.elements.namedItem('period')
    if(mode)mode.value='custom'
  }
})
