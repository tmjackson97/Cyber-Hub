"""Run headless Chrome layout checks on isolated, local Cyber Hub fixtures."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys
from unittest.mock import patch

import cve_watch as app
import news
import storage
import ui


METRIC_TEXT = Path(__file__).with_name('metric_check.js').read_text().strip()

CHECK = r"""<script>
window.addEventListener('load',()=>{
  const $=selector=>document.querySelector(selector)
  const check=(ok,name)=>{if(!ok)throw Error(name)}
  try {
    check(getComputedStyle(document.documentElement).colorScheme==='dark','color scheme')
    const sidebar=$('#sidebar'),toggle=$('#toggle'),link=$('#side-links a')
    if(toggle.getAttribute('aria-expanded')==='true')toggle.click()
    for(const element of sidebar.querySelectorAll('span,.tagline,.local'))
      check(getComputedStyle(element).display==='none','collapsed text')
    check(sidebar.scrollWidth<=sidebar.clientWidth,'sidebar overflow')
    check(document.documentElement.scrollWidth<=window.innerWidth,'page overflow')
    const icons=[...sidebar.querySelectorAll('#side-links a svg')]
    check(icons.length===8 && new Set(icons.map(i=>i.innerHTML)).size===8,'icons')
    for(const i of icons){
      check(i.getBoundingClientRect().width===20 && getComputedStyle(i).strokeWidth==='1.75px','icon size')
      const box=i.getBoundingClientRect()
      check(Math.abs(box.x+10-sidebar.clientWidth/2)<2,'icon alignment')
    }
    link.focus()
    check(!$('#rail-tip').hidden && $('#rail-tip').textContent==='Home','keyboard tooltip')
    toggle.click()
    check(getComputedStyle($('.tagline')).display!=='none','expanded text')
    if(innerWidth<=720)toggle.click()
    const cards=[...document.querySelectorAll('.metric')]
    check(cards.length===4 && cards[0].innerText.includes('High'),'metrics')
    for(const card of cards){
      check((__METRIC_TEXT__)(card.querySelector('.help').dataset.help,card.innerText,card.querySelector('b').innerText),'raw card text')
      card.querySelector('button').click()
      check(!$('#tip').hidden,'metric tooltip')
    }
    check(!$('#notes') && !$('#theme') && !$('#side-links a[href="/saved"]'),'navigation')
    document.body.dataset.verified='passed'
  }catch(e){document.body.dataset.failure=e.message}
})
</script>""".replace("__METRIC_TEXT__",METRIC_TEXT)


SIZES = [(1366,768),(1440,900),(1920,1080),(1024,768),(768,1024),(390,844),(320,568)]

HOME_CHECK = r"""<script>
window.addEventListener('load',()=>{
  const check=(ok,name)=>{if(!ok)throw Error(name)}
  const all=s=>[...document.querySelectorAll(s)]
  const box=e=>e.getBoundingClientRect()
  try {
    const summaries=all('.overview-metric')
    check(summaries.length===4,'summary count')
    check(all('.overview-line').length===3 && all('.vuln-line').length===3,'activity limits')
    check(all('.watch-hit').length===3 && all('.topic-row').length===5,'right widget limits')
    check(!all('.news-card,.news-filters').length,'feed duplication')
    check(document.documentElement.scrollWidth<=innerWidth,'page overflow')
    const widgets=all('.overview>*')
    for(const w of widgets){
      check(w.scrollWidth<=w.clientWidth+1,'overflow in '+(w.id||w.innerText.slice(0,16)))
      check(box(w).width>0 && box(w).height>0,'visible widgets')
    }
    if(innerWidth>=1280){
      check(summaries.every(m=>box(m).top===box(summaries[0]).top),'one metric row')
      for(const w of all('.overview-metric,#priorities,#source-health,#watch-activity,#topics')){
        check(box(w).bottom<=innerHeight,'below fold '+w.id+' at '+innerWidth+'x'+innerHeight)
      }
    }
    for(const m of summaries){
      const help=m.querySelector('.help')
      help.focus()
      check(!document.querySelector('#tip').hidden && help.getAttribute('aria-expanded')==='true','metric help')
    }
    document.body.dataset.verified='passed'
  }catch(e){document.body.dataset.failure=e.message}
})
</script>"""


def home_fixture():
    from datetime import datetime, timezone, timedelta
    import index_db
    now=datetime.now(timezone.utc)
    with storage.connect() as db:
        db.execute("INSERT INTO news_watchlists(name,kind,term,created) VALUES('Linux','Keyword','Linux',?)",(now.timestamp(),))
        for i in range(8):
            date=(now-timedelta(minutes=i+1)).replace(tzinfo=None).isoformat()
            index_db.store(db,(f'CVE-2025-{1000+i}',date,date,9.6,'Linux security advisory '*7,set(),1,'NVD'))
    news.store_items('bleepingcomputer',[dict(title='Linux security update '+str(i),
        excerpt='Windows Google Apple GitHub',url='https://example.org/update/'+str(i),
        published=now.timestamp()-i-1) for i in range(4)])
    app.persist_briefing('24h','fixture','sample','Daily summary '*24,[])
    return app.render('/')



def main():
    browser = next((path for name in ('google-chrome','chromium','chromium-browser')
                    if (path:=shutil.which(name))), None)
    if not browser:
        print('Chrome or Chromium is required.')
        return 1
    with tempfile.TemporaryDirectory() as folder,patch.object(storage,'DB',Path(folder)/'fixture.db'):
        storage.init()
        news.store_items('bleepingcomputer',[dict(title='Test story',excerpt='Example',url='https://example.org/a')])
        report = app.report('CVE-2025-1111',{'NVD':{'metrics':{'cvssMetricV31':[{'cvssData':{'baseScore':8.1}}]}}})
        page = ui.shell('/news','Article detail','article=1',app.news_page({'article':['1']})+report)
        for name,source,check in [('Home',home_fixture(),HOME_CHECK),('Report',page,CHECK)]:
            # Block all network requests in these isolated file-based fixtures.
            source=source.replace('<head>',"""<head><meta http-equiv="Content-Security-Policy" content="connect-src 'none'">""")
            path=Path(folder)/'view.html'
            path.write_text(source.replace('</body>',check+'</body>'))
            for width,height in SIZES:
                run = subprocess.run([browser,'--headless','--disable-background-networking','--no-first-run',
                    '--user-data-dir='+folder+'/profile',f'--window-size={width},{height}',
                    '--dump-dom',path.as_uri()],capture_output=True,text=True,timeout=35)
                if run.returncode or 'data-verified="passed"' not in run.stdout:
                    reason = run.stdout.partition('data-failure="')[2].partition('"')[0]
                    print(name,width,height,'failed',reason or run.stderr[-300:] or 'browser did not run the checks')
                    return 1
                print(name,width,height,'Chrome rendering checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
