"""Live host checks. Run with /usr/bin/python3 -B -m tools.verify_ubuntu on the Ubuntu desktop."""
import json
import re
import socket
from time import monotonic, sleep
from urllib.parse import urlsplit

from tools.verify_browser import METRIC_TEXT
import article_reader
import ollama_cve
import storage

BASE = 'http://127.0.0.1:8765'
PUBLISHERS = ('Krebs on Security','BleepingComputer','Cloudflare Security',
              'Google Security Blog','SecurityWeek')


def publishers():
    full = []
    partial = []
    for publisher in PUBLISHERS:
        with storage.connect() as db:
            row = db.execute("""SELECT a.id,a.url FROM news_articles a
                JOIN news_sources s ON s.id=a.source_id
                WHERE s.enabled AND s.name=? ORDER BY coalesce(a.published,a.retrieved) DESC LIMIT 1""",
                (publisher,)).fetchone()
        if not row:
            print(publisher,'SKIP · disabled or no cached stories')
            continue
        try:
            article = article_reader.context(row[0])
            print(publisher,row[0],article['coverage'],len(article['text']),'context characters')
            if article.get('reason'):
                print('  Coverage reason ·',article['reason'])
            if article['coverage'] == article_reader.FULL:
                full.append(publisher)
            elif article['coverage'] == article_reader.PARTIAL:
                partial.append(publisher)
            if article['coverage'] == article_reader.FAILED:
                socket.getaddrinfo(urlsplit(row[1]).hostname,443)
        except (OSError,ValueError,RuntimeError) as exc:
            print(publisher,'diagnostic',type(exc).__name__)
    print('Publisher text retrieved',len(full)+len(partial),'of',len(PUBLISHERS),
          '· full',len(full),'· partial',len(partial))
    return len(full)==len(PUBLISHERS)


def qwen():
    models = [name for name in ollama_cve.models() if 'qwen' in name.lower()]
    model = ollama_cve.choose(models)
    if not model:
        raise RuntimeError('No local Qwen tag detected')
    ollama_cve.verify_model(model)
    started = monotonic()
    result = ollama_cve.stream_chat(model,[{'role':'user','content':
        'Reply with only the result of 37 plus 46, in digits.'}],'0')
    print('Model',model,'elapsed',round(monotonic()-started,2),'s')
    return bool(re.fullmatch(r'83\.?',result.strip()))


# All browser assertions execute against the running local app in an ephemeral WebKit view.
SIDEBAR = r"""(()=>{
    const rail=document.querySelector('#sidebar'), toggle=document.querySelector('#toggle')
    if(toggle.getAttribute('aria-expanded')==='true')toggle.click()
    const icons=[...rail.querySelectorAll('#side-links a svg')]
    const labels=[...rail.querySelectorAll('span,.tagline,.local')]
    const links=[...rail.querySelectorAll('#side-links a')]
    const tip=document.querySelector('#rail-tip')
    const accessible=links.every(a=>{
        a.focus()
        return a.getAttribute('aria-label') && !tip.hidden &&
          tip.textContent===a.getAttribute('aria-label') && a.tabIndex>=0
    })
    return {
      collapsed:labels.length>0 && labels.every(n=>!n.getClientRects().length) &&
        rail.scrollWidth<=rail.clientWidth,
      distinct:icons.length===8 && new Set(icons.map(i=>i.innerHTML)).size===8,
      centered:icons.every(i=>Math.abs(i.getBoundingClientRect().left+10-rail.clientWidth/2)<2 &&
        i.getBoundingClientRect().width===20 && parseFloat(getComputedStyle(i).strokeWidth)===1.75),
      accessible,active:rail.querySelectorAll('a[aria-current=page]').length===1
    }
})()"""
METRICS = r"""(()=>{
    const cards=[...document.querySelectorAll('#overview .metric')]
    return ['CVSS','EPSS','CISA KEV','PoC signal'].map((name,i)=>{
        const card=cards[i]
        const value=card?.querySelector('b')?.innerText,help=card?.querySelector('button.help')
        if(!help || !value || !(__METRIC_TEXT__)(name,card.innerText,value))return false
        help.click()
        return !document.querySelector('#tip').hidden && help.getAttribute('aria-expanded')==='true'
    })
})()""".replace("__METRIC_TEXT__",METRIC_TEXT)
DARK = """getComputedStyle(document.documentElement).colorScheme.includes('dark') &&
    getComputedStyle(document.body).backgroundColor==='rgb(8, 15, 25)'"""


def browser():
    import gi
    gi.require_version('Gtk','3.0')
    gi.require_version('WebKit2','4.1')
    from gi.repository import Gtk, WebKit2, GLib
    if not Gtk.init_check()[0]:
        raise RuntimeError('No accessible Ubuntu desktop display')
    with socket.create_connection(('127.0.0.1',8765),timeout=3):
        pass
    window = Gtk.Window()
    window.set_default_size(1280,800)
    view = WebKit2.WebView.new_with_context(WebKit2.WebContext.new_ephemeral())
    window.add(view)
    window.show_all()

    def wait(test, seconds=30):
        deadline = monotonic()+seconds
        while monotonic()<deadline:
            GLib.MainContext.default().iteration(False)
            if test():
                return
            sleep(.01)
        raise RuntimeError('Timed out waiting for browser')

    def evaluate(source):
        results = []
        def done(webview, response, _=None):
            try:
                results.append(json.loads(webview.evaluate_javascript_finish(response).to_string()))
            except Exception:
                results.append(None)
        view.evaluate_javascript('JSON.stringify('+source+')',-1,None,None,None,done,None)
        wait(lambda: results,5)
        if results[0] is None:
            raise RuntimeError('Browser assertion script failed')
        return results[0]

    def loaded(path):
        wait(lambda: view.get_uri()==BASE+path and not view.is_loading())
        if not evaluate(DARK):
            raise RuntimeError('Dark theme failed on '+path)
        print('Dark theme PASS',path)

    try:
        view.load_uri(BASE+'/')
        loaded('/')
        values = evaluate(SIDEBAR)
        print('Sidebar',values)
        overview = evaluate("""document.querySelectorAll('.overview-metric').length===4 &&
            document.querySelectorAll('#priorities .overview-line').length<=3 &&
            document.querySelectorAll('.vuln-line').length<=3 && document.querySelectorAll('.watch-hit').length<=3 &&
            document.querySelectorAll('.topic-row').length<=5 &&
            !!document.querySelector('#source-health') && !document.querySelector('.news-card,.news-filters')""")
        if not overview:
            raise RuntimeError('Home overview or card limits failed')
        print('Home overview PASS')
        for width,height in ((1366,768),(1440,900),(1920,1080)):
            window.resize(width,height)
            wait(lambda: evaluate('window.innerWidth')>=width-100,5)
            briefing=evaluate(r"""(()=>{
                const root=document.querySelector('#briefing-widget')
                const paragraphs=root.querySelectorAll('.brief-exec p')
                const height=root.getBoundingClientRect().height
                const ok=paragraphs.length>=2 && paragraphs.length<=3 &&
                    !document.querySelector('#daily-dialog,.brief-open') &&
                    !!root.querySelector('.brief-citation-line a[href]') &&
                    (innerWidth<1440 || (height>=210 && height<=233))
                return {ok,height,width:innerWidth,
                        viewportHeight:window.innerHeight,pageHeight:document.documentElement.scrollHeight}
            })()""")
            print('Daily briefing layout',width,briefing)
            if not briefing['ok']:raise RuntimeError('Daily briefing layout check failed')
            if width>=1440 and briefing['pageHeight']>briefing['viewportHeight']+2:
                raise RuntimeError(f'Home needs vertical scrolling at {width}px')
        view.load_uri(BASE+'/news?range=all')
        loaded('/news?range=all')
        story = evaluate("""(()=>{
            const a=document.querySelector('.news-card h3 a')
            if(!a || !a.innerText.trim() || !a.getClientRects().length || a.origin!==location.origin ||
               !/^\\/news\\?article=\\d+$/.test(a.pathname+a.search))return ''
            const path=a.pathname+a.search
            setTimeout(()=>a.click(),100)
            return path
        })()""")
        if not story:
            raise RuntimeError('No visible local story link in News Feed')
        print('News Feed PASS · following',story)
        loaded(story)
        wait(lambda: evaluate("!!document.querySelector('[data-coverage]') && !document.querySelector('[data-coverage]').innerText.includes('Checking')"))
        detail = evaluate("""!!document.querySelector('.article-ai') &&
            !!document.querySelector('.news-card a[rel~="noreferrer"]') &&
            !!document.querySelector('.news-card h3').innerText.trim()""")
        print('Article controls',detail,evaluate("document.querySelector('[data-coverage]').innerText"))
        path='/?id=CVE-2021-44228'
        view.load_uri(BASE+path)
        loaded(path)
        wait(lambda: evaluate("document.querySelectorAll('#overview .metric').length===4"))
        checks = evaluate(METRICS)
        print('CVSS, EPSS, CISA KEV, PoC signal',checks)
        return all(values.values()) and detail and all(checks)
    finally:
        window.destroy()


def main():
    failed = 0
    for label,check in [('Publisher full text',publishers),('Qwen inference',qwen),('WebKit browser',browser)]:
        try:
            ok = check()
        except Exception as exc:
            print(label,type(exc).__name__,str(exc)[:160])
            ok = False
        print(label,'PASS' if ok else 'INCOMPLETE',flush=True)
        failed += int(not ok)
    article_reader.cache.clear()
    return int(bool(failed))


if __name__=='__main__':
    raise SystemExit(main())
