from ui import help_button as help_for, shell
import technical
import research_export
import ai_service
import ai_routes
import workspace
import evidence
import os
from html import escape
import re

def feeds(c):
    return {
        'GitHub':'https://api.github.com/advisories?cve_id='+c,
        'Ubuntu':'https://ubuntu.com/security/cves/'+c+'.json',
        'Red Hat':'https://access.redhat.com/hydra/rest/securitydata/cve/'+c+'.json',
        'OSV':'https://api.osv.dev/v1/vulns/'+c,
        'CIRCL':'https://vulnerability.circl.lu/api/cve/'+c,
    }

def directory(c):
    links=[
    ('CVE.org','Primary record','www.cve.org/'+('CVERecord?id='+c if c else '')),
    ('NVD','Scoring and reference tags','nvd.nist.gov/'+('vuln/detail/'+c if c else '')),
    ('FIRST EPSS','30-day probability','www.first.org/epss/'),
    ('CISA KEV','Known exploitation','www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+c),
    ('CIRCL','Aggregated records','vulnerability.circl.lu/'+('vuln/'+c if c else '')),
    ('OSV','Package versions','osv.dev/list?q='+c),
    ('GitHub Advisory Database','Dependency patches','github.com/advisories?query='+c),
    ('Ubuntu Security Notices','Distribution patches','ubuntu.com/security/notices?details='+c),
    ('Red Hat','Distribution patches','access.redhat.com/security/cve/'+c),
    ('VulnCheck','Exploitation intelligence','www.vulncheck.com/kev'),
    ('CERT/CC','Vulnerability notes','www.kb.cert.org/vuls/'),
    ('Zero Day Initiative','Coordinated disclosures','www.zerodayinitiative.com/advisories/'),
    ('OpenCVE','Monitoring','app.opencve.io/cve/'+c),
    ('CISA ICS Advisories','Industrial systems','www.cisa.gov/news-events/ics-advisories'),
    ('MITRE ATT&CK','Behavior reference','attack.mitre.org/')]
    for name,repo in [('SigmaHQ','SigmaHQ/sigma'),('YARA Rules','Yara-Rules/rules'),('Elastic Detection Rules','elastic/detection-rules'),('Splunk Security Content','splunk/security_content'),('Wazuh Ruleset','wazuh/wazuh/tree/master/ruleset')]:
        links.append((name,'Detection library','github.com/'+repo))
    out = """<section id="resources"><h2>Research library</h2>
    <input style="width:100%" type="search" aria-label="Filter resources" placeholder="Filter resources"
    oninput="for(const card of document.querySelectorAll('.resource'))card.hidden=!card.textContent.toLowerCase().includes(this.value.toLowerCase())">
    <div class="resources">"""
    for i,(name,label,url) in enumerate(links):
        term = 'EPSS' if name=='FIRST EPSS' else name
        out+=f'<div class="resource"><a href="https://{url}" target="_blank" rel="noreferrer">{escape(name)} ↗<br><small>{label} · {"API" if i<9 else "Manual"}</small></a>{help_for(term)}</div>'
    return out+'</div></section>'


def details(c,d):
    out=['<article id="patches"><h3>Package fixes and supporting evidence</h3>']
    def line(source,value):
        out.append('<p><strong>'+escape(source)+'</strong>'+help_for(source)+' · '+escape(str(value))+'</p>')
    a=d.get('CVE.org') or {}
    n=d.get('NVD') or {}
    k=d.get('CISA') or {}
    tags={t for r in n.get('references',[]) for t in r.get('tags',[])}
    line('Sources returning data', ', '.join(name for name,val in d.items() if val) or 'None')
    if d.get('GitHub')==[]: line('GitHub','No matching advisories returned')
    line('Vendor confirmation','Review advisory content' if 'Vendor Advisory' in tags else 'Unverified')
    line('Patch availability','Tagged by NVD' if 'Patch' in tags and any(
        'Patch' in ref.get('tags',[]) and 'Broken Link' not in ref.get('tags',[]) for ref in n.get('references',[])) else 'Unconfirmed')
    if k:
        line('CISA KEV',k.get('product','Unknown'))
    line('Ransomware',k.get('knownRansomwareCampaignUse','Unknown'))
    weaknesses = sorted({v['value'] for row in n.get('weaknesses',[]) for v in row.get('description',[])
                         if v.get('value','').startswith('CWE-')})
    line('CWE',', '.join(weaknesses) or 'No weakness classification returned')
    platforms = sorted({m['criteria'] for cfg in n.get('configurations',[]) for node in cfg.get('nodes',[])
                        for m in node.get('cpeMatch',[]) if m.get('vulnerable') and m.get('criteria')})
    if platforms:
        line('CPE',platforms[0])
        if len(platforms)>1:
            out.append(f'<details><summary>{len(platforms)-1} more affected platform identifiers</summary>')
        out.extend('<p>'+escape(v)+'</p>' for v in platforms[1:])
        if len(platforms)>1: out.append('</details>')
    else:
        line('CPE','No affected platform identifiers returned')
    for name in feeds(c):
        v=d.get(name)
        if not v: continue
        rows=[]
        try:
            if name=='GitHub':
                for advisory in v:
                    if advisory.get('cve_id')!=c: continue
                    for item in advisory['vulnerabilities']:
                        fix=item.get('first_patched_version')
                        if isinstance(fix,dict): fix=fix.get('identifier')
                        rows.append(f"{item['package']['name']} {item['vulnerable_version_range']} → first patch {fix or 'unspecified'}")
            elif name=='OSV' and v.get('id')==c:
                for item in v.get('affected',[]):
                    for span in item.get('ranges',[]):
                        for event in span.get('events',[]):
                            if 'fixed' in event: rows.append(item['package']['name']+' → fixed '+event['fixed'])
            elif name=='Ubuntu' and v.get('id','').upper()==c:
                for pkg in v.get('packages',[]):
                    for st in pkg.get('statuses',[]):
                        if st.get('release_codename')=='noble':
                            rows.append('24.04 LTS · '+pkg['name']+' · '+st['status']+' '+str(st.get('description') or ''))
                for notice in v.get('notices_ids',[]):
                    ident=notice.get('id') if isinstance(notice,dict) else notice
                    if re.fullmatch('USN-[0-9-]+',str(ident)): out.append(f'<a href="https://ubuntu.com/security/notices/{ident}">{ident} ↗</a>')
            elif name=='Red Hat' and v.get('name')==c:
                for fix in v.get('affected_release',[]): rows.append(fix['product_name']+' · '+fix['advisory']+' · '+str(fix.get('package','')))
                if v.get('mitigation'): rows.insert(0,v['mitigation']['value'])
            elif name=='CIRCL' and v.get('cveMetadata',{}).get('cveId')==c:
                meta=v['cveMetadata']
                rows.append(meta['state']+' · record updated '+meta.get('dateUpdated','unknown'))
        except (TypeError,ValueError,AttributeError,KeyError):
            rows.append('Incomplete response. Verify at source.')
        if rows:
            out.append('<details open><summary>'+name+' · '+str(len(rows))+' entries</summary><ul>')
            out.extend('<li>'+escape(str(row))+'</li>' for row in dict.fromkeys(rows))
            out.append('</ul></details>')
    out.append('<small>Use the vendor’s guidance for your exact release. A reference tag alone cannot confirm applicability. Aggregators may repeat the same record.</small></article>')
    return ''.join(out)

import json, re, webbrowser, sys
from html import escape
from urllib.request import urlopen, Request
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, wait
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone
import storage
import index_db
import sync_nvd
from urllib.error import HTTPError
from time import time, monotonic, sleep
from threading import Lock, Thread
import gzip

catalog_lock = Lock()
last_failure = 0
gate = Lock()
next_call = 0


def read(url):
    global next_call
    if url.startswith('https://services.nvd.nist.gov/'):
        with gate:
            sleep(max(0, next_call-monotonic()))
            next_call = monotonic()+6.2
    headers = {'User-Agent':'CVE-Watch/4', 'Accept-Encoding':'gzip'}
    with urlopen(Request(url, headers=headers), timeout=25) as r:
        stream = gzip.GzipFile(fileobj=r) if r.headers.get('Content-Encoding')=='gzip' else r
        raw = stream.read(32*1024*1024+1)
        if len(raw)>32*1024*1024:
            raise ValueError('Response too large')
        return json.loads(raw)


def reason(error):
    if isinstance(error, HTTPError):
        return 'HTTP '+str(error.code)
    if isinstance(error, OSError):
        return 'connection failed or timed out'
    return 'invalid response'


def catalog():
    global last_failure
    with catalog_lock:
        stamp, old = storage.cached('kev')
        if time()-stamp < storage.TTL or time()-last_failure < 300:
            return old or {}
        for url in ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                    'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'):
            try:
                data = read(url)
                rows = {v['cveID']:v for v in data['vulnerabilities']}
                if not rows or len(rows)!=data.get('count',len(rows)):
                    raise ValueError()
                for ident,v in rows.items():
                    if not valid(ident) or not isinstance(v['vulnerabilityName'],str):
                        raise ValueError()
                    datetime.strptime(v['dateAdded'],'%Y-%m-%d')
            except Exception as error:
                print('KEV update:', reason(error), file=sys.stderr)
                continue
            storage.put('kev', rows)
            last_failure = 0
            return rows
        last_failure = time()
        return old or {}


def updater():
    while True:
        try:
            storage.sync_references()
        except Exception as error:
            print('Metadata update failed:',type(error).__name__,file=sys.stderr)
        try:
            catalog()
        except Exception as error:
            print('Update failed:',type(error).__name__,file=sys.stderr)
        sleep(300)


def valid(c):
    return re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',c)


# Share one bounded provider pool across browser tabs. Completed lookups
# briefly retain their results so polling never launches duplicate requests.
report_pool = ThreadPoolExecutor(8)
report_lock = Lock()
reports = {}


def fetch_source(c, name, url):
    if name == 'CISA':
        rows = catalog()
        warning = 'CISA update failed'+(' · cached catalog' if rows else '') if last_failure else ''
        return rows.get(c,{}) if rows else None, warning
    try:
        d = read(url)
        if name=='CVE.org': d=d['containers']['cna']
        if name=='NVD': d=d['vulnerabilities'][0]['cve']
        if name=='FIRST':
            d=d['data'][0]
            float(d['epss'])
        if not isinstance(d,list if name=='GitHub' else dict):
            raise ValueError()
    except Exception as error:
        return None, name+' · '+reason(error)
    storage.put(c+'/'+name,d)
    return d, ''


def start_report(c):
    urls={'CVE.org':'https://cveawg.mitre.org/api/cve/'+c,
          'NVD':'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='+c,
          'FIRST':'https://api.first.org/data/v1/epss?cve='+c,
          'CISA':''}
    urls.update(feeds(c))
    values, pending, stale = {}, {}, set()
    for name,url in urls.items():
        stamp, old = storage.cached('kev' if name=='CISA' else c+'/'+name)
        values[name] = old.get(c,{}) if name=='CISA' and old else old
        if time()-stamp >= storage.TTL:
            if old is not None:
                stale.add(name)
            pending[name] = report_pool.submit(fetch_source,c,name,url)
    return values,pending,stale


def lookup(c):
    with report_lock:
        for key,(expires,(_,tasks,_)) in list(reports.items()):
            if expires <= monotonic() and all(f.done() for f in tasks.values()):
                del reports[key]
        if c not in reports:
            if len(reports)>=16:
                idle = next((key for key,(_,(_,tasks,_)) in reports.items()
                             if all(f.done() for f in tasks.values())),None)
                if idle is None:
                    return {}, ['Report queue busy. Retry shortly.'], []
                del reports[idle]
            reports[c] = monotonic()+60, start_report(c)
        _,(base,tasks,stale) = reports[c]
    values, warnings, pending = base.copy(), [], []
    for name,future in tasks.items():
        if not future.done():
            pending.append(name)
            if name in stale:
                warnings.append(name+' · stale cache')
            continue
        try:
            value, warning = future.result()
        except Exception as error:
            value, warning = None, name+' · '+reason(error)
        if value is not None:
            values[name] = value
        if warning:
            warnings.append(warning+(' · stale cache' if value is None and name in stale else ''))
    return values,warnings,pending


def english(rows):
    return ' '.join(x['value'] for x in rows if x.get('lang','').startswith('en'))

def affected_products(record):
    items = []
    for item in record.get('affected') or []:
        if not isinstance(item, dict):
            continue
        name = ' · '.join(str(item[key]) for key in ('vendor','product') if item.get(key))
        versions = []
        for row in item.get('versions') or []:
            if not isinstance(row, dict) or row.get('status') != 'affected':
                continue
            label = str(row.get('version', 'unspecified'))
            if row.get('lessThan'):
                label += ' to before ' + str(row['lessThan'])
            elif row.get('lessThanOrEqual'):
                label += ' through ' + str(row['lessThanOrEqual'])
            if row.get('changes'):
                label += ' (exceptions apply)'
            versions.append(label)
        if name:
            summary = ', '.join(versions) or 'Check the vendor advisory for versions'
            items.append(f'<li><strong>{escape(name)}</strong> · {escape(summary)}</li>')
    if not items:
        return ''
    return ('<h4>Affected products reported by CVE.org</h4><ul>'+''.join(items)+
            '</ul><small>Check the advisory for platform restrictions and version exceptions.</small>')


def metadata_panel(cve=None):
    status = storage.reference_status(cve)
    heading = '<h4>Metasploit references</h4>'
    if not status:
        return heading+'<p>No local metadata loaded. See the README for import instructions.</p>'
    modified, imported, failed, found = status
    if not imported:
        return heading+'<p class="warn">Metadata import failed. Check the local JSON file.</p>'
    def utc(stamp):
        return datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    out = heading
    if failed:
        out += '<p class="warn">Refresh failed. Showing the last successful import.</p>'
    if time()-modified > 30*86400:
        out += '<p class="warn">The metadata file is over 30 days old.</p>'
    if cve:
        out += '<p>'+('CVE cited in local metadata' if found else 'No matching citation in this snapshot')+'</p>'
        out += '<p>A citation does not establish that a working exploit exists.</p>'
    return out+f'<small>File modified {utc(modified)} · Imported {utc(imported)}</small>'


def poc_link(url):
    """Only navigation to public HTTPS hosts; never fetch or embed a reference."""
    from ipaddress import ip_address
    if not isinstance(url,str) or len(url)>2048 or any(ord(c)<33 or ord(c)==127 for c in url):
        return None
    try:
        parsed=urlsplit(url)
        host=parsed.hostname
        if parsed.scheme!='https' or not host or parsed.username or parsed.password:
            return None
        if host.lower()=='localhost' or host.lower().endswith('.localhost') or '.' not in host:
            return None
        try:
            if not ip_address(host).is_global:
                return None
        except ValueError:
            pass
        if parsed.port not in (None,443):
            return None
        return host
    except ValueError:
        return None


def mechanism(c):
    if c != 'CVE-2017-0144':
        return ''
    return ("<section class=\"mechanism\"><h4>How this vulnerability works</h4>"
            "<p>The affected Windows SMBv1 server handles specially crafted network requests incorrectly. "
            "A remote attacker can use that flaw to cause code execution on a vulnerable system. "
            "The published record does not by itself establish that a specific host is vulnerable.</p>"
            "<h4>Defensive checks</h4><ul>"
            "<li>Identify systems that still expose SMBv1 and check access to SMB services.</li>"
            "<li>Confirm the appropriate MS17-010 update is installed for each affected Windows release.</li>"
            "<li>Investigate unexpected SMB traffic and signs of lateral movement.</li></ul>"
            '<p><a href="https://nvd.nist.gov/vuln/detail/CVE-2017-0144" target="_blank" rel="noopener noreferrer">NVD record ↗</a> '
            '<a href="https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010" target="_blank" rel="noopener noreferrer">Microsoft MS17-010 guidance ↗</a></p></section>')


def poc_catalogs(c):
    """Links to external CVE searches. No repository content is fetched."""
    from urllib.parse import quote
    query=quote(c,safe='')
    sources=[
        ('PoC Index','Aggregated PoC research','https://pocindex.io/'+query),
        ('Exploit Database','Published exploit archive','https://www.exploit-db.com/search?cve='+quote(c.removeprefix('CVE-'),safe='')),
        ('Metasploit Framework','Module repository search','https://github.com/rapid7/metasploit-framework/search?q='+query+'&type=code'),
        ('Nuclei templates','Detection template repository search','https://github.com/projectdiscovery/nuclei-templates/search?q='+query+'&type=code'),
        ('Vulhub','Vulnerable environment repository search','https://github.com/vulhub/vulhub/search?q='+query+'&type=code'),
        ('GitHub code search','Public repository search','https://github.com/search?q='+query+'&type=code'),
    ]
    cards=[]
    for name,description,url in sources:
        cards.append('<a class="poc-source" href="'+escape(url,quote=True)+'" target="_blank" '
                     'rel="noopener noreferrer"><strong>'+escape(name)+' ↗</strong><small>'+escape(description)+'</small></a>')
    return ('<section class="poc-catalogs"><h4>Explore other public PoC sources</h4>'
            '<p>These links run a CVE search on external sites. A search result is not a verified match or evidence of exploitation.</p>'
            '<div class="poc-sources">'+''.join(cards)+'</div></section>')


def poc_status(c, nvd, cna, kev, kev_record=None):
    out = '<article id="poc"><h3>Proof of concept (PoC) references'+help_for('PoC signal')+'</h3><details open class="long-section"><summary>Show or hide PoC intelligence</summary>'
    out += mechanism(c)
    out += ('<p class="poc-context">Exploit-tagged references below may lead to research code. '
            'Use them to identify observable behavior and validate source credibility. '
            'A link does not establish that the code works for this CVE.</p>')
    listed={}
    for source, record in [('NVD', nvd), ('CVE.org', cna)]:
        refs = record.get('references')
        status = 'Reference data unavailable'
        if isinstance(refs,list):
            tagged=[ref for ref in refs if isinstance(ref,dict) and
                    any(str(tag).lower()=='exploit' for tag in ref.get('tags',[]))]
            count=len(tagged)
            status = f'{count} references tagged as exploits' if count else 'No exploit tags found'
            if count==1:
                status = '1 reference tagged as an exploit'
            for ref in tagged:
                url=ref.get('url')
                host=poc_link(url)
                if host:
                    listed.setdefault(url,(host,[]))[1].append(source)
        out += f'<p><strong>{source}</strong>{help_for(source)} · {status}</p>'
    if listed:
        out+='<h4>Public PoC and exploit-tagged references</h4><ul class="poc-list">'
        for url,(host,sources) in list(listed.items())[:20]:
            out+=(f'<li><a href="{escape(url,quote=True)}" target="_blank" '
                  f'rel="noopener noreferrer">Open reference at {escape(host)} ↗</a> '
                  f'<small>Tagged by {escape(", ".join(dict.fromkeys(sources)))}</small></li>')
        out+='</ul>'
        if len(listed)>20:
            out+='<p>Additional references are available in the source records.</p>'
    out+=poc_catalogs(c)
    kev_record=kev_record or {}
    if kev_record:
        out+='<p><strong>Confirmed exploitation</strong> · CISA KEV'
        if kev_record.get('dateAdded'):
            out+=' · Listed '+escape(str(kev_record['dateAdded']))
        out+='</p>'
        if kev_record.get('knownRansomwareCampaignUse')=='Known':
            out+='<p>Ransomware campaign use · CISA reports Known</p>'
    elif listed:
        out+='<p><strong>Reported research</strong> · Exploit-tagged references; exploitation in the wild is unconfirmed by this evidence.</p>'
    else:
        out+='<p><strong>Evidence confidence</strong> · No exploit-tagged reference is available in these records.</p>'
    out += metadata_panel(c)
    out += ('<small>References open in a new browser tab. CVE Watch displays links only and does not load or run code. '
            'An exploit tag does not verify that code works. CISA tracks known exploitation separately.</small>'
            f'<p>CISA KEV · {kev}</p>'
            f'<a href="https://nvd.nist.gov/vuln/detail/{c}">NVD record ↗</a>'
            f'<a href="https://www.cve.org/CVERecord?id={c}">CVE.org record ↗</a></details></article>')
    return out


def fact_rows(facts,field,empty='Not stated in loaded records'):
    rows=facts.get(field,[])
    if not rows: return '<p class="muted">'+escape(empty)+'</p>'
    return ''.join('<p class="evidence-row"><strong>'+escape(row['value'])+'</strong> '
                   '<small>'+escape(row['source'])+' · '+escape(row['kind'])+
                   ((' · '+escape(row['evidence'])) if row['evidence'] and row['evidence']!=row['value'] else '')+
                   '</small></p>' for row in rows[:8])


def human_date(value):
    if not value: return 'Unavailable'
    try: return datetime.fromisoformat(str(value).replace('Z','+00:00')).strftime('%b %-d, %Y')
    except ValueError: return escape(str(value)[:32])


def source_panel(c,d,pending,warnings):
    names=['CVE.org','NVD','FIRST','CISA',*feeds(c)]
    rows=[]
    for name in names:
        if name in pending: state='Query in progress'
        elif any(w.startswith(name+' ·') or w.startswith(name+' update failed') for w in warnings):
            state='Rate limited' if any(w.startswith(name) and 'HTTP 429' in w for w in warnings) else 'Request failed or stale cache'
        elif d.get(name) is None: state='Not queried or unavailable'
        elif d[name]==[] or d[name]=={}: state='Source response · no matching record'
        else: state='Source response · record returned (may be cached)'
        rows.append('<li><strong>'+escape(name)+'</strong> · '+escape(state)+'</li>')
    rows.append('<li><strong>Local NVD index</strong> · Locally indexed metadata; may precede current source responses</li>')
    rows.append('<li><strong>PoC catalogs</strong> · External search shortcuts; results are not verified matches</li>')
    terms=' '.join(help_for(term) for term in ('Patch availability','CWE','CPE','Ransomware'))
    return '<article id="references"><h3>References and source status</h3>'+terms+'<p>Missing data does not prove a fix, PoC, or affected version does not exist.</p><ul>'+''.join(rows)+'</ul><details><summary>Open research source directory</summary>'+directory(c)+'</details></article>'


def report(c,d,pending=(),warnings=()):
    a,n,f,k=[d.get(name) or {} for name in ('CVE.org','NVD','FIRST','CISA')]
    desc=english(a.get('descriptions',[])) or english(n.get('descriptions',[]))
    metrics=n.get('metrics',{})
    scores=[]
    for version in ('V40','V31','V30','V2'):
        candidates=metrics.get('cvssMetric'+version,[])
        if candidates:
            scores.append(next((m for m in candidates if m.get('type')=='Primary'),candidates[0])['cvssData'])
            break
    score=str(scores[0]['baseScore'])+' / 10' if scores else 'Unknown'
    preview = None
    if not n:
        preview = storage.preview(c)
        if preview:
            desc = desc or preview[1]
            if preview[0] is not None:
                score = f'{preview[0]:.1f} / 10'
    epss=f"{float(f['epss']):.3%}" if f else 'Unknown'
    if f and float(f['epss'])>=0.99995: epss='>99.99%'
    kev='Listed' if k else ('Not listed' if d.get('CISA') is not None else 'Unknown')
    refs=n.get('references',[])
    signal='Unknown' if 'references' not in n else ('Exploit tag present' if any('Exploit' in r.get('tags',[]) for r in refs) else 'No exploit tag')
    if a.get('rejectedReasons') or n.get('vulnStatus')=='Rejected':
        return f'<h2>{c}</h2><p>Rejected CVE. <a href="https://www.cve.org/CVERecord?id={c}">Check the official record ↗</a></p>'
    facts=evidence.extract(c,d,preview,technical.VENDOR_CASES.get(c))
    sections = [('overview','Overview'),('affected','Affected Products'),('technical','Technical Analysis'),
                ('poc','PoC Intelligence'),('fix','Remediation'),('detection','Detection'),
                ('references','References'),('notes','Notebook')]
    names=[name for name,suffix in aliases.items() if 'CVE-'+suffix==c]
    out = '<a class="back-results" href="/?sort=new">← Back to results</a><h2>'+c+'</h2>'
    if names: out+='<p><small>Known alias · '+escape(', '.join(names))+'</small></p>'
    out+='<div class="jump" role="navigation" aria-label="Report sections">'
    out += ''.join(f'<a href="#{anchor}" data-section="{anchor}">{label}</a>' for anchor,label in sections)
    out += '</div><div id="overview" class="stats">' 
    severity = ('critical' if scores and float(scores[0]['baseScore'])>=9 or not scores and preview and preview[0] and preview[0]>=9 else
                'high' if scores and float(scores[0]['baseScore'])>=7 or not scores and preview and preview[0] and preview[0]>=7 else
                'medium' if scores and float(scores[0]['baseScore'])>=4 or not scores and preview and preview[0] and preview[0]>=4 else 'low' if score!='Unknown' else 'unknown')
    for label,val,note in [('CVSS',score,'NVD v'+str(scores[0]['version']) if scores and scores[0].get('version') else ('Local index' if preview else 'NVD')),('EPSS',epss,'FIRST · '+f.get('date','30 days')),('CISA KEV',kev,k.get('dateAdded','Known exploitation')),('PoC signal',signal,'NVD · unverified')]:
        out+=f'<div class="metric {severity if label=="CVSS" else ""}">{label}{help_for(label)}<b>{escape(val)}'+((' · '+severity.title()) if label=='CVSS' and severity!='unknown' else '')+'</b><small>{escape(note)}{help_for("NVD") if note.startswith("NVD") else ""}</small></div>'
    out+='</div>'
    if k:
        out+='<p class="warn">CISA lists this vulnerability as exploited in the wild. Review the required action below.</p>'
    source = 'CVE.org' if english(a.get('descriptions',[])) else ('Local index' if preview else ('NVD' if desc else ''))
    out+='<article><h3>Vulnerability overview</h3>'
    dates = [('Published',n.get('published')),('Updated',n.get('lastModified'))]
    out+='<small>'+escape(' · '.join(([source] if source else []) + [
        label+' '+human_date(value) for label,value in dates if value]))+'</small>'
    out+='<p>'+escape(desc or 'No description returned. Check the ID or retry later.')+'</p>'
    if scores and scores[0].get('vectorString'):out+='<p><strong>CVSS vector</strong> · <code>'+escape(scores[0]['vectorString'])+'</code></p>'
    out+='</article>'
    out+='<article id="affected"><h3>Affected Products</h3><div class="fact-grid">'
    for field,label in [('product','Product'),('language','Language'),('vulnerable_versions','Affected versions'),('fixed_versions','Fixed versions')]:
        out+='<section><h4>'+label+'</h4>'+fact_rows(facts,field)+'</section>'
    out+='</div></article>'
    out+=technical.analysis(c,n,a,facts)
    out+='<article id="fix"><h3>Remediation</h3>'
    out+='<div class="fix-prominent"><h4>Fixed version</h4>'+fact_rows(facts,'fixed_versions','No fixed version stated in loaded records')+'</div>'
    out+='<h4>Recommended action</h4>'+fact_rows(facts,'remediation','No explicit remediation found in loaded records. Review the vendor advisory.')
    if facts.get('mitigation'):out+='<h4>Temporary mitigation</h4>'+fact_rows(facts,'mitigation')
    out+='<p>Upgrade the affected package to a vendor-supported fixed build when available. Check direct and transitive dependencies, reinstall or rebuild as needed, then verify the deployed version and configuration against the advisory.</p>'
    links={}
    for r in refs+a.get('references',[]):
        tags={str(tag).lower() for tag in r.get('tags',[])}
        url=r.get('url','')
        if tags & {'exploit','broken link'} or not url.startswith('https://'): continue
        if tags & {'vendor advisory','vendor-advisory','patch','mitigation'}:
            links[url]=urlsplit(url).hostname or 'Advisory'
    if links: out+='<h4>Vendor advisories and patches</h4>'
    for i,(url,host) in enumerate(links.items(),1):
        out+=f'<a href="{escape(url)}" target="_blank" rel="noreferrer">{i}. {escape(host)} ↗</a> '
    out+='</article>'+poc_status(c,n,a,kev,k)+workspace.detection(n,k,c)+source_panel(c,d,pending,warnings)
    return out


from urllib.parse import urlencode

aliases = {
 'Log4Shell':'2021-44228','Heartbleed':'2014-0160','Shellshock':'2014-6271',
 'EternalBlue':'2017-0144','BlueKeep':'2019-0708','Dirty Cow':'2016-5195',
 'Dirty Pipe':'2022-0847','PrintNightmare':'2021-34527','ZeroLogon':'2020-1472',
 'Follina':'2022-30190','Baron Samedit':'2021-3156','PwnKit':'2021-4034',
 'Spring4Shell':'2022-22965','regreSSHion':'2024-6387','React2Shell':'2025-55182',
 'Citrix Bleed':'2023-4966','Ghostcat':'2020-1938','CurveBall':'2020-0601'
}
def key(q):
    return re.sub('[^a-z0-9]','',q.lower())

def badge(score):
    if score is None:
        return '<span class="rating unknown">Unscored</span>'
    level = ('critical' if score>=9 else 'high' if score>=7 else
             'medium' if score>=4 else 'low' if score>0 else 'none')
    return f'<span class="rating {level}">CVSS {score:.1f} · {level.title()}</span>'


def entry(c,title,note,score=False):
    if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',c): return ''
    return f'<a class="item" href="/?id={c}"><div><strong>{c}</strong>{badge(score) if score is not False else ""}</div><span>{escape(title)}</span><small>{escape(note)}</small></a>'

def feed():
    try:
        stamp, records = storage.cached('kev')
        rows=sorted((records or catalog()).values(),key=lambda x:x['dateAdded'],reverse=True)
        if rows:
            if not stamp: stamp=storage.cached('kev')[0]
            status = datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
            return ('<small>Last successful sync · '+status+'</small>'+
                    ('<p class="warn">Stale catalog · automatic retry pending</p>' if time()-stamp>=storage.TTL else ''))+''.join(entry(r['cveID'],r['vulnerabilityName'],'Added '+r['dateAdded']+(' · Ransomware use confirmed' if r.get('knownRansomwareCampaignUse')=='Known' else '')) for r in rows[:10])
    except Exception:
        pass
    return '<p class="warn">Catalog unavailable. Try refreshing later.</p>'


orders={'new':'Newest first','old':'Oldest first','high':'Severity · highest first','low':'Severity · lowest first'}
filters = ('vendor','product','year','severity','kev','patch')


def database_status():
    with storage.connect() as db:
        cursor = sync_nvd.state(db)
        counts = dict(db.execute('SELECT source,count(*) FROM records GROUP BY source'))
        kev = db.execute("SELECT stamp FROM cache WHERE key='kev'").fetchone()
        size = db.execute('PRAGMA page_count').fetchone()[0]*db.execute('PRAGMA page_size').fetchone()[0]
    def date(ms):
        return sync_nvd.iso(ms)[:16].replace('T',' ')+' UTC' if ms else 'Never'
    if cursor.get('phase')=='history':
        progress = 'Backfill in progress · working backwards from '+date(cursor['end'])
        if cursor.get('success'):
            progress += ' · completed through '+date(cursor['anchor'])+' from '+date(cursor['end']+1)
    elif cursor:
        progress = 'History complete · changes through '+date(cursor['watermark'])
    else:
        progress = 'Waiting for first NVD window'
    if cursor.get('total'):
        progress += f" · {cursor['offset']:,} of {cursor['total']:,} in window"
    nvd = 'Available' if cursor.get('last_page') else 'Pending'
    if cursor.get('error'):
        nvd = cursor['error']+' · retry '+date(cursor['retry'])
    cisa = 'Unavailable' if not kev else ('Cached · stale' if time()-kev[0]>=storage.TTL else 'Available')
    return f"""<article><h3>Database status</h3>
    <div class="stats"><div>Indexed CVEs<b>{sum(counts.values()):,}</b></div>
    <div>NVD records{help_for("NVD")}<b>{counts.get('NVD',0):,}</b></div>
    <div>Database size<b>{size/1048576:.1f} MiB</b></div></div>
    <p>{escape(progress)}</p><small>Last completed sync window · {date(cursor.get('success'))}<br>
    NVD{help_for("NVD")} · {escape(nvd)} &nbsp; CISA KEV{help_for("CISA KEV")} · {cisa}<br>
    Additional coverage · {counts.get('KEV',0):,} KEV-only entries · {counts.get('summary',0):,} legacy summaries</small></article>"""


def status_panel():
    return '<section id="db-status">'+database_status()+"""</section>
    <script>setInterval(async()=>{
      if(document.hidden || document.querySelector('#db-status .help[aria-expanded="true"]'))return;
      try{const r=await fetch('/status');if(r.ok)document.getElementById('db-status').innerHTML=await r.text()}catch{}
    },15000)</script>"""


def browse(q,args):
    values = {key:args.get(key,[''])[0].strip()[:90] for key in filters}
    order = args.get('sort',['new'])[0]
    if order not in orders:
        order='new'
    raw=args.get('p',['1'])[0]
    page=int(raw) if re.fullmatch('[0-9]{1,6}',raw) else 1
    count,pos,rows=index_db.search(q,order,page,**values)
    pages=max(1,(count+24)//25)
    def link(page):
        return '/?'+escape(urlencode(dict(id=q,sort=order,p=page,**values)))
    def select(name,label,choices,current):
        options=''.join(f'<option value="{value}" {"selected" if current==value else ""}>{text}</option>'
                        for value,text in choices.items())
        term = {'severity':'CVSS','patch':'Patch availability','kev':'CISA KEV'}.get(name)
        attrs = ' onchange="this.form.submit()"' if name=='sort' else ''
        return (f'<div class="field"><label for="f-{name}">{label}</label>{help_for(term)}'
                f'<select id="f-{name}" name="{name}"{attrs}>{options}</select></div>')
    used=sum(bool(v) for v in values.values())
    out=f'<article><form style="display:block"><input type="hidden" name="id" value="{escape(q)}">'
    out+=f'<div class="sorter"><h3 style="margin:0 auto 0 0">{count:,} local matches · {escape(q or "All CVEs")}</h3>'
    out+=select('sort','Sort by',orders,order)+'</div>'
    out+=f'<details class="filters-panel" {"open" if used else ""}><summary>Filters · {used} active</summary><div class="filters">'
    for field,label in [('vendor','Vendor'),('product','Product'),('year','Publication year')]:
        info=help_for('CPE') if field=='product' else ''
        out+=f'<div class="field"><label for="f-{field}">{label}</label>{info}<input id="f-{field}" name="{field}" value="{escape(values[field])}" placeholder="Any" maxlength="90"></div>'
    for field,label,choices in [('severity','CVSS severity',index_db.SEVERITY),('kev','CISA KEV',('Yes','No')),
                               ('patch','Patch availability',('Yes','No'))]:
        out+=select(field,label,{'':'Any',**{x:x for x in choices}},values[field])
    out+='<button>Apply filters</button></div><a href="/?'+escape(urlencode(dict(id=q,sort=order)))+'">Clear filters</a></details></form>'
    with storage.connect() as db:
        cursor=sync_nvd.state(db)
    if cursor.get('phase')!='modified':
        out+='<p class="warn">History is incomplete. Newest first uses the latest publication dates indexed so far.</p>'
    out+='<small>Local coverage only. Dates are publication dates. Undated entries appear last by date. A patch tag is evidence of a reference, not a verified fix.</small>'
    if not count:
        out+='<p>No indexed matches yet. Check coverage below or broaden the filters.</p>'
    def pager():
        return '<p class="pager"><a href="'+link(pos)+'">Refresh results</a>'+ (f'<a href="{link(pos-1)}">← Previous</a>' if pos>1 else '')+f' Page {pos} of {pages} '+(f'<a href="{link(pos+1)}">Next →</a>' if pos<pages else '')+'</p>'
    out+=pager()
    if count:
        out+=f'<div class="row-head"><div>CVE ID · CVSS{help_for("CVSS")}</div><div>Description</div><div>Published · Source</div></div>'
    for ident,date,score,title,source,patch,kev in rows:
        labels=[date[:10] if date else 'Date unknown',source]
        if kev: labels.append('CISA KEV')
        if patch: labels.append('Patch tagged')
        out+=entry(ident,title,' · '.join(labels),score)
    return out+pager()+'</article>'+status_panel()


def search(q,args):
    term=key(q)
    if len(term)<2: return '<p>Enter at least two letters or numbers.</p>'
    hits=[entry('CVE-'+v,k,'Built-in alias') for k,v in aliases.items() if term == key(k)]
    from pathlib import Path
    try:
        for line in (Path.home()/'.cve-watch-aliases.txt').read_text().splitlines():
            name,sep,ident=line.partition('=')
            if sep and term == key(name) and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',ident.strip().upper()):
                hits.append(entry(ident.strip().upper(),name.strip(),'Personal alias'))
    except (OSError,UnicodeError):
        pass
    if hits and not any(args.get(field) for field in filters): return '<article><h3>Alias matches</h3>'+''.join(hits)+'</article>'
    hint={'nemisis':'Nemesis','php2shell':'PHP CGI'}.get(term)
    suggestion=f'<p>Try <a href="/?{urlencode(dict(id=hint))}">{hint}</a></p>' if hint else ''
    return suggestion+browse(q,args)

home="""<article><h3>Exploited in the wild</h3><small>10 latest CISA KEV additions"""+help_for('CISA KEV')+""" · Ransomware indicators"""+help_for('Ransomware')+"""</small>
<div id="feed" aria-live="polite">Loading CISA catalog…</div>
<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Full catalog ↗</a></article>
<script>
async function refresh(){
const target=document.getElementById('feed')
try{const r=await fetch('/feed');if(!r.ok)throw Error();target.innerHTML=await r.text()}
catch{target.textContent='Feed unavailable. Check the local server.'}}
refresh();setInterval(refresh,1800000)
</script>"""

from urllib.parse import parse_qs
import sqlite3

address='127.0.0.1:8765'


def dashboard():
    with storage.connect() as db:
        metrics = [('Saved CVEs', 'saved'), ('CISA entries','products')]
        cards = ''.join(f'<div>{label}<b>{db.execute("SELECT count(*) FROM "+table).fetchone()[0]:,}</b></div>'
                        for label,table in metrics)
    return ("""<div class="quick"><small>Quick searches</small><a href="/?id=Windows">Windows</a>
            <a href="/?id=PaloAlto">Palo Alto</a><a href="/?id=Log4Shell">Log4Shell</a>
            <a href="/?id=Heartbleed">Heartbleed</a><a href="/?sort=new">Browse all CVEs and filters →</a></div>"""
            +'<div class="home-grid"><div>'+home+'</div><div class="summary">'
            +'<div class="stats">'+cards+'</div>'+status_panel()+'<article>'+metadata_panel()
            +"""</article><details><summary>Personal aliases</summary>Save one name per line in
            ~/.cve-watch-aliases.txt, for example Log4j issue=CVE-2021-44228. Search terms stay local.</details></div></div>""")


def notebook(c):
    saved=storage.notebook(c)
    note,tags,progress,remediation=saved if saved else ('','','New','Unreviewed')
    action='Update notebook' if saved else 'Bookmark and save'
    remove='<button class="remove" name="remove" value="yes">Remove bookmark and notes</button>' if saved else ''
    def choices(name,selected,values):
        return '<select name="'+name+'">'+''.join(f'<option value="{v}" {"selected" if selected==v else ""}>{v}</option>' for v in values)+'</select>'
    return f"""<article id="notes"><h3>Personal research notebook</h3><form class="notes" method="post" action="/saved">
    <input type="hidden" name="id" value="{c}">
    <label for="note">Markdown notes</label><textarea id="note" rows="8" name="note" maxlength="10000" placeholder="Evidence, affected assets, decisions, follow-up…">{escape(note)}</textarea>
    <div class="notebook-fields"><label>Tags <input name="tags" maxlength="200" value="{escape(tags,quote=True)}" placeholder="windows, priority"></label>
    <label>Research progress {choices('progress',progress,('New','Researching','Reviewed'))}</label>
    <label>Remediation status {choices('remediation',remediation,('Unreviewed','Planned','In progress','Verified'))}</label></div>
    <button>{action}</button> {remove}</form><p><a href="/export?id={c}&amp;format=md">Export Markdown</a> <a href="/export?id={c}&amp;format=pdf">Export PDF</a></p></article>"""


def library(args):
    raw=args.get('p',['1'])[0]
    pos=max(1,int(raw)) if re.fullmatch('[0-9]{1,6}',raw) else 1
    rows=storage.saved(offset=(pos-1)*50)
    out=f'<article><h3>{len(rows)} saved on this page</h3>'
    if not rows: out+='<p>No entries here. Open a CVE to save it.</p>'
    for c,note in rows:
        out+=entry(c,note[:200] or 'No notes','Open report ↗')
    if pos>1: out+=f'<a href="/saved?p={pos-1}">← Previous</a>'
    if len(rows)==50: out+=f'<a href="/saved?p={pos+1}">Next →</a>'
    return out+'</article>'


POLL_REPORT = """<script>
const reportBox=document.getElementById('live-report');
let delay=450, previousReport='';
async function updateReport(){
  try {
    const response=await fetch('/report'+location.search);
    if(!response.ok) throw Error();
    const html=await response.text();
    if(reportBox.querySelector('.help[aria-expanded="true"],.ai-busy')){
      setTimeout(updateReport,1500);
      return;
    }
    if(previousReport!==html){
      previousReport=html;
      const chatWasOpen=Boolean(reportBox.querySelector('.ai-chat[open]'));
      reportBox.innerHTML=html;
      const chat=reportBox.querySelector('.ai-chat');
      if(chat && chatWasOpen)chat.open=true;
      for(const box of reportBox.querySelectorAll('.ai-workspace'))aiLoad(box);
    }
    if(reportBox.querySelector('[data-loading]')){
      delay=Math.min(3000,delay*1.5);
      setTimeout(updateReport,delay);
    }
  } catch {
    reportBox.insertAdjacentHTML('afterbegin','<p class="warn">Update interrupted. Refresh to retry.</p>');
  }
}
setTimeout(updateReport,delay);
</script>"""


def render(path):
    route,_,query=path.partition('?')
    if route=='/feed': return feed()
    if route=='/status': return database_status()
    args=parse_qs(query)
    q=args.get('id',[''])[0].strip()[:90]
    c=q.upper() if valid(q.upper()) else ''
    if route=='/report' and not c: return 'Invalid CVE ID'
    if route=='/ai-settings':
        body=ai_routes.settings_page()
    elif route=='/library':
        body=directory(c)
    elif route=='/saved':
        body=library(args)
    elif c:
        data,warnings,pending=lookup(c)
        body=''
        if pending:
            body='<p role="status" data-loading>Updating '+escape(', '.join(pending))+'…</p>'
        try:
            body+=report(c,data,pending,warnings)
        except (TypeError,KeyError,IndexError,ValueError,AttributeError):
            body+='<p class="warn">Incomplete source data. Check the original records below.</p>'
        if warnings:
            if any('cache' in message for message in warnings):
                body='<p class="warn">Some sources could not refresh. This report includes older cached data.</p>'+body
            body+='<details class="warn"><summary>Source warnings · '+str(len(warnings))+'</summary>'+escape(' | '.join(warnings))+'</details>'
        if route=='/report':
            return body
        body='<section id="live-report">'+body+'</section>'
        if pending:
            body+=POLL_REPORT
        body+=notebook(c)
    else:
        body=search(q,args) if q else (browse('',args) if any(k in args for k in (*filters,'sort')) else dashboard())
    heading = {'/library':'Library','/saved':'Saved vulnerabilities','/ai-settings':'AI Settings'}.get(route)
    if not heading:
        heading = 'Vulnerability report' if c else ('Search results' if q or any(k in args for k in (*filters,'sort')) else 'Vulnerability dashboard')
    return shell(route,heading,q,body)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path.startswith('/ai/'):
            if (self.headers.get('Host')!=address or self.headers.get('Origin')!='http://'+address or
                    self.headers.get_content_type()!='application/x-www-form-urlencoded'):
                return self.send_error(403)
            try:
                size=int(self.headers.get('Content-Length','0'))
                if size<0 or size>2048: return self.send_error(413)
                fields=parse_qs(self.rfile.read(size).decode(),keep_blank_values=True,max_num_fields=5)
                if self.path=='/ai/settings':
                    ai_service.update_settings(fields['model'][0],fields['keep_alive'][0])
                elif self.path=='/ai/clear':
                    ai_service.clear_cache()
                elif self.path=='/ai/chat/clear':
                    c=fields['id'][0]
                    if not valid(c): return self.send_error(400)
                    ai_service.clear_history(c)
                    return self.send_json({'ok':True})
                elif self.path=='/ai/stream':
                    c=fields['id'][0]
                    mode=fields.get('mode',['analysis'])[0]
                    question=fields.get('question',[''])[0].strip()
                    if not valid(c) or mode not in ('analysis','chat') or len(question)>1000 or (mode=='chat' and not question):
                        return self.send_error(400)
                    if not json.loads(ai_service.context(c)[1])['sources']:
                        lookup(c)
                        with report_lock:
                            pending=reports.get(c)
                            tasks=pending[1][1] if pending else {}
                        wait([tasks[name] for name in ('NVD','CVE.org') if name in tasks],timeout=12)
                    if not json.loads(ai_service.context(c)[1])['sources']:
                        return self.send_error(409,'CVE source data has not loaded. Retry after the report updates.')
                    return ai_routes.stream(self,c,mode,question,fields.get('force',[''])[0]=='1')
                else:
                    return self.send_error(404)
            except (KeyError,ValueError,UnicodeError):
                return self.send_error(400)
            except (RuntimeError,OSError,sqlite3.Error):
                return self.send_error(503,'Local Ollama unavailable')
            self.send_response(303)
            self.send_header('Location','/ai-settings')
            self.end_headers()
            return
        if (self.path!='/saved' or self.headers.get('Host')!=address or
                self.headers.get('Origin')!='http://'+address or
                self.headers.get_content_type()!='application/x-www-form-urlencoded'):
            return self.send_error(403)
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<=125000: return self.send_error(413)
            form=parse_qs(self.rfile.read(size).decode(),keep_blank_values=True,max_num_fields=6)
            c=form['id'][0]
            note=form['note'][0]
            if not valid(c) or len(note)>10000: return self.send_error(400)
            tags=form.get('tags',[''])[0].strip()
            if len(tags)>200: return self.send_error(400)
            storage.save(c,None if 'remove' in form else note,tags,
                         form.get('progress',['New'])[0],form.get('remediation',['Unreviewed'])[0])
        except (ValueError,KeyError):
            return self.send_error(400)
        except sqlite3.Error:
            return self.send_error(503,'Local database unavailable')
        self.send_response(303)
        self.send_header('Location','/saved')
        self.end_headers()

    def send_json(self,value):
        data=json.dumps(value).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get('Host')!=address or self.path.partition('?')[0] not in ('/','/feed','/saved','/report','/status','/library','/export','/ai-settings','/ai/status','/ai/cached'):
            return self.send_error(404)
        if self.path.partition('?')[0]=='/ai/status':
            return self.send_json(ai_service.model_status())
        if self.path.partition('?')[0]=='/ai/cached':
            c=parse_qs(urlsplit(self.path).query).get('id',[''])[0]
            if not valid(c): return self.send_error(400)
            return self.send_json(json.loads(ai_routes.source_cache(c)))
        if self.path.partition('?')[0]=='/export':
            args=parse_qs(urlsplit(self.path).query)
            c=args.get('id',[''])[0].upper()
            kind=args.get('format',[''])[0]
            if not valid(c) or kind not in ('md','pdf'): return self.send_error(400)
            body=research_export.markdown(c)
            data=body.encode() if kind=='md' else research_export.pdf(body)
            self.send_response(200)
            self.send_header('Content-Type','text/markdown; charset=utf-8' if kind=='md' else 'application/pdf')
            self.send_header('Content-Disposition',f'attachment; filename="{c}.{"md" if kind=="md" else "pdf"}"')
            self.send_header('Cache-Control','no-store')
            self.end_headers()
            self.wfile.write(data)
            return
        try:
            data=render(self.path).encode()
        except sqlite3.Error:
            return self.send_error(503,'Local database unavailable')
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Security-Policy',"default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(data)
if __name__=='__main__':
    storage.init()
    server=ThreadingHTTPServer(('127.0.0.1',8765),Handler)
    Thread(target=updater,daemon=True).start()
    Thread(target=sync_nvd.run,args=(read,),daemon=True).start()
    print('Open http://'+address+'   Press Ctrl+C to stop.',flush=True)
    if '--no-browser' not in sys.argv: webbrowser.open('http://'+address)
    try: server.serve_forever()
    except KeyboardInterrupt: server.server_close()
