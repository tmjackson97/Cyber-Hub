"""Compact, source-linked presentation of saved daily briefing evidence."""
import re
from html import escape
from urllib.parse import urlsplit

import news
import storage

CVE = re.compile(r'CVE-\d{4}-\d{4,19}',re.I)
FLAWS = ('authentication bypass','remote code execution','code injection','SQL injection',
         'cross-site scripting','privilege escalation','path traversal','information disclosure',
         'command injection','denial of service','arbitrary file upload')


def short(value,limit=155):
    value=' '.join(str(value or '').split())
    return value if len(value)<=limit else value[:limit-1].rsplit(' ',1)[0]+'…'


def safe_url(url):
    if not isinstance(url,str):return False
    parsed=urlsplit(url)
    return parsed.scheme=='https' and bool(parsed.hostname) and not parsed.username and not parsed.password


def source_label(ref):
    name=ref.get('publisher') or 'Source'
    return {'CISA KEV':'CISA KEV','NVD':'NVD','CVE.org':'CVE.org'}.get(name,name)


def _rank(ref):
    name=(ref.get('publisher') or '').lower()
    return (0 if 'cisa kev' in name else 1 if 'advis' in name or 'vendor' in name else
            2 if name in ('cve.org','nvd') else 3)


def prepare(refs):
    """Return distinct incidents, preserving first-seen priority order."""
    clean=[dict(ref,number=i) for i,ref in enumerate(refs,1) if safe_url(ref.get('url'))]
    with storage.connect() as db:
        articles={}
        for ref in clean:
            row=db.execute('SELECT id,title,excerpt FROM news_articles WHERE url=? LIMIT 1',(ref['url'],)).fetchone()
            if row:articles[ref['url']]=row
        ids={match.group(0).upper() for ref in clean for match in CVE.finditer(ref.get('title',''))}
        for ref in clean:
            row=articles.get(ref['url'])
            if row:ids.update(news.cves_in(' '.join(row[1:])))
        records={};products={}
        for ident in ids:
            records[ident]=db.execute('SELECT score,description,platforms,source FROM records WHERE id=?',(ident,)).fetchone()
            products[ident]=db.execute('SELECT vendor,product,added FROM products WHERE id=?',(ident,)).fetchone()
    items=[];by_key={}
    for ref in clean:
        row=articles.get(ref['url'])
        matches=list(dict.fromkeys(CVE.findall(ref.get('title',''))+list(news.cves_in(' '.join(row[1:]))) if row else CVE.findall(ref.get('title',''))))
        ident=matches[0].upper() if len(matches)==1 else ''
        title=short(ref.get('title'),108)
        token=set(re.findall(r'[a-z0-9]{4,}',title.casefold()))
        key=('cve',ident) if ident else ('url',ref['url'])
        if not ident and token:
            for previous in items:
                other=previous.get('tokens',set())
                if previous['kind']=='news' and other and len(token&other)/len(token|other)>=0.72:
                    key=previous['key'];break
        if key in by_key:
            item=by_key[key]
            if ref['url'] not in {source['url'] for source in item['sources']}:
                item['sources'].append(ref)
            if _rank(ref)<_rank(item['primary']):item['primary']=ref
            item['priority']=min(item['priority'],int(ref.get('priority') or 8))
            continue
        record=records.get(ident);product=products.get(ident)
        product_name=short(product[1],45) if product and product[1] else ''
        flaw=next((name for name in FLAWS if record and name in (record[1] or '').casefold()),'security flaw')
        if ident:
            title=(product_name+' '+flaw).strip() if product_name else ident+' · '+flaw
            explanation=short(record[1] if record else '',160) or 'Review the linked vulnerability record for technical details.'
            action=('Check affected '+product_name+' deployments and follow the linked advisory.' if product_name
                    else 'Check affected deployments and vendor guidance in the linked record.')
            score=record[0] if record else None
            badge='CISA KEV' if ref.get('publisher')=='CISA KEV' else ('Critical' if score and score>=9 else 'High' if score and score>=7 else 'CVE')
        else:
            advisory=re.match(r'^(DSA-\d+-\d+)\s+linux\s*-\s*security update$',title,re.I)
            if advisory:title='Debian Linux security update ('+advisory[1].upper()+')'
            explanation=short(row[2] if row else '',160) or 'Read the publisher report for details and scope.'
            action=('Review the publisher report and assess relevance to monitored assets.'
                    if int(ref.get('priority') or 8)<=7 else '')
            badge='Vendor advisory' if int(ref.get('priority') or 8)==5 else 'Exploitation report' if int(ref.get('priority') or 8)==2 else 'News'
        item=dict(key=key,kind='cve' if ident else 'news',cve=ident,title=title,why=explanation,
                  product=product_name,action=action,badge=badge,confidence=ref.get('confidence','Source-reported'),
                  priority=int(ref.get('priority') or 8),sources=[ref],primary=ref,tokens=token,
                  href='/?id='+ident if ident else '/news?article='+str(row[0]) if row else ref['url'])
        folded=title.casefold()
        if item['kind']=='news' and not any(word in folded for word in ('more stories','weekly roundup','threatsday:')) and any(
                word in folded for word in ('breach','ransomware','ics/ot','critical infrastructure')):
            item['priority']=min(item['priority'],7)
        items.append(item);by_key[key]=item
    for item in items:
        ident=item['cve'];record=records.get(ident)
        if ident and record and record[3]=='NVD':
            url='https://nvd.nist.gov/vuln/detail/'+ident
            if url not in {source['url'] for source in item['sources']}:
                item['sources'].append({'publisher':'NVD','title':ident,'url':url,'confidence':'Confirmed'})
    for item in items:
        item['sources'].sort(key=_rank)
        item['primary']=item['sources'][0]
        if item['kind']=='cve' and any(r.get('publisher')=='CISA KEV' for r in item['sources']):
            item['badge']='CISA KEV';item['confidence']='Confirmed';item['priority']=1
    return sorted(items,key=lambda item:(item['priority'],any(word in item['title'].casefold() for word in
        ('more stories','weekly roundup','threatsday:'))))


def citations(item,limit=3):
    return ' '.join('<a class="brief-cite" href="'+escape(ref['url'],quote=True)+'" target="_blank" rel="noopener noreferrer">['+escape(source_label(ref))+']</a>'
                    for ref in item['sources'][:limit])


def card(item,compact=False):
    details='' if compact else '<p>'+escape(item['why'])+'</p>'+(('<p class="brief-action-text">'+escape(item['action'])+'</p>') if item['action'] else '')
    meta_parts=([item['cve']] if item['cve'] and item['cve'] not in item['title'] else [])
    if item['product']:meta_parts.append(item['product'])
    meta='<small>'+escape(' · '.join(meta_parts))+'</small>' if meta_parts else ''
    return ('<article class="brief-item"><div><span class="brief-badge">'+escape(item['badge'])+'</span>'
            '<span class="brief-confidence">'+escape(item['confidence'])+'</span></div>'
            '<strong>'+escape(item['title'])+'</strong>'+meta+details+'<div class="brief-sources">'+citations(item)+'</div></article>')


def render(items):
    priority=items[:3]
    used={item['key'] for item in priority}
    def take(predicate,limit):
        selected=[]
        for item in items:
            if item['key'] not in used and predicate(item):
                selected.append(item);used.add(item['key'])
                if len(selected)==limit:break
        return selected
    cves=take(lambda item:item['kind']=='cve',5)
    stories=take(lambda item:item['kind']=='news',5)
    kev=take(lambda item:item['badge']=='CISA KEV',5)
    watch=take(lambda item:item['priority'] in (3,6),3)
    all_kev=[item for item in items if item['badge']=='CISA KEV']
    def section(title,rows,empty='',show=True):
        if not show:return ''
        return '<section class="brief-group"><h3>'+title+'</h3>'+(''.join(card(item) for item in rows) if rows else '<p class="brief-empty">'+escape(empty)+'</p>')+'</section>'
    posture=('CISA KEV entries need review.' if all_kev else 'Review the cited security developments.')
    first=items[0] if items else None
    out='<section class="brief-group"><h3>Security Posture</h3><p>'+escape(posture)+' '+(citations(first,1) if first else '')+'</p></section>'
    out+=section('Top Priorities',priority,'No priority items established by available sources.')
    out+=section('New Vulnerability Activity',cves,'No additional high-priority CVEs in this briefing.')
    out+=section('New Cybersecurity News',stories,'No additional distinct stories in this briefing.')
    if all_kev:
        out+=section('New CISA KEV Entries',kev,show=bool(kev))
        if not kev:out+='<section class="brief-group"><h3>New CISA KEV Entries</h3><p>New entries are covered in Top Priorities. '+citations(all_kev[0],1)+'</p></section>'
    out+=section('Watchlist Impact',watch,'No additional watchlist matches in this briefing.')
    threat=[item for item in items if item['priority'] in (2,5,7)]
    out+='<section class="brief-group"><h3>Threat and Vendor-Advisory Highlights</h3>'+(
        '<p>Relevant reporting and advisories are covered in the sections above. '+citations(threat[0],1)+'</p>'
        if threat else '<p class="brief-empty">No additional highlights established by available sources.</p>')+'</section>'
    actions=[item for item in priority if item['action']][:3]
    out+='<section class="brief-group"><h3>Recommended Actions</h3>'+(''.join('<p>'+escape(item['action'])+' '+citations(item,1)+'</p>' for item in actions) if actions else '<p>No actions established by available sources.</p>')+'</section>'
    return out


def executive_summary(items):
    if not items:
        return "No source material is available for this briefing."
    first = items[0]
    title = first['title']
    if first['badge'] == 'CISA KEV':
        opening = f"CISA added the {title} to its catalog of known exploited vulnerabilities. That makes it the first issue to check against your software inventory. Catalog inclusion establishes exploitation in the wild, but it does not tell you whether a particular deployment was exposed."
    else:
        opening = f"The first development to review is {title}. Use the original disclosure to determine which systems are in scope before assigning remediation work."
    if first['product']:
        opening += f" If you run {first['product']}, compare the versions actually deployed with the affected versions in the linked record, including any installations outside your normal update cycle."
    follow = []
    for item in items[1:3]:
        title = item['title'].rstrip('.')
        if item['badge'] == 'Vendor advisory':
            follow.append(f"Also worth reviewing is the {title}. Check the package versions on managed systems against the advisory before scheduling an update.")
        elif match := re.fullmatch(r'(.+) Confirms Admin Console Breach, Urges (.+) to (.+)', title, re.I):
            follow.append(f"{source_label(item['primary'])} reports that {match[1]} disclosed an administrator console breach and urged {match[2].lower().replace('microsoft entra','Microsoft Entra')} to {match[3].lower()}.")
        else:
            follow.append(f"{source_label(item['primary'])} reports “{title}”. Review the original disclosure for the scope of the issue and any instructions that apply to your environment.")
    if any(i['badge']=='Critical' for i in items):
        follow.append("The vulnerability records also include newly published critical issues. Check affected software against the inventory when triaging those disclosures.")
    if any(i['priority'] in (3,6) for i in items):
        follow.append("An item in the evidence matches your watchlist and merits a closer look.")
    else:
        follow.append("None of the selected evidence was marked as a watchlist match.")
    return opening + '\n\n' + ' '.join(follow)


def markdown(items):
    sources = {ref['url']:source_label(ref) for item in items[:3] for ref in item['sources']}
    return executive_summary(items) + '\n\n' + ' '.join(f'[{label}]({url})' for url,label in sources.items())

def is_narrative(text):
    return (2 <= len(text.strip().split('\n\n')) <= 3 and
            140 <= len(text.split()) <= 190 and
            bool(re.search(r'\[\d+\]', text)) and
            not re.search(r'(?im)^\s*(?:#|[-*] |\d+\. )|https?://|requires verification|source-reported|^confirmed\b', text))
