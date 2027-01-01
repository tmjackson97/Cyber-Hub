"""Bounded RSS/Atom parsing, safe URL checks, and local news queries.

Publisher source URLs live in source_registry.py. Network retrieval is isolated
from the parser so feed documents can be tested without external access.
"""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from ipaddress import ip_address
import hashlib
import re
import socket
import sqlite3
import time
from urllib.parse import urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET
from contextlib import nullcontext
from http.client import HTTPConnection, HTTPSConnection
from urllib.error import HTTPError

import storage
import diagnostics

MAX_FEED_BYTES = 2_000_000
MAX_ITEMS = 500
MAX_TEXT = 5000
CVE_RE = re.compile(r'\bCVE-[0-9]{4}-[0-9]{4,19}\b', re.I)
HTML_TAG = re.compile(r'<[^>]{0,500}>')
BAD_SCHEMES = {'javascript', 'data', 'file'}


def clean_text(value, limit=MAX_TEXT):
    value = unescape(str(value or ''))
    value = HTML_TAG.sub(' ', value)
    return re.sub(r'\s+', ' ', value).strip()[:limit]


def canonical_url(url, base=None):
    if not url or len(url)>4096 or '\\' in url or any(ord(c)<32 for c in url):
        raise ValueError('Missing or unsafe URL')
    if base:
        url = urljoin(base, url)
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
        raise ValueError('Only absolute HTTP(S) URLs are supported')
    if '@' in parsed.netloc or parsed.port not in (None,443 if parsed.scheme=='https' else 80):
        raise ValueError('URL authority is not allowed')
    host = parsed.hostname.lower().rstrip('.')
    if not host or not re.fullmatch(r'[a-z0-9.:-]+',host):raise ValueError('Invalid hostname')
    if host == 'localhost' or host.endswith('.localhost') or host.endswith('.local'):
        raise ValueError('Local destinations are not allowed')
    # Browser URL parsers accept legacy numeric IPv4 forms unlike ip_address.
    if re.fullmatch(r'(?:0x[a-f0-9]+|[0-9]+)(?:\.(?:0x[a-f0-9]+|[0-9]+))*',host):
        if str(ip_address(host)) != host:
            raise ValueError('Noncanonical IPv4 address')
    try:
        ip = ip_address(host)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError('Non-public IP destinations are not allowed')
    except ValueError as error:
        if 'not allowed' in str(error):
            raise
    if ':' in host:host='['+host+']'
    query = '&'.join(part for part in parsed.query.split('&')
                     if not part.lower().split('=',1)[0].startswith('utm_') and
                     part.lower().split('=',1)[0] not in ('fbclid','gclid','mc_cid','mc_eid'))
    path = parsed.path or '/'
    return urlunsplit((parsed.scheme.lower(), host, path, query, ''))


def public_destination(url, resolver):
    normalized = canonical_url(url)
    host = urlsplit(normalized).hostname
    try:
        answers = resolver(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError('DNS resolution failed. Check network access.') from exc
    addresses = list(dict.fromkeys(ip_address(row[4][0].split('%')[0]) for row in answers))
    if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved
                            or getattr(ip, 'ipv4_mapped', None)
                            for ip in addresses):
        raise ValueError('Feed must resolve only to public addresses')
    return normalized, addresses


def validate_public_destination(url, resolver=socket.getaddrinfo):
    return public_destination(url, resolver)[0]


def fetch(url, etag='', last_modified='', timeout=8, resolver=socket.getaddrinfo, *, accept=None, authorize=None):
    """Pin each connection to checked addresses. Keep the hostname for TLS and Host."""
    headers = {'User-Agent': 'CyberHub/1.0 (local RSS reader)',
               'Accept': 'application/atom+xml, application/rss+xml, application/xml, text/xml, */*;q=0.2'}
    if accept:
        headers.update({'Accept':accept,'User-Agent':'CyberHub/1.0 (local reader)'})
    if etag:
        headers['If-None-Match'] = etag
    if last_modified:
        headers['If-Modified-Since'] = last_modified
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('Feed request timed out')
        return left

    for hop in range(5):
        url, addresses = public_destination(url, resolver)
        if authorize:
            authorize(url)
        parsed = urlsplit(url)
        def dial(endpoint, timeout, source_address):
            for ip in addresses:
                try:
                    return socket.create_connection((str(ip), endpoint[1]), remaining())
                except OSError:
                    if ip == addresses[-1]:
                        raise
        connection = HTTPSConnection if parsed.scheme == 'https' else HTTPConnection
        client = connection(parsed.hostname, timeout=remaining())
        client._create_connection = dial
        try:
            client.request('GET', urlunsplit(('', '', parsed.path, parsed.query, '')), headers=headers)
            with client.getresponse() as response:
                code = response.status
                if code in (301,302,303,307,308):
                    target = response.getheader('Location')
                    if not target:
                        raise ValueError('Redirect lacks a destination')
                    url = canonical_url(target, url)
                    if parsed.scheme == 'https' and not url.startswith('https://'):
                        raise ValueError('Refusing insecure redirect')
                    if urlsplit(url).hostname != parsed.hostname:
                        headers.pop('If-None-Match', None)
                        headers.pop('If-Modified-Since', None)
                    continue
                if code == 304:
                    return {'status': code, 'url': url}
                if code != 200:
                    raise HTTPError(url, code, response.reason, response.headers, None)
                if accept and response.getheader('Content-Encoding','identity').lower() != 'identity':
                    raise ValueError('Unsupported content encoding')
                payload = bytearray()
                while len(payload) <= MAX_FEED_BYTES:
                    remaining()
                    chunk = response.read1(min(65536, MAX_FEED_BYTES+1-len(payload)))
                    if not chunk:
                        break
                    payload.extend(chunk)
                if len(payload) > MAX_FEED_BYTES:
                    raise ValueError('Feed exceeds response size limit')
                if accept and response.length:
                    raise ValueError('Incomplete publisher response')
                return {'status': code, 'url': url, 'payload': bytes(payload),
                        'type':response.getheader('Content-Type','') if accept else '',
                        'robots':response.getheader('X-Robots-Tag','') if accept else '',
                        'links':response.getheader('Link','') if accept else '',
                        'etag': response.getheader('ETag',''),
                        'last_modified': response.getheader('Last-Modified','')}
        finally:
            client.close()
    raise ValueError('Too many redirects')


# Stable, non-sensitive codes are the only failure data written by the feed worker.
# Legacy rows may contain arbitrary exception strings. Never return those strings.
ISSUES = {
    'timeout': ('Temporarily unavailable','Request timed out','Retry later.'),
    'temporary': ('Temporarily unavailable','The publisher could not be reached','Retry later.'),
    'restricted': ('Access restricted','Access to this feed was denied','Check whether the publisher offers a public feed.'),
    'invalid': ('Invalid feed','No usable feed was returned','Check the publisher’s RSS or Atom address.'),
    'limited': ('Rate limited','The publisher requested fewer updates','Wait for the next scheduled retry.'),
    'connection': ('Connection unavailable','Could not connect to the publisher','Check your connection and retry.'),
}


def issue_code(error):
    if isinstance(error,str) and error in ISSUES:
        return error
    message=str(error).casefold()
    code=getattr(error,'code',None)
    if code is None:
        match=re.match(r'http(?:error)?:?\s+(\d{3})\b',message)
        code=int(match[1]) if match else None
    if code==429:return 'limited'
    if code in (401,402,403,407,451):return 'restricted'
    if code in (408,504) or isinstance(error,TimeoutError) or 'timed out' in message or 'timeouterror' in message:
        return 'timeout'
    if code in (404,410):return 'invalid'
    if code is not None:return 'temporary'
    if isinstance(error,OSError) or any(x in message for x in ('dns resolution','connectionerror','oserror','gaierror','network is unreachable')):
        return 'connection'
    if isinstance(error,ValueError) or message.startswith(('valueerror','parseerror')):
        return 'invalid'
    return 'temporary'



def sync_one(source_id, *, test=False, force=False):
    """A test reads a feed without subscribing, importing, or advancing validators."""
    now = time.time()
    with storage.connect() as db:
        source = db.execute("""SELECT url,etag,last_modified,enabled,failures,retry_after,
            article_count,validation_status FROM news_sources WHERE id=?""",(source_id,)).fetchone()
        if not source or not source[0] or not (source[3] or test):
            return {'status':'disabled'}
        url, etag, modified, enabled, failures, retry, count, validation = source
        if retry > now and not (test or force):
            return {'status':'backoff','error':'Retry delayed after recent failure'}
        if count and not db.execute('SELECT 1 FROM news_articles WHERE source_id=? LIMIT 1',(source_id,)).fetchone():
            count=0
        if not test:
            db.execute('UPDATE news_sources SET attempted=? WHERE id=?',(now,source_id))
    try:
        response = fetch(url, etag if count and not test else '', modified if count and not test else '')
        if response['status'] == 304:
            if not count or test:
                raise ValueError('No cached articles for HTTP 304')
            with storage.connect() as db:
                db.execute("""UPDATE news_sources SET success=?,error='',failures=0,retry_after=0
                              WHERE id=? AND url=?""",(now,source_id,url))
            return {'status':'not_modified','count':0,'validated':validation=='recent_content'}
        items = parse_feed(response['payload'],response['url'])
        if not items:
            raise ValueError('Feed response contained no parseable articles')
        recent = any(now-90*86400 <= (item.get('published') or item.get('updated') or 0) <= now+3600
                     for item in items)
        if test:
            return {'status':'tested','retrieved':len(items),'validated':recent}
        with storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM news_sources WHERE id=? AND enabled=1 AND url=?',
                              (source_id,url)).fetchone():
                return {'status':'disabled'}
            inserted, updated = store_items(source_id,items,now,db=db)
            db.execute("""UPDATE news_sources SET success=?,etag=?,last_modified=?,error='',
                failures=0,retry_after=0,validation_status=?,validated=? WHERE id=?""",
                (now,response['etag'],response['last_modified'],
                 'recent_content' if recent else 'stale_or_undated',now if recent else None,source_id))
        return {'status':'ok','count':inserted,'updated':updated,'retrieved':len(items),'validated':recent}
    except Exception as error:
        diagnostics.record('Publisher refresh',error)
        message = issue_code(error)
        if not test:
            delay = min(86400, 300*2**min(failures,9))
            if isinstance(error,HTTPError) and error.headers:
                value = error.headers.get('Retry-After','')
                if value.isdigit() and len(value)<10:
                    delay = max(delay,min(int(value),86400))
            with storage.connect() as db:
                db.execute("""UPDATE news_sources SET error=?,failures=failures+1,retry_after=?
                              WHERE id=? AND url=?""",(message,int(now+delay),source_id,url))
        return {'status':'error','error':message}



def health():
    with storage.connect() as db:
        rows=db.execute('SELECT id,name,url,category,enabled,custom,attempted,success,error,article_count,validation_status,validated FROM news_sources ORDER BY name').fetchall()
    return [row[:8]+(issue_code(row[8]),)+row[9:] if row[8] else row for row in rows]


def toggle_source(source_id,enabled):
    with storage.connect() as db:
        return db.execute("""UPDATE news_sources SET enabled=?, user_enabled=? WHERE id=? AND url<>''""",
                          (int(enabled),int(enabled),source_id)).rowcount


def add_custom_source(name,url,category='Custom'):
    from source_registry import slug
    clean=clean_text(name,160)
    if not clean:raise ValueError('Publisher name required')
    normalized=canonical_url(url)
    sid='custom-'+slug(clean)
    with storage.connect() as db:
        if db.execute('SELECT 1 FROM news_sources WHERE id=? OR url=?',(sid,normalized)).fetchone():
            raise ValueError('Publisher name or URL already registered')
    source_upsert(sid,clean,normalized,clean_text(category,200),enabled=True,custom=True)
    return sid


def safe_excerpt(value, limit=1000):
    """Plain-text excerpt only; publisher HTML and script bodies are discarded."""
    raw = str(value or '')
    raw = re.sub(r'(?is)<(script|style)[^>]*>.*?</\1\s*>', ' ', raw)
    return clean_text(raw, limit)


def _timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value.strip())
        except (TypeError, ValueError, OverflowError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _local(tag):
    return tag.rsplit('}', 1)[-1].lower()


def parse_feed(payload, feed_url, max_bytes=MAX_FEED_BYTES):
    if isinstance(payload, str):
        payload = payload.encode('utf-8')
    if len(payload) > max_bytes:
        raise ValueError('Feed exceeds response size limit')
    if b'\x00' in payload or re.search(br'<!\s*(DOCTYPE|ENTITY)', payload, re.I):
        raise ValueError('XML declarations with entities are not accepted')
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as error:
        raise ValueError('Malformed RSS/Atom XML') from error
    kind = _local(root.tag)
    if kind not in ('rss', 'feed', 'rdf'):
        raise ValueError('Unsupported feed format')
    items=[]
    for node in root.iter():
        if _local(node.tag) not in ('item', 'entry'):
            continue
        if len(items) >= MAX_ITEMS:
            break
        fields={}
        links=[]
        for child in list(node):
            key=_local(child.tag)
            if key=='link':
                href=child.attrib.get('href') or (child.text or '').strip()
                rel=child.attrib.get('rel','alternate')
                if href and rel in ('alternate',''):
                    links.append(href)
                continue
            if key in ('content',) and child.attrib.get('url'):
                continue
            if key not in fields and (child.text or '').strip():
                fields[key]=child.text.strip()
        title=clean_text(fields.get('title'),500)
        link=next((candidate for candidate in links if candidate), '')
        if not link:
            link=fields.get('guid') or fields.get('id') or ''
        try:
            link=canonical_url(link,feed_url)
        except ValueError:
            continue
        guid=clean_text(fields.get('guid') or fields.get('id') or link,1000)
        published=_timestamp(fields.get('pubdate') or fields.get('published') or fields.get('date'))
        updated=_timestamp(fields.get('updated') or fields.get('modified'))
        author=clean_text(fields.get('creator') or fields.get('author'),300)
        excerpt=safe_excerpt(fields.get('description') or fields.get('summary'))
        if not title:
            continue
        items.append({'guid':guid,'title':title,'url':link,'excerpt':excerpt,'published':published,
                      'updated':updated,'author':author})
    return items


def article_id(source_id, guid, url):
    return hashlib.sha256((source_id+'\0'+(guid or url)).encode()).hexdigest()


def categories_for(title, excerpt=''):
    text=(title+' '+excerpt).casefold()
    rules={
        'Breaking News':('breaking news','breaking:','emergency update'),
        'Cybercrime':('cybercrime','cybercriminal','cybercriminals','extortion','fraud'),
        'Nation-State Activity':('state-sponsored','state-backed','nation-state','nation state'),
        'Threat Intelligence':('threat intelligence','threat actors','threat actor','intrusion campaign'),
        'Security Research':('security research','researchers','technical analysis'),
        'Network Security':('firewall','router','vpn','network security'),
        'Application Security':('application security','web application','appsec','cross-site scripting'),
        'Linux Security':('linux','ubuntu','debian'),
        'Windows Security':('windows','active directory'),
        'Mobile Security':('android','ios','mobile security','iphone'),
        'Critical Infrastructure':('critical infrastructure','power grid','water treatment'),
        'Government Advisories':('cisa advisory','cisa alert','government advisory'),
        'Cybersecurity Policy':('cybersecurity policy','cybersecurity regulation','cybersecurity law'),
        'Vendor Updates':('security update','security bulletin','security advisory','patch tuesday'),
        'Ransomware':('ransomware','encrypting malware'), 'Data Breaches':('data breach','breach exposed','leak exposes'),
        'Phishing':('phishing','smishing','credential theft'), 'Zero Days':('zero-day','zero day','0-day'),
        'Active Exploitation':('actively exploited','exploited in the wild','mass exploitation'),
        'Vulnerabilities':('vulnerability','vulnerabilities','cve-'), 'Malware':('malware','trojan','botnet'),
        'Cloud Security':('cloud security','aws','azure','google cloud'), 'ICS/OT':('ics','scada','industrial control','ot security'),
        'Supply Chain Security':('supply chain','dependency confusion','package compromise'),
        'Artificial Intelligence Security':('artificial intelligence','generative ai','llm security','model poisoning'),
    }
    return [category for category, terms in rules.items()
            if any(re.search(r'(?<!\w)'+re.escape(term)+(r'(?!\w)' if term[-1].isalnum() else ''),text)
                   for term in terms if term in text)]


def article_tags(title, excerpt, source_category):
    tags = set(categories_for(title,excerpt))
    if 'Vendor security advisories' in source_category:
        tags.add('Vendor Updates')
    if 'technical research' in source_category:
        tags.add('Security Research')
    return tags


def source_upsert(source_id,name,url,category,enabled=True,custom=False):
    url=canonical_url(url) if url else ''
    with storage.connect() as db:
        db.execute('''INSERT INTO news_sources(id,name,url,category,enabled,custom) VALUES(?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,category=excluded.category,
          enabled=excluded.enabled,custom=excluded.custom,
          validation_status=CASE WHEN news_sources.url<>excluded.url THEN 'unverified' ELSE news_sources.validation_status END,
          validated=CASE WHEN news_sources.url<>excluded.url THEN NULL ELSE news_sources.validated END,
          success=CASE WHEN news_sources.url<>excluded.url THEN NULL ELSE news_sources.success END''',
          (source_id,name,url,category,int(enabled),int(custom)))


def store_items(source_id,items,now=None,*,db=None):
    now=now or time.time(); inserted=updated=0
    with (storage.connect() if db is None else nullcontext(db)) as db:
        source=db.execute('SELECT name,category FROM news_sources WHERE id=?',(source_id,)).fetchone()
        if not source:raise ValueError('Unknown news source')
        for item in items[:MAX_ITEMS]:
            url=canonical_url(item['url'])
            guid=item.get('guid') or url
            prior=db.execute('SELECT id,source_id FROM news_articles WHERE url=?',(url,)).fetchone()
            same=db.execute('SELECT id FROM news_articles WHERE source_id=? AND guid=?',(source_id,guid)).fetchone()
            if prior and (prior[1]!=source_id or (same and same[0]!=prior[0])):
                continue
            before=prior or same
            if same and not prior:
                db.execute('UPDATE news_articles SET url=? WHERE id=?',(url,same[0]))
            fingerprint=hashlib.sha256((item['title']+'\0'+item.get('excerpt','')).casefold().encode()).hexdigest()
            cur=db.execute('''INSERT INTO news_articles(source_id,guid,title,url,excerpt,published,updated,retrieved,author,fingerprint,publisher)
              VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET
              source_id=excluded.source_id,guid=excluded.guid,
              title=excluded.title,url=excluded.url,excerpt=excluded.excerpt,published=excluded.published,
              updated=excluded.updated,retrieved=excluded.retrieved,author=excluded.author,fingerprint=excluded.fingerprint,
              publisher=excluded.publisher''',
              (source_id,item.get('guid') or url,item['title'][:500],url,item.get('excerpt','')[:1000],
               item.get('published'),item.get('updated'),now,item.get('author','')[:300],fingerprint,source[0]))
            if before:updated+=1
            else:inserted+=1
            article=db.execute('SELECT id FROM news_articles WHERE url=?',(url,)).fetchone()
            if not article:continue
            aid=article[0]; db.execute('DELETE FROM news_article_categories WHERE article_id=?',(aid,))
            tags=set(item.get('categories') or article_tags(item['title'],item.get('excerpt',''),source[1]))
            for category in tags:
                db.execute('INSERT OR IGNORE INTO news_article_categories VALUES(?,?)',(aid,category))
            link_mentions(db,aid,item['title'][:500],item.get('excerpt','')[:1000])
        db.execute('UPDATE news_sources SET article_count=(SELECT count(*) FROM news_articles WHERE news_articles.source_id=news_sources.id) WHERE id=?',(source_id,))
    return inserted,updated


def list_articles(query='',source='',category='',sort='newest',since=None,unread=False,
                  bookmarked=False,limit=30,offset=0,until=None,count_only=False):
    allowed={'newest':'coalesce(a.published,a.retrieved) DESC,a.id DESC',
             'oldest':'coalesce(a.published,a.retrieved) ASC,a.id ASC',
             'relevant':'rank,coalesce(a.published,a.retrieved) DESC,a.id DESC',
             'unread':'(a.read_at IS NOT NULL),coalesce(a.published,a.retrieved) DESC,a.id DESC'}
    limit=max(1,min(int(limit),100)); offset=max(0,int(offset))
    params=[]; joins=''; clauses=[]
    if query:
        tokens=re.findall(r'[^\W_]+',query,flags=re.UNICODE)[:12]
        if not tokens:return 0 if count_only else []
        match=' AND '.join('"'+token.replace('"','')+'"*' for token in tokens)
        joins=' JOIN news_fts ON news_fts.rowid=a.id '
        clauses.append('news_fts MATCH ?');params.append(match)
    if source:clauses.append('(a.source_id=? OR s.name=?)');params.extend((source,source))
    categories=list(category) if isinstance(category,(tuple,list,set)) else ([category] if category else [])
    categories=list(dict.fromkeys(item for item in categories if isinstance(item,str) and item))
    if categories:
        marks=','.join('?' for _ in categories)
        clauses.append(f'EXISTS (SELECT 1 FROM news_article_categories nc WHERE nc.article_id=a.id AND nc.category IN ({marks}))')
        params.extend(categories)
    if since is not None:clauses.append('coalesce(a.published,a.retrieved)>=?');params.append(float(since))
    if until is not None:clauses.append('coalesce(a.published,a.retrieved)<?');params.append(float(until))
    if unread:clauses.append('a.read_at IS NULL')
    if bookmarked:clauses.append('a.bookmarked=1')
    order=allowed.get(sort,allowed['newest'])
    rank='bm25(news_fts) AS rank,' if query else '0 AS rank,'
    with storage.connect() as db:
        joins=' JOIN news_sources s ON s.id=a.source_id '+joins
        sql='SELECT a.id,a.source_id,a.title,a.url,a.excerpt,a.published,a.updated,a.retrieved,a.author,a.read_at,a.bookmarked,'+rank+'s.name FROM news_articles a '+joins
        if clauses:sql+=' WHERE '+' AND '.join(clauses)
        if count_only:
            return db.execute('SELECT count(*) FROM news_articles a '+joins+(' WHERE '+' AND '.join(clauses) if clauses else ''),params).fetchone()[0]
        sql+=' ORDER BY '+order+' LIMIT ? OFFSET ?';params.extend((limit,offset))
        return db.execute(sql,params).fetchall()


def mark(article,read=None,bookmark=None):
    with storage.connect() as db:
        if read is not None:db.execute('UPDATE news_articles SET read_at=? WHERE id=?',(time.time() if read else None,article))
        if bookmark is not None:db.execute('UPDATE news_articles SET bookmarked=? WHERE id=?',(int(bool(bookmark)),article))


def article_flags(article):
    with storage.connect() as db:
        return db.execute('SELECT read_at,bookmarked FROM news_articles WHERE id=?',(article,)).fetchone()


def retain(days=365,now=None):
    cutoff=(now or time.time())-max(1,min(int(days),3650))*86400
    with storage.connect() as db:
        result=db.execute('DELETE FROM news_articles WHERE retrieved<? AND bookmarked=0 AND read_at IS NULL',(cutoff,))
        if result.rowcount:
            db.execute("UPDATE news_sources SET article_count=(SELECT count(*) FROM news_articles a WHERE a.source_id=news_sources.id)")
        return result.rowcount


def remove_custom(source_id):
    # Keep the source row as an attribution record if it owns any articles.
    with storage.connect() as db:
        db.execute("""UPDATE news_sources SET enabled=0,url='',user_enabled=0,etag='',last_modified=''
            WHERE id=? AND custom=1""",(source_id,))
        db.execute("""DELETE FROM news_sources WHERE id=? AND custom=1
            AND NOT EXISTS(SELECT 1 FROM news_articles WHERE source_id=?)""",(source_id,source_id))


def cves_in(text):
    return sorted(set(value.upper() for value in CVE_RE.findall(text or '')
                      if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',value,re.I)))


def link_mentions(db,aid,title,excerpt):
    # Keep literal mentions even before NVD indexing or during a record replacement.
    db.execute('DELETE FROM news_mentions WHERE article_id=?',(aid,))
    db.execute('DELETE FROM news_article_cves WHERE article_id=? AND explicit=1',(aid,))
    db.executemany('INSERT INTO news_mentions VALUES(?,?)',
                   ((aid,cve) for cve in cves_in(title+' '+excerpt)))
    db.execute("""INSERT OR IGNORE INTO news_article_cves
               SELECT article_id,cve_id,1 FROM news_mentions JOIN records ON id=cve_id
               WHERE article_id=?""",(aid,))


def correlation(article_id):
    with storage.connect() as db:
        row=db.execute('SELECT title,excerpt FROM news_articles WHERE id=?',(article_id,)).fetchone()
        if not row:return []
        link_mentions(db,article_id,*row)
        return [r[0] for r in db.execute('SELECT cve_id FROM news_article_cves WHERE article_id=? AND explicit=1 ORDER BY cve_id',(article_id,))]


def related_news(cve,limit=20):
    with storage.connect() as db:
        return db.execute('''SELECT a.id,s.name,a.title,a.url,a.published,a.excerpt,nc.explicit
          FROM news_article_cves nc JOIN news_articles a ON a.id=nc.article_id
          JOIN news_sources s ON s.id=a.source_id WHERE nc.cve_id=?
          ORDER BY coalesce(a.published,a.retrieved) DESC LIMIT ?''',(cve,min(max(1,limit),50))).fetchall()


def watches():
    with storage.connect() as db:
        return db.execute('SELECT id,name,kind,term FROM news_watchlists WHERE enabled=1').fetchall()


def matches(title,excerpt,watches,tags=()):
    text=(title+' '+excerpt).casefold()
    categories={tag.casefold() for tag in tags}
    return [w for w in watches if (w[3].upper() in cves_in(text) if w[2]=='CVE'
            else w[3].casefold() in categories if w[2]=='Category' else w[3].casefold() in text)]


def match_watchlists(article_id):
    with storage.connect() as db:
        row=db.execute('SELECT title,excerpt FROM news_articles WHERE id=?',(article_id,)).fetchone()
        tags=[r[0] for r in db.execute('SELECT category FROM news_article_categories WHERE article_id=?',(article_id,))]
    return matches(*row,watches(),tags) if row else []


def group_articles(window=86400,limit=300):
    """Conservative incident candidates grouped only on CVE plus close headlines."""
    threshold=time.time()-max(3600,min(int(window),30*86400))
    with storage.connect() as db:rows=db.execute('''SELECT id,title,excerpt,published,url,source_id FROM news_articles
      WHERE coalesce(published,retrieved)>=? ORDER BY coalesce(published,retrieved) DESC LIMIT ?''',(threshold,min(limit,1000))).fetchall()
    groups=[];assigned=set()
    for row in rows:
        if row[0] in assigned:continue
        cv=set(cves_in(row[1]+' '+row[2])); tokens=set(re.findall(r'[a-z0-9]{4,}',row[1].casefold()))
        group=[row]
        if cv:
            for other in rows:
                if other[0]==row[0] or other[0] in assigned:continue
                other_cve=set(cves_in(other[1]+' '+other[2]))
                other_tokens=set(re.findall(r'[a-z0-9]{4,}',other[1].casefold()))
                if cv & other_cve and tokens and len(tokens&other_tokens)/max(1,len(tokens|other_tokens))>=0.45:
                    group.append(other)
        assigned.update(item[0] for item in group)
        groups.append({'articles':group,'coverage':len({item[5] for item in group}),
                       'cves':sorted(cv),'headline':row[1]})
    return groups


STARTERS = ('Ubuntu','Linux','Microsoft','Windows','Proxmox','Jellyfin','Tailscale','OpenSSH',
            'Docker','VMware','Cisco','Fortinet','Palo Alto Networks','ICS/OT','SCADA',
            'Critical Infrastructure','Artificial Intelligence Security','Ransomware')


def trending(window=86400,limit=12):
    from collections import Counter
    span=max(3600,min(int(window),30*86400))
    now=time.time()
    names=set(STARTERS) | {w[3] for w in watches()} | {
        'Google','Amazon','Apple','AWS','Anthropic','OpenAI','Salesforce','Oracle','GitHub',
        'Cloudflare','Azure','Chrome','Android','Kubernetes','Healthcare','Finance','Education',
        'Energy','Manufacturing','Telecom','Lazarus','APT28','Sandworm','LockBit','Akira','Clop'}
    patterns=[(name,re.compile(r'(?<!\w)'+re.escape(name)+r'(?!\w)',re.I)) for name in names]
    current=Counter()
    with storage.connect() as db:
        for aid,title,excerpt in db.execute("""SELECT id,title,excerpt
                FROM news_articles WHERE coalesce(published,retrieved) BETWEEN ? AND ?""",(now-span,now)):
            body=title+' '+excerpt
            folded=body.casefold()
            topics=set(cves_in(body))
            topics.update(name for name,pattern in patterns if name.casefold() in folded and pattern.search(body))
            topics.update(r[0] for r in db.execute('SELECT category FROM news_article_categories WHERE article_id=?',(aid,)))
            current.update(topics)
    return sorted(current.items(), key=lambda item:(-item[1],item[0]))[:limit]


def watchlist_matches(limit=30, since=None, until=None, *, count_only=False):
    """Scan the selected window once, including matches beyond the first feed page."""
    active=watches()
    if not active:
        return 0 if count_only else []
    rows=[]
    count=0
    with storage.connect() as db:
        cursor=db.execute("""SELECT a.id,a.source_id,a.title,a.url,a.excerpt,a.published,a.updated,
            a.retrieved,a.author,a.read_at,a.bookmarked,0,a.publisher,
            (SELECT group_concat(category,char(31)) FROM news_article_categories WHERE article_id=a.id)
            FROM news_articles a WHERE coalesce(a.published,a.retrieved)>=?
              AND coalesce(a.published,a.retrieved)<? ORDER BY coalesce(a.published,a.retrieved) DESC,a.id DESC""",
            (since if since is not None else 0,until if until is not None else time.time()+1))
        for row in cursor:
            hits=matches(row[2],row[4],active,(row[-1] or '').split(chr(31)))
            if not hits:continue
            count+=1
            if not count_only:
                rows.append((row[:-1],hits))
                if limit and count>=limit:break
    return count if count_only else rows
