"""Temporary publisher context. Never serve, log or persist the extracted body."""
from collections import OrderedDict
from hashlib import sha256
from fnmatch import fnmatchcase
from html.parser import HTMLParser
from http.client import HTTPException
import json
import re
import sys
import threading
from time import monotonic, time
from urllib.error import HTTPError
from urllib.parse import urlsplit, unquote
from urllib.robotparser import RobotFileParser

import news
import storage

FULL = 'Full article available'
PARTIAL = 'Partial article available'
RSS = 'RSS excerpt only'
RESTRICTED = 'Publisher access restricted'
FAILED = 'Retrieval failed'


class MemoryCache:
    """Hard expiration independent of LRU access. One idle timer per active cache."""
    def __init__(self, limit=50*1024**2, ttl=1800):
        self.limit, self.ttl = limit, ttl
        self.lock = threading.RLock()
        self.items = OrderedDict()
        self.size = self.generation = 0
        self.timer = None

    def _remove(self, key):
        self.size -= self.items.pop(key)[2]

    def _expire(self):
        now = monotonic()
        for key in [k for k,v in self.items.items() if v[0] <= now]:
            self._remove(key)

    def _schedule(self):
        if self.items and not self.timer:
            delay = min(v[0] for v in self.items.values()) - monotonic()
            self.timer = threading.Timer(max(.01, delay), self._tick)
            self.timer.daemon = True
            self.timer.start()

    def _tick(self):
        with self.lock:
            if self.timer is threading.current_thread():
                self.timer = None
                self._expire()
                self._schedule()

    def get(self, key):
        with self.lock:
            if key not in self.items:
                return None
            expires, payload, _ = self.items[key]
            if expires <= monotonic():
                self._remove(key)
                return None
            self.items.move_to_end(key)
            return json.loads(payload)

    def put(self, key, data, generation, ttl=None):
        payload = json.dumps(data,ensure_ascii=False).encode()
        size = sys.getsizeof(payload) + sys.getsizeof(key) + 256
        with self.lock:
            if generation != self.generation or size > self.limit:
                return False
            self._expire()
            if key in self.items:
                self._remove(key)
            while self.size + size > self.limit:
                self._remove(next(iter(self.items)))
            self.items[key] = (monotonic() + (ttl or self.ttl), payload, size)
            self.size += size
            if ttl and ttl < self.ttl and self.timer:
                self.timer.cancel()
                self.timer = None
            self._schedule()
            return True

    def clear(self):
        with self.lock:
            self.generation += 1
            self.items.clear()
            self.size = 0
            if self.timer:
                self.timer.cancel()
                self.timer = None


cache = MemoryCache()
_slots = threading.BoundedSemaphore(3)
_locks = [threading.Lock() for _ in range(32)]


class Restricted(Exception):
    pass


def authorize(url):
    """Called for every article hop, after destination validation, before sending GET."""
    parts = urlsplit(url)
    robots = f'{parts.scheme}://{parts.netloc}/robots.txt'
    generation = cache.generation
    rules = cache.get(robots)
    if rules is None:
        try:
            response = news.fetch(robots, timeout=5, accept='text/plain')
            if response['status'] != 200:
                raise Restricted
            rules = response['payload'].decode('utf-8-sig')
            if '<html' in rules.lower() or len(rules) > 512000:
                raise Restricted
        except HTTPError as exc:
            if exc.code not in (404,410):
                raise Restricted from exc
            rules = ''
        cache.put(robots, rules, generation)
    parser = RobotFileParser()
    parser.parse(rules.splitlines())
    if not parser.can_fetch('CyberHub',url):
        raise Restricted
    # RobotFileParser versions without wildcard support must fail conservatively.
    for line in rules.splitlines():
        directive, _, value = line.partition('#')[0].partition(':')
        path = value.strip()
        if directive.strip().lower() == 'content-signal' and DENY.search(path):
            raise Restricted
        if directive.strip().lower() == 'disallow' and ('*' in path or '$' in path):
            target = unquote(parts.path + ('?'+parts.query if parts.query else ''))
            pattern = path[:-1] if path.endswith('$') else path+'*'
            if fnmatchcase(target,unquote(pattern).replace('[','[[]').replace('?','[?]')):
                raise Restricted


DENY = re.compile(r'\b(?:noai|no-ai|nosnippet|noarchive|notrain|noindex|none|max-snippet:\s*0)\b|ai-input\s*=\s*no',re.I)
WALL = re.compile(r'(?:paywall|subscriber[-_ ]only|premium[-_ ]only|subscription[-_ ]required|'
                  r'(?:subscribe|register|sign in|log in) to (?:continue|keep|finish|unlock|read (?:more|the (?:full|rest))))',re.I)
NOISE = re.compile(r'(?:^|[\s_-])(?:ad|ads|adslot|advert\w*|promo|banner|cookie\w*|consent|newsletter|'
                   r'share|sharing|social|related|recommended|recommendations|outbrain|taboola|sidebar|'
                   r'comments?|menu|navigation|byline|breadcrumb|sponsored|read-more)(?:$|[\s_-])',re.I)


class Reader(HTMLParser):
    """Only collect visible prose under semantic article/main boundaries."""
    void = set('area base br col embed hr img input link meta param source track wbr'.split())
    skip = set('script style noscript template iframe svg video audio form nav aside header footer dialog button canvas'.split())
    blocks = set('p li h2 h3 h4 blockquote pre td dd'.split())

    def __init__(self):
        super().__init__()
        self.stack = []
        self.groups = []
        self.paged = False
        self.reason = ''

    def handle_starttag(self, tag, attrs):
        attrs = {k:(v or '') for k,v in attrs}
        name = attrs.get('name','').lower()
        content = attrs.get('content','')
        if tag == 'meta' and name in ('robots','cyberhub','googlebot') and DENY.search(content):
            raise Restricted
        if attrs.get('itemprop','').lower() == 'isaccessibleforfree' and content.lower() in ('false','0'):
            raise Restricted
        if tag == 'link' and 'next' in attrs.get('rel','').lower().split():
            self.paged = True
        identity = ' '.join(attrs.get(k,'') for k in ('class','id','role','aria-label'))
        if WALL.search(identity):
            raise Restricted
        if tag in self.void:
            if tag == 'br':
                self.handle_data('\n')
            return
        if len(self.stack) > 160:
            raise ValueError('Excessive nesting')
        _, hidden, group, prose, teaser = self.stack[-1] if self.stack else ('',False,None,False,False)
        # Evaluate visibility and unrelated regions before recording extraction
        # signals. A visible read-more control is evidence, but not body prose.
        visible = not (hidden or tag in self.skip or 'hidden' in attrs or 'inert' in attrs or
                       attrs.get('aria-hidden') == 'true' or
                       re.search(r'display:\s*none|visibility:\s*hidden',attrs.get('style',''),re.I))
        region = re.sub(r'\bread-more\b','',identity,flags=re.I)
        nested_card = (group and group['rank'] >= 2 and tag == 'article' and
                       re.search(r'\b(?:teaser|excerpt|preview)\b',identity,re.I))
        unrelated = NOISE.search(region) or nested_card
        hidden = not visible or bool(unrelated)
        if not hidden:
            # e.g. an image-preview or code-preview class describes an embedded
            # component. An explicit excerpt or truncation signal still wins.
            marker_attrs = re.sub(r'\b(?:image|video|code|link|media|thumbnail|social)[-_]preview\b',
                                  '',identity,flags=re.I)
            marker = re.search(r'\b(teaser|excerpt|truncated|read-more|preview)\b',marker_attrs,re.I)
            if marker:
                kind = marker[1].lower()
                element = tag if tag in ('article','main','section','div','p','a','span','body') else 'element'
                teaser = f'{kind} marker on {element}'
                if group and not group['teaser']:
                    group['teaser'] = teaser
            if group and tag == 'a' and 'next' in attrs.get('rel','').lower().split():
                group['paged'] = True
            hidden = bool(NOISE.search(identity))
        if not hidden and tag in ('main','article','div','section','body'):
            rank = (3 if attrs.get('itemprop') == 'articleBody' else
                    2 if tag == 'article' or re.search(r'\b(?:article-body|entry-content|post-content)\b',identity) else
                    1 if tag == 'main' or attrs.get('role') == 'main' else 0)
            if rank and (group is None or rank > group['rank']):
                group = dict(rank=rank,parts=[],closed=False,teaser=teaser,paged=False)
                self.groups.append(group)
        if group and not hidden and (tag in self.blocks or
                                     (tag in ('div','section') and group['rank']==3)):
            group['parts'].append('\n')
            prose = True
        self.stack.append((tag,hidden,group,prose,teaser))

    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1,-1,-1):
            if self.stack[i][0] != tag:
                continue
            group = self.stack[i][2]
            del self.stack[i:]
            if group and (not self.stack or self.stack[-1][2] is not group):
                group['closed'] = True
            break

    def handle_data(self, data):
        if not self.stack:
            return
        tag, hidden, group, prose, _ = self.stack[-1]
        if tag == 'script' and re.search(r'"isAccessibleForFree"\s*:\s*"?false',data,re.I):
            raise Restricted
        if not hidden and WALL.search(data):
            raise Restricted
        if not hidden and group and (prose or group['rank'] == 3):
            group['parts'].append(data)

    def extract(self):
        candidates = []
        for g in self.groups:
            text = '\n'.join(' '.join(line.split()) for line in ''.join(g['parts']).splitlines() if line.strip())
            if WALL.search(text):
                raise Restricted
            if len(text) >= 120:
                candidates.append((g['rank'],len(text),g,text))
        if not candidates:
            return RSS,''
        rank,_,selected,text = max(candidates,key=lambda item:item[:2])
        ambiguous = sum(g[0] == rank for g in candidates) > 1
        # A closed article wrapper is also common on single-paragraph feed teasers.
        flags = [
            (not selected['closed'],'unclosed article'),
            (rank < 2,'main page without article boundary'),
            (rank == 2 and '\n' not in text,'single paragraph'),
            (self.paged or selected['paged'],'pagination signal'),
            (selected['teaser'],selected['teaser']),
            (ambiguous,'multiple article candidates'),
            (re.search(r'(?:…|\.\.\.|continue reading|read more)\s*$',text,re.I),'truncated ending'),
        ]
        self.reason = ', '.join(label for flag,label in flags if flag)
        return (PARTIAL if self.reason else FULL),text


def retrieve(url, diagnostics=None):
    try:
        response = news.fetch(url, accept='text/html, application/xhtml+xml', authorize=authorize, timeout=18)
        if response['status'] != 200:
            return FAILED,''
        if DENY.search(response['robots']):
            raise Restricted
        mime = response['type'].split(';')[0].strip().lower()
        if mime not in ('text/html','application/xhtml+xml'):
            return RSS,''
        charset = re.search(r'charset=["\x27]?([\w-]+)',response['type'],re.I)
        encoding = charset.group(1).lower() if charset else 'utf-8'
        if encoding not in ('utf-8','utf8','ascii','iso-8859-1','windows-1252'):
            return RSS,''
        parser = Reader()
        parser.paged = bool(re.search(r'rel="?next\b',response['links'],re.I))
        parser.feed(response['payload'].decode(encoding))
        parser.close()
        result = parser.extract()
        if diagnostics is not None and parser.reason:
            diagnostics.append(parser.reason)
        return result
    except Restricted:
        return RESTRICTED,''
    except HTTPError as exc:
        return (RESTRICTED if exc.code in (401,402,403,451) else FAILED),''
    except (HTTPException,OSError,ValueError,AssertionError):
        return FAILED,''


def context(aid):
    with storage.connect() as db:
        row = db.execute('SELECT title,publisher,url,excerpt,fingerprint FROM news_articles WHERE id=?',(aid,)).fetchone()
    if not row:
        raise ValueError('Unknown article')
    title,publisher,url,excerpt,fingerprint = row
    key = 'body:' + sha256((url+'\0'+fingerprint).encode()).hexdigest()
    with _locks[aid % len(_locks)]:
        generation = cache.generation
        item = cache.get(key)
        if item is None:
            if not _slots.acquire(blocking=False):
                raise RuntimeError('Publisher requests busy. Retry in a moment.')
            try:
                diagnostics = []
                status,body = retrieve(url, diagnostics)
                item = [status,body,', '.join(diagnostics)]
                cache.put(key,item,generation,ttl=60 if status == FAILED else None)
            finally:
                _slots.release()
    status, body, reason = item
    # A publisher can return a completely formed article element containing
    # only the syndicated excerpt. Never promote that to full coverage.
    def normalized(value):
        return ' '.join(value.casefold().split()).rstrip(' .…')
    if body and excerpt and normalized(body) in normalized(excerpt):
        status,body,reason = RSS,'','matches feed excerpt'
    basis = ('Complete article extraction' if status == FULL else 'Partial publisher text' if body else
             RSS if excerpt else 'No readable text available')
    return dict(title=title,url=url,publisher=publisher,coverage=status,basis=basis,reason=reason,text=body or excerpt)


def save(aid, token):
    result = cache.get('answer:'+token)
    if not result or result['id'] != aid:
        raise ValueError('Response expired')
    with storage.connect() as db:
        db.execute("""INSERT OR IGNORE INTO saved_news_analysis
            (token,title,publisher,url,action,model,coverage,text,created)
            VALUES(:token,:title,:publisher,:url,:action,:model,:basis,:text,:created)""",
            dict(result,created=time()))
