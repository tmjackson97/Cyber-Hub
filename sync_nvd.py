"""One resumable NVD worker. A page and its next cursor commit together."""
import fcntl
import json
from datetime import datetime, timezone
from time import sleep, time
from urllib.parse import urlencode

import index_db
import storage

DAY = 86400000
FLOOR = 567993600000  # 1988-01-01 UTC, before the first NVD publications
INTERVAL = 7200000
URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0?'


def iso(ms):
    return datetime.fromtimestamp(ms/1000, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def state(db):
    row = db.execute("SELECT value FROM sync_meta WHERE key='cursor'").fetchone()
    return json.loads(row[0]) if row else {}


def save(db, cursor):
    db.execute("REPLACE INTO sync_meta VALUES('cursor',?)",(json.dumps(cursor),))


def window(cursor, now):
    if 'phase' not in cursor:
        cursor.update(phase='history',anchor=now,end=now,offset=0)
    if 'start' in cursor:
        return
    if cursor['phase']=='history':
        age = cursor['anchor']-cursor['end']
        days = 2 if age==0 else 7 if age<14*DAY else 30 if age<90*DAY else 119
        cursor['start'] = max(FLOOR,cursor['end']-days*DAY+1)
    else:
        cursor['start'] = cursor['watermark']+1
        cursor['end'] = min(now,cursor['watermark']+119*DAY)


def step(fetch, now=None):
    now = int(time()*1000) if now is None else now
    with storage.connect() as db:
        cursor = state(db)
        if cursor.get('retry',0)>now:
            return (cursor['retry']-now)/1000
        if cursor.get('phase')=='modified' and 'start' not in cursor:
            wait = cursor['watermark']+INTERVAL-now
            if wait>0:
                return wait/1000
        window(cursor,now)
        save(db,cursor)
    prefix = 'pub' if cursor['phase']=='history' else 'lastMod'
    offset = cursor['offset']
    params = {prefix+'StartDate':iso(cursor['start']),prefix+'EndDate':iso(cursor['end']),
              'startIndex':offset,'resultsPerPage':cursor.get('limit',500)}
    try:
        page = fetch(URL+urlencode(params))
        block,total = page['vulnerabilities'],page['totalResults']
        if (not isinstance(block,list) or type(total)!=int or total<0 or
                page['startIndex']!=offset or offset+len(block)>total or
                (not block and offset<total)):
            raise ValueError('Invalid pagination')
        rows = [index_db.extract(item['cve']) for item in block]
        if len({r[0] for r in rows})!=len(rows):
            raise ValueError('Duplicate CVE')
    except Exception as exc:
        failures = min(cursor.get('failures',0)+1,8)
        delay = min(1800,15*2**failures)
        if getattr(exc,'code',None) in (403,429,503):
            delay = max(delay,120)
            retry = exc.headers.get('Retry-After','') if exc.headers else ''
            if retry.isdigit():
                delay = max(delay,int(retry))
        if str(exc)=='Response too large':
            cursor['limit'] = max(1,params['resultsPerPage']//2)
        cursor.update(error=type(exc).__name__+' '+str(getattr(exc,'code','')),
                      failures=failures,retry=now+delay*1000)
        with storage.connect() as db:
            save(db,cursor)
        return delay
    cursor.update(offset=offset+len(rows),total=total,last_page=now,error='',failures=0,retry=0)
    if cursor['offset']==total:
        cursor.update(offset=0,total=0,success=now)
        start = cursor.pop('start')
        if prefix=='pub' and start>FLOOR:
            cursor['end'] = start-1
        else:
            cursor.update(phase='modified',watermark=cursor['anchor'] if prefix=='pub' else cursor['end'])
    with storage.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        for row in rows:
            index_db.store(db,row)
        save(db,cursor)
    return 0


def run(fetch):
    with open(str(storage.DB)+'.sync.lock','a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        while True:
            try:
                delay = step(fetch)
            except Exception as exc:
                print('NVD sync storage error:',type(exc).__name__,flush=True)
                delay = 60
            sleep(max(0,delay))
