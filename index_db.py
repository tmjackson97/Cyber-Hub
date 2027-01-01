"""Persistent search documents independent of provider and query cache eviction."""
import json
import re
import zlib
from datetime import datetime

import storage

SCHEMA = """
CREATE TABLE IF NOT EXISTS records(
    rid INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, published TEXT, modified TEXT,
    score REAL, description TEXT, platforms TEXT, patch INTEGER, source TEXT);
CREATE INDEX IF NOT EXISTS by_source ON records(source);
CREATE INDEX IF NOT EXISTS by_date ON records(published DESC,id DESC);
CREATE INDEX IF NOT EXISTS by_score ON records(score DESC,published DESC,id DESC);
CREATE TABLE IF NOT EXISTS affected(
    rid INTEGER, vendor TEXT, product TEXT, PRIMARY KEY(rid,vendor,product)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS vendor_product ON affected(vendor,product,rid);
CREATE INDEX IF NOT EXISTS product_index ON affected(product,rid);
CREATE VIRTUAL TABLE IF NOT EXISTS documents USING fts5(id,description,platforms,
    content='records',content_rowid='rid');
CREATE TRIGGER IF NOT EXISTS index_insert AFTER INSERT ON records BEGIN
 INSERT INTO documents(rowid,id,description,platforms)
 VALUES(new.rid,new.id,new.description,new.platforms);
END;
CREATE TRIGGER IF NOT EXISTS index_delete AFTER DELETE ON records BEGIN
 INSERT INTO documents(documents,rowid,id,description,platforms)
 VALUES('delete',old.rid,old.id,old.description,old.platforms);
 DELETE FROM affected WHERE rid=old.rid;
END;
CREATE TABLE IF NOT EXISTS sync_meta(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS withdrawn(id TEXT PRIMARY KEY, modified TEXT);
"""


def normalize(value):
    return re.sub('[^a-z0-9]', '', value.lower())


def vendor_key(value):
    key = normalize(value)
    return 'paloaltonetworks' if key in ('panw','paloalto') else key


def extract(n):
    ident = n['id']
    if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}', ident):
        raise ValueError('Invalid CVE')
    for field in ('published','lastModified'):
        datetime.fromisoformat(n[field])
    if n.get('vulnStatus') == 'Rejected':
        return ident,None,n['lastModified'],None,'',set(),None,'withdrawn'
    desc = ' '.join(d['value'] for d in n.get('descriptions',[]) if d.get('lang','').startswith('en'))
    pairs = set()
    for config in n.get('configurations',[]):
        for node in config.get('nodes',[]):
            for match in node.get('cpeMatch',[]):
                fields = re.split(r'(?<!\\):', match.get('criteria',''), maxsplit=5)
                if match.get('vulnerable') and len(fields)>=5:
                    pairs.add((fields[3],fields[4]))
    score = None
    for v in ('V40','V31','V30','V2'):
        metrics = n.get('metrics',{}).get('cvssMetric'+v,[])
        if metrics:
            score = next((m for m in metrics if m.get('type')=='Primary'),metrics[0])['cvssData']['baseScore']
            if type(score) not in (float,int) or not 0<=score<=10:
                raise ValueError('Invalid score')
            break
    patch = int(any('Patch' in r.get('tags',[]) and 'Broken Link' not in r.get('tags',[])
                    for r in n.get('references',[])))
    return ident,n['published'],n['lastModified'],score,desc,pairs,patch,'NVD'


def store(db, row):
    ident,date,modified,score,desc,pairs,patch,source = row
    prior = db.execute('SELECT modified FROM records WHERE id=?',(ident,)).fetchone()
    if prior and (not modified or (prior[0] and
                  (prior[0]>modified or (prior[0]==modified and source!='withdrawn')))):
        return
    rejected = db.execute('SELECT modified FROM withdrawn WHERE id=?',(ident,)).fetchone()
    if rejected and (not modified or rejected[0]>=modified):
        return
    db.execute('DELETE FROM records WHERE id=?',(ident,))
    if source=='withdrawn':
        db.execute('REPLACE INTO withdrawn VALUES(?,?)',(ident,modified))
        return
    if rejected:
        db.execute('DELETE FROM withdrawn WHERE id=?',(ident,))
    platforms = ' '.join(v+' '+p+' '+normalize(v)+' '+normalize(p) for v,p in sorted(pairs))
    rid = db.execute("""INSERT INTO records(id,published,modified,score,description,platforms,patch,source)
        VALUES(?,?,?,?,?,?,?,?)""",(ident,date,modified,score,desc,platforms,patch,source)).lastrowid
    db.executemany('INSERT OR IGNORE INTO affected VALUES(?,?,?)',
                   ((rid,vendor_key(v),normalize(p)) for v,p in pairs))


def seed_kev(db, rows):
    db.execute("DELETE FROM records WHERE source='KEV'")
    for ident,v in rows.items():
        if not isinstance(v,dict) or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',ident):
            continue
        pairs = {(str(v.get('vendorProject','')),str(v.get('product','')))}
        store(db,(ident,None,None,None,v.get('shortDescription') or v.get('vulnerabilityName',''),
                  pairs,None,'KEV'))


def init():
    with storage.connect() as db:
        db.executescript(SCHEMA)
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT 1 FROM sync_meta WHERE key='seeded'").fetchone():
            return
        for ident,date,score,title in db.execute("""SELECT id,published,score,title FROM hits
                JOIN searches USING(term) ORDER BY stamp DESC"""):
            store(db,(ident,date or None,None,score,title,set(),None,'summary'))
        for key,blob in db.execute("SELECT key,payload FROM cache WHERE key LIKE '%/NVD' OR key='kev'"):
            try:
                obj = json.loads(zlib.decompress(blob))
                if key=='kev':
                    seed_kev(db,obj)
                else:
                    store(db,extract(obj))
            except (KeyError,ValueError,TypeError,AttributeError,zlib.error):
                continue
        db.execute("INSERT INTO sync_meta VALUES('seeded','1')")


ORDERS = {'new':'published DESC,r.id DESC', 'old':'published IS NULL,published,r.id',
          'high':'score IS NULL,score DESC,published DESC,r.id DESC',
          'low':'score IS NULL,score,published DESC,r.id DESC'}
SEVERITY = {'Critical':'score>=9','High':'score>=7 AND score<9',
            'Medium':'score>=4 AND score<7','Low':'score>0 AND score<4',
            'None':'score=0','Unscored':'score IS NULL'}


def expression(q):
    key = normalize(q)
    if key in ('paloalto','paloaltonetworks','panw'):
        return '("palo" "alto" OR "paloalto"*)'
    if key in ('windows','mswindows','microsoftwindows'):
        return '"windows"*'
    tokens = re.findall(r'[^\W_]+',q)
    return ' AND '.join('"'+token+'"*' for token in tokens)


def search(q='',order='new',page=1,**filters):
    clauses,params = [],[]
    tables = 'records r'
    if q:
        expr = expression(q)
        if not expr:
            return 0,1,[]
        tables += ' JOIN documents ON documents.rowid=r.rid'
        clauses.append('documents MATCH ?')
        params.append(expr)
    platform = []
    for field,convert in [('vendor',vendor_key),('product',normalize)]:
        if filters.get(field):
            value = convert(filters[field])
            if not value:
                return 0,1,[]
            platform.append(f'{field}>=? AND {field}<?')
            params.extend([value,value+'~'])
    if platform:
        clauses.append('r.rid IN (SELECT rid FROM affected WHERE '+' AND '.join(platform)+')')
    year = filters.get('year','')
    if year and not re.fullmatch('[1-9][0-9]{3}',year):
        return 0,1,[]
    if year:
        clauses.append('published>=? AND published<?')
        params.extend([year,year+'~'])
    if filters.get('period') in ('24h','kev7d'):
        from datetime import datetime,timedelta,timezone
        now=datetime.now(timezone.utc).replace(tzinfo=None)
        if filters['period']=='24h':
            clauses.append('published>=? AND published<?')
            params.extend([(now-timedelta(days=1)).isoformat(),now.isoformat()])
        else:
            clauses.append('r.id IN (SELECT id FROM products WHERE added BETWEEN ? AND ?)')
            params.extend([(now.date()-timedelta(days=6)).isoformat(),now.date().isoformat()])
    if filters.get('severity') in SEVERITY:
        clauses.append(SEVERITY[filters['severity']])
    for field,condition in [('kev','r.id IN (SELECT id FROM products)'),('patch','patch=1')]:
        if filters.get(field) in ('Yes','No'):
            clauses.append(('NOT ' if filters[field]=='No' else '')+'('+condition+')')
            if field=='kev':
                clauses.append("EXISTS(SELECT 1 FROM cache WHERE key='kev')")
    where = ' WHERE '+' AND '.join(clauses) if clauses else ''
    ordering=ORDERS.get(order,ORDERS['new'])
    if filters.get('period')=='kev7d' and order=='new':
        ordering='(SELECT added FROM products WHERE id=r.id) DESC,'+ordering
    with storage.connect() as db:
        db.execute('BEGIN')
        count = db.execute('SELECT count(*) FROM '+tables+where,params).fetchone()[0]
        page = max(1,min(page,(count+24)//25))
        rows = db.execute('SELECT r.id,published,score,substr(r.description,1,215),source,patch,'
                          'r.id IN (SELECT id FROM products) FROM '+tables+where+
                          ' ORDER BY '+ordering+' LIMIT 25 OFFSET ?',
                          [*params,25*(page-1)]).fetchall()
        return count,page,rows
