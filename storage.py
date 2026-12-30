"""Short-lived connections shared by the web and stdio processes."""
import json
import os
import sqlite3
import zlib
from contextlib import contextmanager
from pathlib import Path
from time import time

DB = Path(os.environ.get("CVE_WATCH_DB", Path(__file__).parent / "data/watch.sqlite3"))
TTL = 1800


@contextmanager
def connect():
    db = sqlite3.connect(DB, timeout=5)
    try:
        with db:
            yield db
    finally:
        db.close()


def init():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with connect() as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS ms_refs(id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS ms_sync(singleton INTEGER PRIMARY KEY, signature TEXT, modified REAL, imported REAL, failed INTEGER);
        CREATE TABLE IF NOT EXISTS saved(id TEXT PRIMARY KEY, note TEXT, updated REAL);
        CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, stamp REAL, payload BLOB);
        CREATE TABLE IF NOT EXISTS products(id TEXT PRIMARY KEY, vendor TEXT, product TEXT, added TEXT);
        CREATE TABLE IF NOT EXISTS searches(term TEXT PRIMARY KEY, stamp REAL);
        CREATE TABLE IF NOT EXISTS hits(term TEXT, id TEXT, published TEXT, score REAL,
            title TEXT, matched INTEGER, PRIMARY KEY(term,id)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS by_cve ON hits(id);
        CREATE INDEX IF NOT EXISTS chronological ON hits(term,published,id);
        CREATE INDEX IF NOT EXISTS severity ON hits(term,score IS NULL,score DESC,published DESC,id DESC);
        """)


    with connect() as db:
        columns={row[1] for row in db.execute('PRAGMA table_info(saved)')}
        for name,definition in [('tags',"TEXT NOT NULL DEFAULT ''"),('progress',"TEXT NOT NULL DEFAULT 'New'"),
                                ('remediation',"TEXT NOT NULL DEFAULT 'Unreviewed'")]:
            if name not in columns:
                db.execute(f'ALTER TABLE saved ADD COLUMN {name} {definition}')
    import index_db, ai_service
    index_db.init()
    ai_service.init()


def save(cve, note, tags='', progress='New', remediation='Unreviewed'):
    if progress not in ('New','Researching','Reviewed') or remediation not in ('Unreviewed','Planned','In progress','Verified'):
        raise ValueError('Invalid research status')
    with connect() as db:
        if note is None:
            db.execute('DELETE FROM saved WHERE id=?',(cve,))
        else:
            db.execute("""INSERT INTO saved(id,note,updated,tags,progress,remediation) VALUES(?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET note=excluded.note,updated=excluded.updated,
                tags=excluded.tags,progress=excluded.progress,remediation=excluded.remediation""",
                (cve,note,time(),tags,progress,remediation))


def saved(cve=None, offset=0):
    with connect() as db:
        return db.execute("""SELECT id,note FROM saved WHERE ? IS NULL OR id=?
            ORDER BY updated DESC LIMIT 50 OFFSET ?""",(cve,cve,offset)).fetchall()


def notebook(cve):
    with connect() as db:
        return db.execute('SELECT note,tags,progress,remediation FROM saved WHERE id=?',(cve,)).fetchone()


def cached(key):
    with connect() as db:
        row = db.execute("SELECT stamp,payload FROM cache WHERE key=?", (key,)).fetchone()
    return (row[0], json.loads(zlib.decompress(row[1]))) if row else (0,None)


def put(key, value):
    blob = zlib.compress(json.dumps(value).encode(), 2)
    with connect() as db:
        if key == 'kev':
            import index_db
            index_db.seed_kev(db,value)
            db.execute("DELETE FROM products")
            db.executemany("INSERT INTO products VALUES(?,?,?,?)", (
                (ident,str(v.get("vendorProject","")),str(v.get("product","")),v.get("dateAdded",""))
                for ident,v in value.items() if isinstance(v,dict)))
        if key.endswith('/NVD') and isinstance(value,dict) and value.get('id')==key[:-4]:
            import index_db
            try:
                index_db.store(db,index_db.extract(value))
            except (KeyError,TypeError,ValueError,AttributeError):
                pass
        db.execute("REPLACE INTO cache VALUES(?,?,?)", (key,time(),blob))
        db.execute("""DELETE FROM cache WHERE key IN
            (SELECT key FROM cache WHERE key!='kev' ORDER BY stamp DESC LIMIT -1 OFFSET 400)""")


def publish(term, rows):
    with connect() as db:
        db.execute("DELETE FROM hits WHERE term=?", (term,))
        db.executemany("INSERT INTO hits VALUES(?,?,?,?,?,?)", ((term,*r) for r in rows))
        db.execute("REPLACE INTO searches VALUES(?,?)", (term,time()))
        for (old,) in db.execute("SELECT term FROM searches ORDER BY stamp DESC LIMIT -1 OFFSET 16").fetchall():
            db.execute("DELETE FROM hits WHERE term=?", (old,))
            db.execute("DELETE FROM searches WHERE term=?", (old,))


def results(term, order, pos):
    sort = {"new":"published DESC,id DESC", "old":"published,id",
            "high":"score IS NULL,score DESC,published DESC,id DESC",
            "low":"score IS NULL,score,published DESC,id DESC"}[order]
    with connect() as db:
        db.execute("BEGIN")
        stamp = db.execute("SELECT stamp FROM searches WHERE term=?", (term,)).fetchone()
        if not stamp:
            return None
        count = db.execute("SELECT count(*) FROM hits WHERE term=?", (term,)).fetchone()[0]
        pos = min(pos,max(1,(count+24)//25))
        rows = db.execute(f"""SELECT id,published,score,title,matched FROM hits
            WHERE term=? ORDER BY {sort} LIMIT 25 OFFSET ?""", (term,25*(pos-1))).fetchall()
        return stamp[0],count,pos,rows


def products(query):
    with connect() as db:
        return db.execute("""SELECT id,vendor,product,added FROM products
            WHERE instr(lower(replace(vendor||product,' ','')),?)>0
            ORDER BY added DESC LIMIT 5""", (query.lower().replace(" ",""),)).fetchall()


def sync_references():
    """Replace the local CVE set only after validating a complete metadata snapshot."""
    import re
    path = Path(os.environ.get('CVE_WATCH_METADATA', DB.parent / 'modules_metadata_base.json'))
    try:
        stat = path.stat()
        signature = f'{stat.st_dev}:{stat.st_ino}:{stat.st_mtime_ns}:{stat.st_size}'
        with connect() as db:
            if db.execute("SELECT 1 FROM ms_sync WHERE signature=? AND failed=0", (signature,)).fetchone():
                return
        if not path.is_file() or stat.st_size > 64*1024*1024:
            raise ValueError()
        with path.open(encoding='utf-8') as stream:
            records = json.load(stream)
        after = path.stat()
        if not isinstance(records, dict) or (after.st_ino, after.st_mtime_ns, after.st_size) != (stat.st_ino, stat.st_mtime_ns, stat.st_size):
            raise ValueError()
        ids = set()
        for record in records.values():
            if not isinstance(record,dict):
                raise ValueError()
            refs = record.get('references',[])
            if not isinstance(refs,list):
                raise ValueError()
            for ref in refs:
                if not isinstance(ref,str):
                    raise ValueError()
                if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',ref.upper()):
                    ids.add(ref.upper())
        if not ids:
            raise ValueError()
    except (OSError, ValueError, RecursionError):
        with connect() as db:
            if not path.exists() and not db.execute('SELECT 1 FROM ms_sync').fetchone():
                return
            db.execute('INSERT OR IGNORE INTO ms_sync VALUES(1,NULL,NULL,NULL,1)')
            db.execute('UPDATE ms_sync SET failed=1 WHERE failed=0')
        return
    with connect() as db:
        db.execute('DELETE FROM ms_refs')
        db.executemany('INSERT INTO ms_refs VALUES(?)', ((c,) for c in ids))
        db.execute('REPLACE INTO ms_sync VALUES(1,?,?,?,0)', (signature,stat.st_mtime,time()))


def reference_status(cve):
    with connect() as db:
        return db.execute("""SELECT modified,imported,failed,
            EXISTS(SELECT 1 FROM ms_refs WHERE id=?) FROM ms_sync""",(cve,)).fetchone()


def preview(cve):
    with connect() as db:
        row = db.execute("SELECT score,description FROM records WHERE id=?",(cve,)).fetchone()
        if row:
            return row
        return db.execute("""SELECT score,title FROM hits JOIN searches USING(term)
            WHERE id=? ORDER BY stamp DESC LIMIT 1""", (cve,)).fetchone()
