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
    db.execute('PRAGMA foreign_keys=ON')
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
        CREATE TABLE IF NOT EXISTS news_sources(
            id TEXT PRIMARY KEY,name TEXT NOT NULL,url TEXT NOT NULL,category TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,custom INTEGER NOT NULL DEFAULT 0,
            etag TEXT NOT NULL DEFAULT '',last_modified TEXT NOT NULL DEFAULT '',
            attempted REAL,success REAL,error TEXT NOT NULL DEFAULT '',article_count INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS cyberhub_migrations(version INTEGER PRIMARY KEY,applied REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS news_articles(
            id INTEGER PRIMARY KEY,source_id TEXT NOT NULL REFERENCES news_sources(id) ON DELETE CASCADE,
            guid TEXT NOT NULL,title TEXT NOT NULL,url TEXT NOT NULL,excerpt TEXT NOT NULL DEFAULT '',
            published REAL,updated REAL,retrieved REAL NOT NULL,author TEXT NOT NULL DEFAULT '',
            fingerprint TEXT NOT NULL,read_at REAL,bookmarked INTEGER NOT NULL DEFAULT 0,
            publisher TEXT NOT NULL DEFAULT '',
            UNIQUE(source_id,guid),UNIQUE(url));
        CREATE INDEX IF NOT EXISTS news_by_published ON news_articles(published DESC,id DESC);
        CREATE INDEX IF NOT EXISTS news_by_source ON news_articles(source_id,published DESC);
        CREATE TABLE IF NOT EXISTS news_article_categories(
            article_id INTEGER NOT NULL REFERENCES news_articles(id) ON DELETE CASCADE,
            category TEXT NOT NULL,PRIMARY KEY(article_id,category));
        CREATE TABLE IF NOT EXISTS news_article_cves(
            article_id INTEGER NOT NULL REFERENCES news_articles(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
            explicit INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(article_id,cve_id));
        CREATE TABLE IF NOT EXISTS news_mentions(
            article_id INTEGER NOT NULL REFERENCES news_articles(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,PRIMARY KEY(cve_id,article_id));
        CREATE INDEX IF NOT EXISTS news_mentions_by_article ON news_mentions(article_id);
        CREATE INDEX IF NOT EXISTS news_cve_reverse ON news_article_cves(cve_id,article_id);
        CREATE TABLE IF NOT EXISTS news_watchlists(
            id INTEGER PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL,term TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,created REAL NOT NULL,UNIQUE(kind,term));
        CREATE TABLE IF NOT EXISTS news_ai_cache(
            article_id INTEGER NOT NULL,
            action TEXT NOT NULL,level TEXT NOT NULL,model TEXT NOT NULL,source_hash TEXT NOT NULL,
            text TEXT NOT NULL,created REAL NOT NULL,
            PRIMARY KEY(article_id,action,level,model,source_hash));
        CREATE TABLE IF NOT EXISTS saved_news_analysis(
            id INTEGER PRIMARY KEY, token TEXT NOT NULL UNIQUE, title TEXT NOT NULL,
            publisher TEXT NOT NULL, url TEXT NOT NULL, action TEXT NOT NULL,
            model TEXT NOT NULL, coverage TEXT NOT NULL, text TEXT NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS briefings(
            id INTEGER PRIMARY KEY,period TEXT NOT NULL,model TEXT NOT NULL,source_hash TEXT NOT NULL,
            text TEXT NOT NULL,citations TEXT NOT NULL DEFAULT '[]',created REAL NOT NULL,
            saved INTEGER NOT NULL DEFAULT 1,UNIQUE(period,model,source_hash));
        CREATE INDEX IF NOT EXISTS briefings_by_created ON briefings(created DESC,id DESC);
        CREATE VIRTUAL TABLE IF NOT EXISTS news_fts USING fts5(
            title,excerpt,publisher,content='news_articles',content_rowid='id',tokenize='unicode61');
        CREATE TRIGGER IF NOT EXISTS news_ai AFTER INSERT ON news_articles BEGIN
          INSERT INTO news_fts(rowid,title,excerpt,publisher)
          VALUES(new.id,new.title,new.excerpt,coalesce((SELECT name FROM news_sources WHERE id=new.source_id),''));
        END;
        CREATE TRIGGER IF NOT EXISTS news_ad AFTER DELETE ON news_articles BEGIN
          INSERT INTO news_fts(news_fts,rowid,title,excerpt,publisher)
          VALUES('delete',old.id,old.title,old.excerpt,coalesce((SELECT name FROM news_sources WHERE id=old.source_id),''));
        END;
        CREATE TRIGGER IF NOT EXISTS news_au AFTER UPDATE ON news_articles BEGIN
          INSERT INTO news_fts(news_fts,rowid,title,excerpt,publisher)
          VALUES('delete',old.id,old.title,old.excerpt,coalesce((SELECT name FROM news_sources WHERE id=old.source_id),''));
          INSERT INTO news_fts(rowid,title,excerpt,publisher)
          VALUES(new.id,new.title,new.excerpt,coalesce((SELECT name FROM news_sources WHERE id=new.source_id),''));
        END;
        CREATE TABLE IF NOT EXISTS products(id TEXT PRIMARY KEY, vendor TEXT, product TEXT, added TEXT);
        CREATE TABLE IF NOT EXISTS searches(term TEXT PRIMARY KEY, stamp REAL);
        CREATE TABLE IF NOT EXISTS hits(term TEXT, id TEXT, published TEXT, score REAL,
            title TEXT, matched INTEGER, PRIMARY KEY(term,id)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS by_cve ON hits(id);
        CREATE INDEX IF NOT EXISTS chronological ON hits(term,published,id);
        CREATE INDEX IF NOT EXISTS severity ON hits(term,score IS NULL,score DESC,published DESC,id DESC);
        """)


    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        source_columns={row[1] for row in db.execute('PRAGMA table_info(news_sources)')}
        if 'validation_status' not in source_columns:
            db.execute("ALTER TABLE news_sources ADD COLUMN validation_status TEXT NOT NULL DEFAULT 'unverified'")
        if 'validated' not in source_columns:
            db.execute('ALTER TABLE news_sources ADD COLUMN validated REAL')
        if 'user_enabled' not in source_columns:
            db.execute('ALTER TABLE news_sources ADD COLUMN user_enabled INTEGER')
            db.execute("UPDATE news_sources SET user_enabled=0 WHERE enabled=0 AND url<>''")
        for column in ('failures','retry_after'):
            if column not in source_columns:
                db.execute(f'ALTER TABLE news_sources ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0')
        db.execute('CREATE INDEX IF NOT EXISTS news_date ON news_articles(coalesce(published,retrieved) DESC,id DESC)')
        db.execute('CREATE INDEX IF NOT EXISTS news_category ON news_article_categories(category, article_id)')
        db.execute('CREATE TABLE IF NOT EXISTS news_settings(key TEXT PRIMARY KEY, value INTEGER NOT NULL)')
        migrated=db.execute('SELECT 1 FROM cyberhub_migrations WHERE version=1').fetchone()
        if not migrated:
            article_columns={row[1] for row in db.execute('PRAGMA table_info(news_articles)')}
            if 'publisher' not in article_columns:
                db.execute("ALTER TABLE news_articles ADD COLUMN publisher TEXT NOT NULL DEFAULT ''")
            db.execute("UPDATE news_articles SET publisher=coalesce((SELECT name FROM news_sources WHERE id=news_articles.source_id),'') WHERE publisher='' ")
            db.execute('DROP TRIGGER IF EXISTS news_ai')
            db.execute('DROP TRIGGER IF EXISTS news_ad')
            db.execute('DROP TRIGGER IF EXISTS news_au')
            db.execute('DROP TRIGGER IF EXISTS news_source_name_update')
            db.execute('''CREATE TRIGGER news_ai AFTER INSERT ON news_articles BEGIN
              INSERT INTO news_fts(rowid,title,excerpt,publisher) VALUES(new.id,new.title,new.excerpt,new.publisher);
            END''')
            db.execute('''CREATE TRIGGER news_ad AFTER DELETE ON news_articles BEGIN
              INSERT INTO news_fts(news_fts,rowid,title,excerpt,publisher) VALUES('delete',old.id,old.title,old.excerpt,old.publisher);
            END''')
            db.execute('''CREATE TRIGGER news_au AFTER UPDATE ON news_articles BEGIN
              INSERT INTO news_fts(news_fts,rowid,title,excerpt,publisher) VALUES('delete',old.id,old.title,old.excerpt,old.publisher);
              INSERT INTO news_fts(rowid,title,excerpt,publisher) VALUES(new.id,new.title,new.excerpt,new.publisher);
            END''')
            db.execute('''CREATE TRIGGER news_source_name_update AFTER UPDATE OF name ON news_sources
              WHEN old.name<>new.name BEGIN
              UPDATE news_articles SET publisher=new.name WHERE source_id=new.id;
            END''')
            db.execute("INSERT INTO news_fts(news_fts) VALUES('rebuild')")
            db.execute('INSERT INTO cyberhub_migrations(version,applied) VALUES(1,?)',(time(),))
        columns={row[1] for row in db.execute('PRAGMA table_info(saved)')}
        for name,definition in [('bookmarked','INTEGER NOT NULL DEFAULT 1'),('tags',"TEXT NOT NULL DEFAULT ''"),('progress',"TEXT NOT NULL DEFAULT 'New'"),
                                ('remediation',"TEXT NOT NULL DEFAULT 'Unreviewed'")]:
            if name not in columns:
                db.execute(f'ALTER TABLE saved ADD COLUMN {name} {definition}')
    import index_db, ai_service
    index_db.init()
    ai_service.init()
    import daily_briefing
    daily_briefing.init()
    import source_registry
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        source_registry.sync_registry(db)
        db.execute("""CREATE TRIGGER IF NOT EXISTS news_record_arrived AFTER INSERT ON records BEGIN
            INSERT OR IGNORE INTO news_article_cves(article_id,cve_id,explicit)
              SELECT article_id,cve_id,1 FROM news_mentions WHERE cve_id=new.id;
            END""")
        if not db.execute('SELECT 1 FROM cyberhub_migrations WHERE version=3').fetchone():
            from news import link_mentions
            for aid,title,excerpt in db.execute('SELECT id,title,excerpt FROM news_articles'):
                link_mentions(db,aid,title,excerpt)
            db.execute('INSERT INTO cyberhub_migrations VALUES(3,?)',(time(),))
        if not db.execute('SELECT 1 FROM cyberhub_migrations WHERE version=2').fetchone():
            from news import article_tags
            for aid,title,excerpt,category in db.execute("""SELECT a.id,a.title,a.excerpt,s.category
                    FROM news_articles a JOIN news_sources s ON a.source_id=s.id"""):
                db.executemany('INSERT OR IGNORE INTO news_article_categories VALUES(?,?)',
                               ((aid,tag) for tag in article_tags(title,excerpt,category)))
            db.execute('INSERT INTO cyberhub_migrations VALUES(2,?)',(time(),))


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


def set_bookmark(cve, enabled):
    # Removing a bookmark must leave legacy notebook data intact.
    with connect() as db:
        if enabled:
            db.execute("""INSERT INTO saved(id,note,updated,bookmarked) VALUES(?,'',?,1)
                       ON CONFLICT(id) DO UPDATE SET bookmarked=1,updated=excluded.updated""",(cve,time()))
        else:
            db.execute('UPDATE saved SET bookmarked=0 WHERE id=?',(cve,))


def saved(cve=None, offset=0):
    with connect() as db:
        return db.execute("""SELECT id,note FROM saved WHERE bookmarked AND (? IS NULL OR id=?)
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
