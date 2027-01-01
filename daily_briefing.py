"""One local, asynchronous briefing per calendar day after a successful feed refresh."""
from datetime import date
from threading import Lock, Thread
from time import time
import sqlite3
import storage

_lock=Lock()
_running=set()


def init():
    with storage.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS daily_briefing_jobs(
            day TEXT PRIMARY KEY, status TEXT NOT NULL, briefing_id INTEGER,
            model TEXT, started REAL, completed REAL, source_count INTEGER DEFAULT 0,
            period TEXT DEFAULT '24h', error TEXT)''')
        columns={row[1] for row in db.execute('PRAGMA table_info(daily_briefing_jobs)')}
        if 'stage' not in columns:
            db.execute("ALTER TABLE daily_briefing_jobs ADD COLUMN stage TEXT DEFAULT ''")
        db.execute("UPDATE daily_briefing_jobs SET status='failed',error='legacy_unknown' WHERE status='unavailable' AND error='Local inference unavailable'")
        # Workers from a previous process cannot resume after restart.
        db.execute("UPDATE daily_briefing_jobs SET status='failed',error='interrupted',stage='' WHERE status='running'")


def state(day=None):
    day=day or date.today().isoformat()
    with storage.connect() as db:
        row=db.execute('SELECT status,briefing_id,model,started,completed,source_count,period,error,stage FROM daily_briefing_jobs WHERE day=?',(day,)).fetchone()
    return dict(zip(('status','briefing_id','model','started','completed','source_count','period','error','stage'),row)) if row else None


def has_evidence():
    with storage.connect() as db:
        return bool(db.execute('SELECT 1 FROM news_articles LIMIT 1').fetchone() or
                    db.execute('SELECT 1 FROM records LIMIT 1').fetchone())


def request(force=False):
    """Queue without waiting for inference. Manual retries and regeneration use force."""
    day=date.today().isoformat()
    existing=state(day)
    if existing and existing['status'] in ('ready','running','unavailable','failed') and not force:
        return False
    if not has_evidence():
        with storage.connect() as db:
            db.execute("INSERT INTO daily_briefing_jobs(day,status,error,stage) VALUES(?,'no_data','no_data','') ON CONFLICT(day) DO UPDATE SET status='no_data',error='no_data',stage='' WHERE status!='ready'",(day,))
        return False
    with _lock:
        if day in _running:return False
        existing=state(day)
        if existing and existing['status'] in ('ready','running','unavailable','failed') and not force:return False
        _running.add(day)
        with storage.connect() as db:
            db.execute('''INSERT INTO daily_briefing_jobs(day,status,started,period) VALUES(?,?,?,'24h')
                ON CONFLICT(day) DO UPDATE SET status=excluded.status,started=excluded.started,error=NULL,stage='Collecting sources' ''',
                (day,'running',time()))
    Thread(target=_generate,args=(day,force),daemon=True,name='daily-briefing').start()
    return True


def _generate(day,force):
    import cve_watch
    def stage(name):
        with storage.connect() as db:
            db.execute('UPDATE daily_briefing_jobs SET stage=? WHERE day=?',(name,day))
    try:
        cve_watch.generate_briefing('24h',force=force,daily_day=day,stage_callback=stage)
        with storage.connect() as db:
            row=db.execute('SELECT id,model,citations,created FROM briefings WHERE period=? ORDER BY created DESC LIMIT 1',('daily:'+day,)).fetchone()
            if not row:raise RuntimeError('Briefing was not saved')
            import json
            db.execute('''UPDATE daily_briefing_jobs SET status='ready',briefing_id=?,model=?,completed=?,
                source_count=?,error=NULL,stage='' WHERE day=?''',(row[0],row[1],time(),len(json.loads(row[2])),day))
    except (RuntimeError,OSError,ValueError,sqlite3.Error) as exc:
        message=str(exc).lower()
        if 'no local news or vulnerability facts' in message:
            status,reason='no_data','no_data'
        elif any(word in message for word in ('ollama','model is not installed','local model unavailable','unreachable','failed; check the local ollama')):
            status,reason='unavailable','local_ai'
        elif 'cited an unknown source' in message:
            status,reason='failed','citations'
        else:
            status,reason='failed','generation'
        try:
            with storage.connect() as db:
                db.execute('UPDATE daily_briefing_jobs SET status=?,completed=?,error=?,stage=? WHERE day=?',
                           (status,time(),reason,'',day))
        except sqlite3.Error:
            pass
    finally:
        with _lock:_running.discard(day)
