"""One in-process refresh queue for startup, timer and manual requests."""
from threading import Condition, Event, Thread
from time import monotonic, time

import sqlite3
import news
import storage
import diagnostics


def settings():
    with storage.connect() as db:
        values = dict(db.execute('SELECT key,value FROM news_settings'))
    return values.get('minutes', 30), values.get('days', 365)


def configure(minutes, days):
    if not 5 <= minutes <= 1440 or not 1 <= days <= 3650:
        raise ValueError('Invalid interval or retention period')
    with storage.connect() as db:
        db.executemany('INSERT OR REPLACE INTO news_settings VALUES(?,?)',
                       [('minutes', minutes), ('days', days)])


class FeedSync:
    def __init__(self):
        self.lock = Condition()
        self.wake = Event()
        self.pending = {}
        self.last = {}
        self.reset()

    def reset(self):
        self.total = self.done = self.retrieved = self.inserted = 0
        self.results = {}
        self.started = None
        self.finished = None

    def request(self, source_id=None, *, test=False, automatic=False, startup=False):
        """Coalesce concurrent requests and recheck enablement before each write."""
        with storage.connect() as db:
            empty = not db.execute('SELECT 1 FROM news_articles LIMIT 1').fetchone()
            rows = db.execute("""SELECT id,name,success,retry_after,article_count FROM news_sources
                WHERE url<>'' AND (enabled=1 OR ?) AND (? IS NULL OR id=?)
                ORDER BY success IS NOT NULL, success, name""",
                (int(test and bool(source_id)),source_id,source_id)).fetchall()
        now = time()
        interval = settings()[0]*60
        with self.lock:
            added = 0
            for sid,name,success,retry,count in rows:
                if sid in self.pending or monotonic()-self.last.get((sid,test), -60) < 10:
                    continue
                if automatic and (retry>now or (startup and not empty and count and success and now-success < interval)):
                    continue
                if not self.pending:
                    self.reset()
                    self.started = now
                self.total += 1
                self.pending[sid] = (name,test,automatic,False)
                added += 1
            if added:
                self.lock.notify_all()
            return added

    def run_one(self):
        with self.lock:
            for sid, (name,test,automatic,running) in self.pending.items():
                if not running:
                    self.pending[sid] = (name,test,automatic,True)
                    break
            else:
                return False
        try:
            result = news.sync_one(sid, test=test, force=not automatic)
        except Exception as exc:
            diagnostics.record('Publisher worker',exc)
            result = {'status':'error','error':news.issue_code(exc)}
        if result.get('error'):
            result['error'] = news.issue_code(result['error'])
        with self.lock:
            self.last[sid,test] = monotonic()
            self.results[sid] = dict(result, name=name, test=test, completed=time())
            self.done += 1
            if not test:
                self.retrieved += result.get('retrieved',0)
                self.inserted += result.get('count',0)
            del self.pending[sid]
            if not self.pending and any(not item['test'] for item in self.results.values()):
                self.finished = int(time())
            finished = self.finished
            completed_results = tuple(self.results.values()) if finished else ()
            self.lock.notify_all()
        if finished:
            try:
                with storage.connect() as db:
                    db.execute("""INSERT INTO news_settings(key,value) VALUES('last_refresh',?)
                        ON CONFLICT(key) DO UPDATE SET value=max(value,excluded.value)""",(finished,))
            except sqlite3.Error:
                pass  # A busy database must not stop a worker.
        if finished and any(not item['test'] and item.get('status') in ('ok','not_modified')
                            for item in completed_results):
            try:
                import daily_briefing
                daily_briefing.request()
            except sqlite3.Error as exc:
                diagnostics.record('Daily briefing scheduling',exc)
        return True

    def worker(self):
        while True:
            with self.lock:
                self.lock.wait_for(lambda: any(not row[3] for row in self.pending.values()))
            self.run_one()

    def status(self):
        with self.lock:
            state = dict(active=bool(self.pending),total=self.total,done=self.done,
                         retrieved=self.retrieved,inserted=self.inserted,started=self.started,
                         running=[v[0] for v in self.pending.values() if v[3]],
                         finished=self.finished,results=self.results.copy())
        with storage.connect() as db:
            rows = db.execute("""SELECT id,name,success,error FROM news_sources
                                WHERE enabled AND url<>''""").fetchall()
            state['enabled'] = len(rows)
            state['stored'] = db.execute('SELECT count(*) FROM news_articles').fetchone()[0]
            last = db.execute("SELECT value FROM news_settings WHERE key='last_refresh'").fetchone()
        issues = {}
        updated = 0
        for sid,name,success,error in rows:
            result = state['results'].get(sid,{})
            if not result.get('test') and result.get('status')=='error':
                error = result.get('error') or 'temporary'
            if error:
                issues[sid] = news.issue_code(error)
            elif success:
                updated += 1
        state['errors'] = {name:issues[sid] for sid,name,_,_ in rows if sid in issues}
        state['updated'] = updated
        state['attention'] = len(issues)
        state['offline'] = bool(rows) and len(issues)==len(rows) and set(issues.values())=={'connection'}
        state['finished'] = state['finished'] or (last[0] if last else max((r[2] or 0 for r in rows),default=0))
        return state

    def schedule(self):
        startup = True
        while True:
            self.wake.clear()
            minutes = 30
            try:
                minutes, days = settings()
                news.retain(days)
                self.request(automatic=True,startup=startup)
                startup = False
            except Exception as exc:
                diagnostics.record('Refresh scheduler',exc)
            self.wake.wait(minutes*60)

    def start(self):
        for _ in range(3):
            Thread(target=self.worker,daemon=True).start()
        Thread(target=self.schedule,daemon=True).start()


manager = FeedSync()


def public_status(state):
    """Only these aggregate fields may cross the polling endpoint."""
    total, done = state['total'], state['done']
    enabled, updated, issues = state['enabled'], state['updated'], state['attention']
    active = state['active']
    tone = 'ready'
    if active:
        tone = 'busy'
        label = 'Refreshing news sources…'
    elif not enabled:
        label = 'No sources enabled'
    elif state['offline']:
        tone = 'offline'
        label = 'Offline · Showing cached news' if state['stored'] else 'Offline · Waiting for a connection'
    elif issues:
        tone = 'warning'
        attention = '1 source needs attention' if issues==1 else f'{issues} sources need attention'
        label = f'{updated} of {enabled} sources updated · {attention}'
    elif updated:
        tone = 'success' if updated==enabled else 'ready'
        label = f'{updated} of {enabled} sources updated'
    else:
        label = 'Awaiting first refresh'
    stamp = state['finished']
    age = max(0,int(time()-stamp)) if stamp else 0
    if not stamp:
        last = 'No refresh yet'
    elif age<60:
        last = 'Last refresh just now'
    else:
        unit,amount = ('minute',age//60) if age<3600 else ('hour',age//3600) if age<86400 else ('day',age//86400)
        last = f'Last refresh {amount} {unit}{"s" if amount!=1 else ""} ago'
    counts = f'{enabled} enabled · {state["stored"]:,} stored articles'
    health=f'{updated} of {enabled} sources healthy' if tone in ('success','warning') else label
    pending=enabled-updated-issues
    availability=f'{issues} unavailable'+(f' · {pending} pending' if pending else '')
    return dict(active=active,started=state['started'],total=total,done=done,health=health,availability=availability,
                enabled=enabled,stored=state['stored'],counts=counts,tone=tone,label=label,last=last,
                progress=f'Updating {min(done+1,total)} of {total} sources' if active else '')
