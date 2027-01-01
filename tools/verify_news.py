"""Run from an Ubuntu terminal with python3 -m tools.verify_news [--sync | --cached]."""
import argparse
from html import escape
from pathlib import Path
import re
import sqlite3
import time
import tempfile

import cve_watch
import news
import news_sync
import storage


def verify(cached=False):
    if cached:
        results = {}
        for sid,name,url,_,enabled,_,_,success,error,count,validation,_ in news.health():
            if enabled and url:
                results[sid] = dict(name=name,status='error' if error else 'cached' if success else 'pending',
                                    error=error,validated=validation=='recent_content')
        state = dict(results=results,done=len(results),stored=news.list_articles(count_only=True))
        expected = len(results)
    else:
        state = refresh()
        expected = state['total']
    if not expected:
        print('No enabled feeds. Open Settings to enable publishers.')
        return 1
    return verify_results(expected,state)


def refresh():
    queue = news_sync.FeedSync()
    queue.request()
    while queue.run_one():
        pass
    return queue.status()


def verify_results(expected,state):
    failures = pending = 0
    for sid, result in state['results'].items():
        with storage.connect() as db:
            count, latest, stamp = db.execute("""SELECT count(*),datetime(max(coalesce(published,updated)),'unixepoch'),max(coalesce(published,updated))
                FROM news_articles WHERE source_id=?""", (sid,)).fetchone()
        if result['status']=='pending':
            print(result['name'],'· awaiting first sync')
            pending+=1
            continue
        print(result['name'],result['status'],result.get('error',''),
              '· stored',count,'· latest UTC',latest or 'undated')
        with storage.connect() as db:
            indexed=db.execute('SELECT count(*) FROM news_fts WHERE publisher=?',(result['name'],)).fetchone()[0]
        if (not count or indexed<count or result['status'] not in ('ok','not_modified','cached')
                or not result.get('validated') or not stamp or stamp < time.time()-86400*90):
            failures += 1
    with storage.connect() as db:
        db.execute("INSERT INTO news_fts(news_fts,rank) VALUES('integrity-check',1)")
        print('FTS5 content check passed')
    home = cve_watch.render('/')
    if 'Cyber Hub Overview' not in home or 'data-news-id="' in home or 'href="/news?range=24h"' not in home:
        print('Overview did not render separately from News Feed.')
        return 1
    page = cve_watch.render('/news?range=all')
    for row in news.list_articles(limit=100):
        token = re.search(r'[^\W_]+',row[2])
        if not token or escape(row[2]) not in page or f'data-news-id="{row[0]}"' not in page:
            continue
        with storage.connect() as db:
            match = db.execute("SELECT publisher FROM news_fts WHERE rowid=? AND news_fts MATCH ?",
                               (row[0], '"'+token[0]+'"')).fetchone()
        if match and match[0] == row[-1]:
            print('SQLite, article search and rendered News Feed agree on article',row[0])
            break
    else:
        print('No searchable article found on the rendered News Feed.')
        return 1
    print(expected,'enabled ·',state['stored'],'stored ·',pending,'pending ·',failures,'failed or without recent dated content')
    return int(failures != 0 or pending != 0 or state['done'] != expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--cached',action='store_true',help='Check existing local data without contacting publishers.')
    modes.add_argument('--sync',action='store_true',help='Refresh the application database in place. Stop the dashboard first.')
    args = parser.parse_args()
    if args.cached:
        if not storage.DB.exists():
            parser.error('Start Cyber Hub first to initialize the database')
        return verify(cached=True)
    if args.sync:
        storage.init()
        return verify()
    original = storage.DB
    with tempfile.TemporaryDirectory() as directory:
        try:
            storage.DB = Path(directory)/'verify.db'
            storage.init()
            if original.exists():
                with sqlite3.connect(original.resolve().as_uri()+'?mode=ro',uri=True) as src:
                    if src.execute("SELECT 1 FROM sqlite_master WHERE name='news_sources'").fetchone():
                        for sid,name,url,category,enabled,custom in src.execute(
                                "SELECT id,name,url,category,enabled,custom FROM news_sources WHERE url<>''"):
                            news.source_upsert(sid,name,url,category,enabled,custom)
            print('Checking configured feeds in a temporary database.')
            return verify()
        finally:
            storage.DB = original


if __name__ == '__main__':
    raise SystemExit(main())
