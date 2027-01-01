"""Repeatable local search benchmark on a transactionally consistent private copy."""
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import sqlite3

import index_db
import storage
import sync_nvd


def measure():
    with storage.connect() as db:
        print('SQLite integrity:',db.execute('PRAGMA integrity_check').fetchone()[0])
        db.execute("INSERT INTO documents(documents,rank) VALUES('integrity-check',1)")
        print('FTS integrity: OK')
        print('Coverage:',db.execute('SELECT source,count(*) FROM records GROUP BY source').fetchall())
        print('Cursor:',sync_nvd.state(db))
    for query in ['Windows','Palo Alto']:
        with storage.connect() as db:
            sources=db.execute("""SELECT source,count(*) FROM records JOIN documents ON rid=documents.rowid
                WHERE documents MATCH ? GROUP BY source""",(index_db.expression(query),)).fetchall()
        count,_,rows=index_db.search(query)
        dates=[r[1] for r in rows if r[1]]
        assert dates==sorted(dates,reverse=True)
        samples=[]
        for _ in range(100):
            begin=perf_counter_ns()
            index_db.search(query)
            samples.append((perf_counter_ns()-begin)/1e6)
        print(query,count,sources,'newest',dates[0] if dates else 'unknown',
              f'median {median(samples):.2f} ms, p95 {sorted(samples)[94]:.2f} ms')


if __name__=='__main__':
    original=storage.DB.resolve()
    with TemporaryDirectory() as tmp:
        storage.DB=Path(tmp)/'snapshot.db'
        source=sqlite3.connect(original.as_uri()+'?mode=ro',uri=True)
        with storage.connect() as dest:
            source.backup(dest,pages=512)
        source.close()
        measure()
