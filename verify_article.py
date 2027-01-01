"""Verify one local article from an Ubuntu terminal. Never print article bodies."""
import argparse
import sqlite3

import ai_service
import article_reader
import storage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('id',nargs='?',type=int,help='Numeric ID from /news?article=ID. Defaults to latest story.')
    parser.add_argument('--analyze',action='store_true',help='Request one summary from local Ollama.')
    args = parser.parse_args()
    if not storage.DB.exists():
        parser.error('Start Cyber Hub and synchronize feeds first.')
    try:
        with storage.connect() as db:
            row = db.execute("""SELECT id FROM news_articles WHERE ? IS NULL OR id=?
                    ORDER BY coalesce(published,retrieved) DESC LIMIT 1""",(args.id,args.id)).fetchone()
        if not row:
            parser.error('No matching local article.')
        aid = row[0]
        context = article_reader.context(aid)
        print('Article',aid,'·',context['coverage'],'·',context['basis'])
        if context.get('reason'):
            print('Coverage reason ·',context['reason'])
        print('Context length',len(context['text']),'characters')
        if not context['text']:
            return 1
        if args.analyze:
            result = ai_service.article_result(aid)
            print('Local model',result['model'],'· segments',result['segments'],
                  '· response length',len(result['text']),'characters')
            print('Analysis basis',result['basis'])
        return int(context['coverage']==article_reader.FAILED)
    except (RuntimeError,OSError,ValueError,sqlite3.Error) as exc:
        print('Verification failed:',type(exc).__name__)
        return 1
    finally:
        article_reader.cache.clear()


if __name__ == '__main__':
    raise SystemExit(main())
