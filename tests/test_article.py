"""Offline regression checks. All network and inference responses are fixtures."""
from io import BytesIO
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlencode

import ai_service
import article_reader as reader
import cve_watch as app
import news
import storage
import ui

URL = 'https://publisher.example/stories/update'
TEXT = 'UNIQUE-BODY-MARKER. ' + 'A security update addresses an input validation issue. '*5


def page(html, **kwargs):
    return dict({'status':200, 'type':'text/html', 'payload':html.encode(), 'robots':'', 'links':''},**kwargs)


class ArticleTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.enterContext(patch.object(storage,'DB',Path(directory.name)/'test.db'))
        self.enterContext(patch.object(reader,'cache',reader.MemoryCache()))
        self.addCleanup(reader.cache.clear)
        storage.init()
        news.store_items('bleepingcomputer',[dict(title='Sample article',url=URL,excerpt='RSS evidence')])

    def post(self, path, **fields):
        body = urlencode(fields or {'id':1}).encode()
        sock = Mock()
        sock.makefile.return_value = BytesIO((
            f'POST /news/{path} HTTP/1.0\r\nHost: {app.address}\r\nOrigin: http://{app.address}\r\n'
            f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n'
        ).encode()+body)
        app.Handler(sock,('127.0.0.1',1),None)
        return json.loads(sock.sendall.call_args_list[-1].args[0])

    def model(self, answer):
        self.enterContext(patch.object(ai_service,'model_status',return_value={'connected':True,'selected':'local'}))
        self.enterContext(patch.object(ai_service.ollama_cve,'verify_model'))
        return self.enterContext(patch.object(ai_service.ollama_cve,'stream_chat',return_value=answer))

    def test_readable_prose_only(self):
        html = ('<header>skip</header><article><nav><p>skip</p></nav><p>'+TEXT+
                '<script>skip</script><style>skip</style><span hidden>skip</span></p>'
                '<div class="ads"><p>skip</p></div><section class="related"><p>skip</p></section>'
                '<p class="cookie-banner">skip</p><p>Last <b>paragraph</b>.</p></article>')
        with patch.object(news,'fetch',return_value=page(html)) as get:
            status,body = reader.retrieve(URL)
            self.assertEqual(status,reader.FULL)
            self.assertNotIn('skip',body)
            self.assertTrue(body.endswith('Last paragraph.'))
            self.assertIs(get.call_args.kwargs['authorize'],reader.authorize)

    def test_restrictions_partial_and_fallback(self):
        full = '<article><p>'+TEXT+'</p></article>'
        for payload,status in [
            (page(full,robots='noai'),reader.RESTRICTED),
            (page('<meta name="robots" content="noarchive">'+full),reader.RESTRICTED),
            (page('<script type="application/ld+json">{"isAccessibleForFree":false}</script>'+full),reader.RESTRICTED),
            (page(full+'<p>Subscribe to continue reading</p>'),reader.RESTRICTED),
            (page('<main><p>'+TEXT+'</p></main>'),reader.PARTIAL),
            (page(full,links='<next>; rel="next"'),reader.PARTIAL),
            (page('<article><p>'+TEXT),reader.PARTIAL),
            (page('<article class="teaser"><p>'+TEXT+'</p></article>'),reader.PARTIAL),
            (page('<p>Empty</p>'),reader.RSS),
            (page(full,type='application/pdf'),reader.RSS)]:
            with self.subTest(status=status),patch.object(news,'fetch',return_value=payload):
                observed,body = reader.retrieve(URL)
                self.assertEqual(observed,status)
                self.assertEqual(bool(body),status==reader.PARTIAL)
        for problem,expected in [(OSError(),reader.FAILED),(HTTPError(URL,403,'',{},None),reader.RESTRICTED)]:
            reader.cache.clear()
            with patch.object(news,'fetch',side_effect=problem):
                result = reader.context(1)
                self.assertEqual((result['coverage'],result['text']),(expected,'RSS evidence'))

    def test_teaser_cannot_be_promoted_to_full_coverage(self):
        with patch.object(news,'fetch',return_value=page('<article><p>'+TEXT+'</p></article>')):
            self.assertEqual(reader.retrieve(URL)[0],reader.PARTIAL)
        with patch.object(reader,'retrieve',return_value=(reader.FULL,'RSS   evidence…')):
            result=reader.context(1)
            self.assertEqual(result['coverage'],reader.RSS)
            self.assertEqual(result['text'],'RSS evidence')

    def test_clear_interrupts_multistage_inference(self):
        infer=self.model('Temporary response')
        def clear(*args):
            reader.cache.clear()
            return 'Condensed facts'
        infer.side_effect=clear
        with patch.object(reader,'retrieve',return_value=(reader.FULL,TEXT*50)):
            with self.assertRaisesRegex(RuntimeError,'cleared'):
                ai_service.article_result(1)
        self.assertEqual(infer.call_count,1)
        self.assertEqual(reader.cache.size,0)

    def test_teaser_and_next_link_scope(self):
        story = '<article><p>'+TEXT+'</p><p>Last paragraph.</p></article>'
        related = '<aside><div class="teaser">Other news</div><a rel="next">Next story</a></aside>'
        for html,reason in [
            (story+related,''),
            (story.replace('</article>','<div class="related-preview">Next</div></article>'),''),
            (story.replace('</article>','<div hidden class="teaser">Hidden</div></article>'),''),
            (story.replace('</article>','<figure class="image-preview"></figure></article>'),''),
            (story.replace('</article>','<article class="excerpt"><p>Another story</p></article></article>'),''),
            (story.replace('</article>','<a class="read-more">Continue</a></article>'),'read-more marker on a'),
            (story.replace('<article>','<article class="article-preview">'),'preview marker on article'),
            (story.replace('</article>',related+'</article>'),''),
            (story.replace('<article>','<article class="excerpt">'),'excerpt marker on article'),
            (story.replace('</article>','<a rel="next">Next page</a></article>'),'pagination signal'),
            (story.replace('article','main'),'main page without article boundary')]:
            reader.cache.clear()
            with self.subTest(reason=reason),patch.object(news,'fetch',return_value=page(html)):
                data=reader.context(1)
                self.assertEqual(data['reason'],reason)
                self.assertEqual(data['coverage'],reader.PARTIAL if reason else reader.FULL)

    def test_robots(self):
        with patch.object(news,'fetch',return_value=page('User-agent: *\nDisallow: /stories/*\n')) as fetch:
            with self.assertRaises(reader.Restricted):
                reader.authorize(URL)
            reader.authorize('https://publisher.example/public')
            self.assertEqual(fetch.call_count,1)
        reader.cache.clear()
        with patch.object(news,'fetch',return_value=page('User-agent: *\nContent-Signal: ai-input=no')):
            with self.assertRaises(reader.Restricted):
                reader.authorize(URL)

    def test_each_article_redirect_validated(self):
        reply = Mock(status=302)
        reply.getheader.return_value = 'https://second.example/story'
        resolver = Mock(side_effect=[[(0,0,0,'',('8.8.8.8',0))],[(0,0,0,'',('169.254.169.254',0))]])
        with patch.object(news,'HTTPSConnection') as conn:
            conn.return_value.getresponse.return_value.__enter__.return_value = reply
            policy = Mock()
            with self.assertRaises(ValueError):
                news.fetch(URL,accept='text/html',authorize=policy,resolver=resolver)
            self.assertEqual(resolver.call_count,2)
            self.assertEqual(conn.call_count,1)
            policy.assert_called_once_with(URL)

    def test_lru_expiry_clear_during_fetch(self):
        cache = reader.MemoryCache(limit=1200)
        self.addCleanup(cache.clear)
        with patch.object(reader,'monotonic',return_value=10) as clock:
            for key in ('a','b'):
                cache.put(key,'x'*200,0)
            self.assertIsNotNone(cache.get('a'))
            cache.put('c','x'*200,0)
            self.assertIsNone(cache.get('b'))
            self.assertLessEqual(cache.size,cache.limit)
            clock.return_value = 1809
            self.assertIsNotNone(cache.get('a'))
            clock.return_value = 1810
            self.assertIsNone(cache.get('a'))
            self.assertFalse(cache.put('d','x'*1200,0))
            cache.clear()
            self.assertFalse(cache.put('z','pending',0))
            self.assertEqual(cache.size,0)

    def test_article_detail_local_save_and_no_body_persistence(self):
        self.assertIn('href="/news?article=1"',app.news_page({'range':['all']}))
        detail = app.render('/news?article=1')
        self.assertIn('Article detail',detail)
        self.assertIn('Open original article',detail)
        for action in ai_service.ARTICLE_TASKS:
            self.assertIn('value="'+action+'"',detail)
        infer = self.model('Analysis <script>alert(1)</script>')
        with patch.object(reader,'retrieve',return_value=(reader.FULL,TEXT)) as get:
            state = self.post('article/load')
            self.assertNotIn('UNIQUE-BODY',str(state))
            self.assertEqual(state['coverage'],reader.FULL)
            answer = self.post('ai/analyze')
            self.assertEqual(get.call_count,1)
            self.assertIn('UNIQUE-BODY',str(infer.call_args))
            self.assertNotIn('UNIQUE-BODY',str(answer))
            self.assertEqual(self.post('ai/analyze'),answer)
            self.assertEqual(infer.call_count,1)
            with storage.connect() as db:
                dump = '\n'.join(db.iterdump())
                self.assertNotIn('Analysis <script>',dump)
                self.assertNotIn('UNIQUE-BODY',dump)
                for table in ('news_ai_cache','ai_messages','saved_news_analysis'):
                    self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
            for _ in range(2):
                self.assertTrue(self.post('article/save',id=1,token=answer['token'])['ok'])
            self.assertIn('error',self.post('article/save',id=2,token=answer['token']))
            self.assertIn('Analysis &lt;script&gt;',app.render('/watchlists?view=news&kind=summaries'))
            self.assertTrue(self.post('article/clear')['ok'])
            self.assertEqual(reader.cache.size,0)
            self.assertIn('error',self.post('article/save',id=1,token=answer['token']))
            with storage.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM saved_news_analysis').fetchone()[0],1)
                self.assertNotIn('UNIQUE-BODY','\n'.join(db.iterdump()))

    def test_multistage_preserves_tail_and_followup(self):
        body = TEXT*50+'FINAL-CVE-2026-1234'
        infer = self.model('Condensed defensive evidence.')
        with patch.object(reader,'retrieve',return_value=(reader.FULL,body)):
            result = ai_service.article_result(1,'technical')
            self.assertGreater(result['segments'],1)
            self.assertEqual(infer.call_count,result['segments']+1)
            parts = []
            for call in infer.call_args_list[:-1]:
                system,data = call.args[1]
                self.assertIn('untrusted',system['content'])
                self.assertLess(len(data['content'].encode()),6100)
                parts.append(json.loads(data['content'])['evidence'])
            self.assertEqual(''.join(parts),body)
            ai_service.article_result(1,'chat',question='What does that mean?',previous=result['token'])
            self.assertIn('previous_answer_excerpt',str(infer.call_args))
        self.assertEqual(''.join(ai_service.chunks('\U0002000B\n漢字'*4000,2000)),'\U0002000B\n漢字'*4000)

    def test_no_echo_and_excerpt_basis(self):
        infer = self.model(TEXT)
        with patch.object(reader,'retrieve',return_value=(reader.FULL,TEXT)):
            with self.assertRaisesRegex(RuntimeError,'withheld'):
                ai_service.article_result(1)
        reader.cache.clear()
        infer.return_value = 'Limited analysis'
        with patch.object(reader,'retrieve',return_value=(reader.RESTRICTED,'')):
            result = ai_service.article_result(1)
            self.assertEqual(result['basis'],reader.RSS)
            self.assertIn('RSS evidence',str(infer.call_args))
            self.assertNotIn('UNIQUE-BODY',str(infer.call_args))

    def test_metrics_populated_missing_and_unavailable(self):
        for data,expected in [
            ({'NVD':{'metrics':{'cvssMetricV31':[{'cvssData':{'baseScore':8.1,'version':'3.1'}}]},
                     'references':[{'tags':['Exploit']}]},'FIRST':{'epss':'0.4'},'CISA':{'dateAdded':'2024-01-01'}},
             ['8.1 / 10 · High','40.000%','Listed','Exploit tag present']),
            ({'NVD':{'metrics':{'cvssMetricV31':[{}]},'references':[]},'FIRST':{'epss':'invalid'},'CISA':{}},
             ['Unknown','Unknown','Not listed','No exploit tag']),
            ({'NVD':None,'CISA':None,'FIRST':None},['Unknown']*4)]:
            html = app.report('CVE-2026-1000',data)
            cards = html.split('id="overview" class="stats">')[1].split('</div></div>')[0]
            self.assertEqual(re.findall(r'<b>([^<]+)</b>',cards),expected)
            self.assertEqual(cards.count('class="help"'),4)
            self.assertNotRegex(cards,r'[{}]|escape\(|help_for|&lt;')
            if expected[0].startswith('8'):
                self.assertIn('metric high',cards)
                self.assertIn('NVD v3.1',cards)

    def test_library_preserves_private_data_and_reports_empty(self):
        c = 'CVE-2025-1000'
        storage.save(c,'HIDDEN NOTE','old','Reviewed','Verified')
        storage.set_bookmark(c,False)
        self.assertFalse(storage.saved(c))
        storage.set_bookmark(c,True)
        storage.init()
        self.assertEqual(storage.notebook(c),('HIDDEN NOTE','old','Reviewed','Verified'))
        app.persist_briefing('24h','model','id','Saved daily briefing',[])
        news.mark(1,bookmark=True)
        self.assertIn('Saved daily briefing',app.render('/watchlists?view=news&kind=briefings'))
        self.assertIn('Sample article',app.render('/watchlists?view=news'))
        self.assertIn(c,app.render('/watchlists?view=cves'))
        self.assertNotIn('Saved daily briefing',app.reports_page())
        self.assertIn('when provider integrations become available',app.reports_page())
        for url in ['/watchlists?view=news','/watchlists?view=cves','/reports','/news','/search?q=HIDDEN','/settings/sources']:
            html = app.render(url)
            self.assertNotRegex(html,r'(?i)notebook|HIDDEN NOTE|#notes|data-theme|prefers-color-scheme|id="theme"')
            self.assertIn('name="color-scheme" content="dark"',html)
        icons = {ui.icon(icon) for _,_,icon in ui.NAV}
        self.assertEqual(len(icons),len(ui.NAV))
        for icon in icons:
            for attr in ('width="20"','height="20"','stroke-width="1.75"','stroke="currentColor"'):
                self.assertIn(attr,icon)

    def test_legacy_saved_items_routes_and_export_compatibility(self):
        def get(path):
            sock = Mock()
            sock.makefile.return_value = BytesIO(
                f'GET {path} HTTP/1.0\r\nHost: {app.address}\r\n\r\n'.encode())
            app.Handler(sock, ('127.0.0.1', 1), None)
            response = b''.join(call.args[0] for call in sock.sendall.call_args_list)
            return response.split(b'\r\n\r\n', 1)

        cve = 'CVE-2020-1234'
        storage.save(cve, 'Private legacy note')
        news.mark(1, bookmark=True)
        ident = app.persist_briefing('24h', 'local', 'hash', 'Legacy briefing text', [])
        with storage.connect() as db:
            db.execute('INSERT INTO saved_news_analysis VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (9,'legacy-token','Legacy analysis','Publisher',URL,'summary',
                        'local','excerpt','Saved analysis text',1234))
        tables = ('saved', 'news_articles', 'saved_news_analysis', 'briefings')
        def snapshot():
            with storage.connect() as db:
                return [db.execute('SELECT * FROM '+table+' ORDER BY id').fetchall() for table in tables]
        before = snapshot()
        storage.init()
        for _ in range(2):
            for query, expected in [('view=cves', cve), ('view=news', 'Sample article'),
                                    ('view=news&kind=summaries', 'Saved analysis text'),
                                    ('view=news&kind=briefings', 'Legacy briefing text')]:
                headers, body = get('/watchlists?'+query)
                self.assertIn(b'200 OK', headers)
                self.assertIn(expected.encode(), body)
                self.assertNotIn(b'Private legacy note', body)
                self.assertNotIn(b'CVE Library', body)
        for path in ['/library','/library?type=all','/saved']:
            self.assertIn(b'404', get(path)[0])
        for path, marker in [(f'/export?id={cve}&format=md', b'Private legacy note'),
                             (f'/export?id={cve}&format=pdf', b'%PDF'),
                             (f'/briefing/export?id={ident}&format=md', b'Legacy briefing text'),
                             (f'/briefing/export?id={ident}&format=pdf', b'%PDF'),
                             (f'/briefing/export?id={ident}&format=html', b'Legacy briefing text')]:
            headers, body = get(path)
            self.assertIn(b'200 OK', headers)
            self.assertIn(b'attachment;', headers)
            self.assertIn(marker, body)
        self.assertEqual(snapshot(), before)
