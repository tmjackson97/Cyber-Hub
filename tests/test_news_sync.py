from io import BytesIO
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode, urlsplit
from email.utils import formatdate

import cve_watch as app
import news
import news_sync
import source_registry
import storage
from tools import verify_news


def feed(url,*validators):
    host=urlsplit(url).hostname
    payload=f"""<rss><channel><item><title>Security bulletin from {host}</title>
      <link>https://{host}{urlsplit(url).path}/article</link><description>Technical change</description>
      <pubDate>{formatdate(usegmt=True)}</pubDate></item></channel></rss>"""
    return dict(url=url,status=200,payload=payload.encode(),etag='test',last_modified='')


class NewsSyncTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.enterContext(patch.object(storage,'DB',Path(directory.name)/'news.db'))
        self.queue=news_sync.FeedSync()
        self.enterContext(patch.object(news_sync,'manager',self.queue))
        import daily_briefing
        self.enterContext(patch.object(daily_briefing,'request',return_value=False))
        storage.init()

    def post(self,action,**kw):
        data=urlencode(kw or {'target':'/'}).encode()
        sock=Mock()
        sock.makefile.return_value=BytesIO((f'POST /news/source/{action} HTTP/1.0\r\nHost: {app.address}\r\n'
            f'Origin: http://{app.address}\r\nContent-Type: application/x-www-form-urlencoded\r\n'
            f'Content-Length: {len(data)}\r\n\r\n').encode()+data)
        app.Handler(sock,('127.0.0.1',0),None)
        self.assertIn(b'303',sock.sendall.call_args_list[0].args[0])

    def refresh_batch(self,fetch):
        self.queue.last.clear()
        with patch('news.fetch',side_effect=fetch):
            self.assertGreater(self.queue.request(),0)
            while self.queue.run_one():
                pass
        return news_sync.public_status(self.queue.status())

    def test_home_priority_and_linked_windows(self):
        from datetime import datetime,timezone,timedelta
        import index_db
        now=datetime.now(timezone.utc)
        with storage.connect() as db:
            for i in range(10):
                date=(now-timedelta(hours=i+1)).replace(tzinfo=None).isoformat()
                score=9.5 if i==1 else 8.3
                index_db.store(db,(f'CVE-2025-{1000+i}',date,date,score,'Vendor update',set(),1,'NVD'))
            db.execute("INSERT INTO news_watchlists(name,kind,term,created) VALUES('Linux team','Keyword','Linux',?)",(time.time(),))
        storage.put('kev',{'CVE-2025-1000':{'cveID':'CVE-2025-1000','dateAdded':now.date().isoformat()}})
        news.store_items('bleepingcomputer',[
            dict(title=title,url='https://example.org/'+str(i),excerpt='Unique excerpt for feed only',
                 published=time.time()-i,categories=[category])
            for i,(title,category) in enumerate([('Exploit report','Active Exploitation'),
                                                  ('Linux story','Linux Security'),('Breaking bulletin','Breaking News')])])
        page=app.render('/')
        self.assertIn('Cyber Hub Overview',page)
        self.assertIn('id="local-clock"',page)
        self.assertEqual(page.count('class="overview-metric '),4)
        self.assertLess(page.index('aria-label="Home"'),page.index('aria-label="News Feed"'))
        for element in ('class="news-card"','class="news-filters"','data-news-action=','Unique excerpt for feed only'):
            self.assertNotIn(element,page)
        priority=page.split('id="priorities">')[1].split('</article>')[0]
        self.assertEqual(priority.count('class="overview-line"'),3)
        expected=['CVE-2025-1000','CVE-2025-1001','Exploit report']
        self.assertEqual(sorted(expected,key=priority.index),expected)
        self.assertEqual(page.split('id="vulnerability-activity">')[1].split('</article>')[0].count('class="vuln-line"'),3)
        self.assertLessEqual(page.count('class="topic-row"'),5)
        self.assertIn('1 local matches',app.render('/?sort=high&severity=Critical&period=24h'))
        self.assertIn('1 local matches',app.render('/?sort=new&kev=Yes&period=kev7d'))
        self.assertIn('Linux story',app.render('/watchlists?range=24h'))
        self.assertIn('href="/news?range=24h"',page)
        self.assertIn('href="/settings/sources#publishers"',page)

    def test_feed_only_browsing_and_watch_window(self):
        with storage.connect() as db:
            db.execute("INSERT INTO news_watchlists(name,kind,term,created) VALUES('Monitor','Keyword','Needle',?)",(time.time(),))
        now=time.time()
        news.store_items('bleepingcomputer',[
            dict(title='Needle' if i>=101 else 'Routine headline '+str(i),url='https://example.org/'+str(i),
                 excerpt='Feed-only context',published=now-(90000 if i==102 else i+1))
            for i in range(103)])
        home=app.render('/')
        self.assertIn('<strong>102</strong><span>News Activity</span>',home)
        self.assertIn('<strong>1</strong><span>Watchlist Activity</span>',home)
        self.assertNotIn('Feed-only context',home)
        self.assertNotIn('Routine headline',home)
        feed_page=app.render('/news?range=24h')
        self.assertEqual(feed_page.count('class="news-card"'),30)
        for label in ('Feed-only context','Mark read','Bookmark','AI analysis','Open original article',
                      'Publisher','Categories','Next','Compact','Search articles','Sort','Unread only'):
            self.assertIn(label,feed_page)
        self.assertNotIn('id="priorities"',feed_page)
        self.assertEqual(app.render('/news?range=24h&page=4&view=compact').count('class="news-card"'),12)


    def test_home_widget_states_and_accessible_metrics(self):
        import overview
        from dataclasses import replace
        widget=overview.Widget('example','Health','globe',4,value='3',href='/settings/sources')
        self.assertIn('--span:4',widget.render())
        self.assertIn('<strong>3</strong>',widget.render())
        self.assertEqual(replace(widget,state='inactive').render(),'')
        for state in ('empty','loading','error'):
            self.assertIn('role="status"',replace(widget,state=state).render())
        with self.assertRaises(ValueError):
            replace(widget,span=13).render()
        home=app.render('/')
        for name in overview.HELP:
            self.assertIn(f'aria-label="Explain {name}"',home)
            self.assertIn(f'aria-label="{name} · ',home)
        for reserved in overview.RESERVED:
            self.assertNotIn('id="'+reserved.key+'"',home)
        self.assertIn('Add a vendor or keyword',home)
        self.assertIn('Daily Intelligence Briefing',home)
        self.assertIn('Preparing today’s intelligence briefing',home)
        self.assertNotIn('class="brief-summary"',home)
        self.assertNotIn('class="overview-metric ',app.render('/news'))
        self.assertNotIn('.ops .page-top',app.render('/news'))

    def test_widget_caps_and_disclosure_matches(self):
        from tools import verify_browser
        home=verify_browser.home_fixture()
        self.assertIn('<strong>12</strong><span>Watchlist Activity',home)
        self.assertLessEqual(home.count('class="watch-hit"'),1)
        self.assertLessEqual(home.count('class="overview-line"'),3)
        self.assertEqual(home.count('class="vuln-line"'),3)
        self.assertEqual(home.count('class="topic-row"'),5)
        self.assertNotIn('View detailed briefing',home)
        self.assertNotIn('View full briefing',home)
        watch=app.render('/watchlists?range=24h')
        self.assertIn('CVE-2025-1000',watch)
        self.assertIn('Linux security update 0',watch)
        self.assertNotIn('Daily summary',app.render('/news'))


    def test_refresh_success_progress_and_time(self):
        count=self.queue.request()
        self.assertIn('Refreshing news sources…',app.sync_panel('/'))
        self.assertIn('<button disabled>Refresh</button>',app.sync_panel('/'))
        with patch('news.fetch',side_effect=feed):
            self.queue.run_one()
            self.assertIn(f'Updating 2 of {count} sources',app.sync_panel('/'))
            while self.queue.run_one(): pass
        panel=app.sync_panel('/')
        self.assertIn(f'{count} of {count} sources healthy',panel)
        self.assertIn('data-progress hidden',panel)
        self.assertIn('<button>Refresh</button>',panel)
        self.assertIn('Last refresh just now',panel)
        state=news_sync.FeedSync().status()
        with patch.object(news_sync,'time',return_value=state['finished']+120):
            self.assertEqual(news_sync.public_status(state)['last'],'Last refresh 2 minutes ago')

    def test_warning_privacy_and_retry(self):
        import json
        secret='secret-value'
        def single(url,*args):
            if 'ubuntu.com' in url:
                raise TimeoutError('The read operation timed out /home/private/db https://x/?key='+secret)
            return feed(url)
        self.refresh_batch(feed)
        state=self.refresh_batch(single)
        self.assertEqual(state['tone'],'warning')
        self.assertIn('1 source needs attention',state['label'])
        self.assertEqual(state['stored'],state['enabled'])
        home=app.render('/')
        self.assertIn('Security bulletin from ubuntu.com',app.news_page({}))
        self.assertNotIn('Request timed out',home)
        self.assertNotIn('results',state)
        self.assertNotIn('errors',state)
        settings=app.sources_page()
        self.assertIn('Source Details',settings)
        self.assertIn('Technical details',settings)
        self.assertIn('Request timed out',settings)
        self.assertIn('Suggested action · Retry later.',settings)
        self.assertIn('Temporarily unavailable',settings)
        for value in (home,settings,json.dumps(state),str(news.health())):
            self.assertNotRegex(value,'TimeoutError|read operation|/home/private|secret-value')
        with storage.connect() as db:
            db.execute("UPDATE news_sources SET error=? WHERE id='ubuntu-security-notices'",
                       ('TimeoutError: /home/private HTTP 500 '+secret+' timed out',))
        self.assertNotIn(secret,app.sources_page()+app.news_page({'range':['all']}))
        self.queue.last.clear()
        self.assertEqual(self.queue.request('ubuntu-security-notices',automatic=True),0)
        self.assertEqual(self.queue.request('ubuntu-security-notices'),1)
        with patch('news.fetch',side_effect=feed):
            self.queue.run_one()
        self.assertEqual(news_sync.public_status(self.queue.status())['tone'],'success')
        self.assertNotIn('Request timed out',app.sources_page())

    def test_multiple_failures_and_offline_preserve_cache(self):
        from urllib.error import HTTPError
        def mixed(url,*args):
            if 'ubuntu.com' in url:raise HTTPError(url,403,'secret',{},None)
            if 'bleepingcomputer' in url:raise HTTPError(url,429,'secret',{},None)
            if 'krebs' in url:raise ValueError('parser secret')
            return feed(url)
        before=self.refresh_batch(feed)
        state=self.refresh_batch(mixed)
        self.assertIn('3 sources need attention',state['label'])
        self.assertEqual(state['tone'],'warning')
        self.assertEqual(state['stored'],before['stored'])
        settings=app.sources_page()
        for reason in ('Access restricted','Rate limited','Invalid feed'):
            self.assertIn(reason,settings)
            self.assertNotIn(reason,app.sync_panel('/'))
        self.assertNotRegex(settings,'HTTP 403|HTTP 429|parser secret')
        state=self.refresh_batch(OSError('unreachable /private/db'))
        self.assertEqual(state['tone'],'offline')
        self.assertIn('Offline · Showing cached news',app.news_home())
        self.assertIn('Connection unavailable',app.sources_page())
        self.assertEqual(state['stored'],before['stored'])
        self.assertIn('Security bulletin',app.news_page({'range':['all']}))
        self.assertEqual(self.refresh_batch(feed)['tone'],'success')

    def test_diagnostics_and_error_page(self):
        import diagnostics,os
        with patch.dict(os.environ,{'CYBER_HUB_DIAGNOSTICS':'0'}),patch('builtins.print') as log:
            diagnostics.record('Check',TimeoutError('private'))
            log.assert_not_called()
        with patch.dict(os.environ,{'CYBER_HUB_DIAGNOSTICS':'1'}),patch('builtins.print') as log:
            diagnostics.record('Check',TimeoutError('private'))
            self.assertNotIn('private',str(log.call_args))
            self.assertIn('TimeoutError',str(log.call_args))
        sock=Mock()
        sock.makefile.return_value=BytesIO(f'GET /missing?key=private HTTP/1.0\r\nHost: {app.address}\r\n\r\n'.encode())
        app.Handler(sock,('127.0.0.1',1),None)
        page=sock.sendall.call_args_list[-1].args[0].decode()
        self.assertIn('This page or item is unavailable',page)
        self.assertNotRegex(page,'key=private|Error code:|Error response|HTTP 404')


    def test_upgrade_preserves_explicit_choices(self):
        expected=len(source_registry.FEEDS)
        self.assertEqual(self.queue.status()['enabled'],expected)
        with storage.connect() as db:
            db.execute("UPDATE news_sources SET url='', enabled=0,error='Official feed/API endpoint requires validation.'")
            db.execute("UPDATE news_sources SET url='https://example.org/feed' WHERE id='securityweek'")
            db.execute("ALTER TABLE news_sources DROP COLUMN user_enabled")
        storage.save('CVE-2025-1000','keep')
        storage.init()
        self.assertEqual(self.queue.status()['enabled'],expected-1)
        self.post('toggle',id='bleepingcomputer',enabled='0')
        with storage.connect() as db:
            db.execute("UPDATE news_sources SET enabled=0 WHERE id='krebs-on-security'")
        self.post('enable-all')
        storage.init()
        self.assertEqual(self.queue.status()['enabled'],expected-2)
        self.assertEqual(storage.saved(),[('CVE-2025-1000','keep')])
        self.assertNotIn('bleepingcomputer',self.queue.pending)
        self.assertNotIn('securityweek',self.queue.pending)
        self.assertIn('krebs-on-security',self.queue.pending)
        self.assertIn('Enable all supported feeds',app.render('/settings/sources'))

    def test_startup_queue_isolation_retries_and_home(self):
        def mixed(url,*args):
            if 'bleepingcomputer' in url:
                raise OSError('network offline')
            return feed(url)
        with patch('news.fetch',side_effect=mixed) as http:
            expected=self.queue.request(automatic=True,startup=True)
            self.assertTrue(self.queue.status()['active'])
            self.assertEqual(self.queue.request(),0)
            self.queue.run_one()
            self.assertEqual(self.queue.status()['done'],1)
            while self.queue.run_one():pass
            self.assertEqual(http.call_count,expected)
        status=self.queue.status()
        self.assertFalse(status['active'])
        self.assertEqual(status['inserted'],expected-1)
        self.assertEqual(status['stored'],expected-1)
        self.assertEqual(status['errors']['BleepingComputer'],'connection')
        self.assertIn('Security bulletin from krebsonsecurity.com',app.news_page({'range':['all']}))
        self.assertEqual(len(news.list_articles('krebs')),1)
        storage.init()
        self.assertEqual(news_sync.FeedSync().request(automatic=True,startup=True),0)
        self.assertEqual(news_sync.settings(),(30,365))
        self.assertEqual(news_sync.FeedSync().request(automatic=True),expected-1)
        with patch('news.fetch',return_value={'status':304}) as http:
            self.assertEqual(news.sync_one('krebs-on-security')['status'],'not_modified')
            self.assertEqual(http.call_args.args[1],'test')
        self.post('settings',minutes=15,days=90)
        self.assertEqual(news_sync.settings(),(15,90))

    def test_disabled_test_does_not_store_or_subscribe(self):
        self.post('toggle',id='bleepingcomputer',enabled='0')
        self.post('test',id='bleepingcomputer')
        with patch('news.fetch',side_effect=feed):
            self.queue.run_one()
        self.assertIn('Test successful',app.sources_page())
        self.assertEqual(news.list_articles(),[])
        self.assertFalse(next(r[4] for r in news.health() if r[0]=='bleepingcomputer'))
        self.post('refresh-all')
        self.assertNotIn('bleepingcomputer',self.queue.pending)

    def test_offline_home_and_guid_update(self):
        item=dict(title='Archived story',guid='1',url='https://example.org/a',published=1)
        news.store_items('bleepingcomputer',[item])
        news.mark(1,bookmark=True)
        news.store_items('bleepingcomputer',[dict(item,url='https://example.org/b')])
        self.assertIn('Archived story',app.news_page({'range':['all']}))
        self.assertEqual(len(news.list_articles(bookmarked=True)),1)
        with storage.connect() as db:
            db.execute("INSERT INTO news_fts(news_fts,rank) VALUES('integrity-check',1)")

    def test_checked_address_and_redirect(self):
        response=Mock()
        response.makefile.return_value=BytesIO(b'HTTP/1.1 302 Found\r\nLocation: http://internal.example/feed\r\n\r\n')
        def dns(host,*a,**kw):
            return [(None,None,None,None,('10.1.1.1' if host=='internal.example' else '8.8.8.8',0))]
        with patch('news.socket.create_connection',return_value=response) as dial:
            with self.assertRaisesRegex(ValueError,'public addresses'):
                news.fetch('http://public.example/feed',resolver=dns)
            self.assertEqual(dial.call_count,1)
            self.assertEqual(dial.call_args.args[0],('8.8.8.8',80))
        with self.assertRaises(ValueError):
            news.parse_feed('<!DOCTYPE rss><rss/>'.encode('utf-16'),'https://example.org/feed')

    def test_verifier(self):
        with patch('news.fetch',side_effect=feed),patch('builtins.print'):
            self.assertEqual(verify_news.verify(),0)


    def test_correlation_survives_record_arrival_and_replacement(self):
        import index_db
        ident='CVE-2026-1234'
        item=dict(title='Linux update '+ident,url='https://example.org/advisory')
        news.store_items('ubuntu-security-notices',[item])
        self.assertFalse(news.related_news(ident))
        self.assertIn(ident,app.news_page({'range':['all']}))
        for date in ['2026-10-01','2026-11-01']:
            with storage.connect() as db:
                index_db.store(db,(ident,date,date,8.1,'Test advisory',{('vendor','widget')},1,'NVD'))
            self.assertEqual(len(news.related_news(ident)),1)
            self.assertIn('CVSS 8.1',app.news_page({'range':['all']}))
        news.store_items('ubuntu-security-notices',[dict(item,title='Correction')])
        self.assertFalse(news.related_news(ident))

    def test_local_search_and_pagination(self):
        storage.save('CVE-2026-1000','Palo Alto <script>local</script>')
        news.store_items('ubuntu-security-notices',[
            dict(title=f'Palo Alto advisory {i}',url=f'https://example.org/{i}',published=time.time())
            for i in range(34)])
        page=app.render('/search?q=Palo+Alto')
        self.assertIn('Vendor advisories · 34',page)
        self.assertNotIn('&lt;script&gt;local',page)
        self.assertIn('<mark>Palo Alto</mark>',page)
        self.assertNotIn('local&lt;/script&gt;',app.render('/search?q=Palo+Alto&type=news'))
        page=app.news_page({'category':['Vendor Updates'],'sort':['oldest'],'q':['Palo Alto']})
        self.assertIn('category=Vendor+Updates&amp;sort=oldest&amp;q=Palo+Alto&amp;page=2',page)
        self.assertEqual(page.count('data-news-id="'),30)
        self.assertEqual(app.news_page({'page':['2']}).count('data-news-id="'),4)

    def test_real_transport_lock_and_briefing_cache(self):
        import ai_service,ollama_cve
        self.enterContext(patch('article_reader.retrieve',return_value=('RSS excerpt only','')))
        news.store_items('bleepingcomputer',[dict(title='Briefing story',excerpt='Evidence',url='https://example.org/a',published=time.time())])
        status={'selected':'local','connected':True}
        with patch.object(ai_service,'model_status',return_value=status),patch.object(ollama_cve,'verify_model'), \
             patch.object(ollama_cve.http.client,'HTTPConnection') as connection:
            response=connection.return_value.getresponse.return_value
            response.status=200
            response.readline.side_effect=[b'{"message":{"content":"Evidence"},"done":true}',
                                           b'{"message":{"content":"Report [1]"},"done":true}']
            self.assertEqual(ai_service.news_analysis(1),'Evidence')
            self.assertEqual(app.generate_briefing(),'Report [1]')
            self.assertEqual(app.generate_briefing(),'Report [1]')
            self.assertEqual(connection.call_count,2)
            self.assertEqual(len(app.briefing_history()),1)

    def test_custom_removal_preserves_read_and_bookmarked_articles(self):
        sid=news.add_custom_source('Custom','https://example.org/feed')
        news.store_items(sid,[dict(title='Original',url='https://example.org/a',published=1)])
        news.mark(1,read=True,bookmark=True)
        news.remove_custom(sid)
        self.assertEqual(len(news.list_articles(bookmarked=True)),1)
        self.assertEqual(news.sync_one(sid)['status'],'disabled')
        self.assertEqual(news.retain(1,now=time.time()+86400*2),0)
