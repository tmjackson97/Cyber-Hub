"""Daily scheduling and feed defaults with isolated SQLite state."""
from datetime import date
from pathlib import Path
from unittest.mock import patch
import tempfile
import time
import unittest
import storage
import cve_watch as app
import daily_briefing


class DailyBriefingTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.enterContext(patch.object(storage,'DB',Path(temp.name)/'test.sqlite3'))
        storage.init()

    def test_feed_all_time_and_reset(self):
        html=app.news_page({})
        self.assertIn('value="all" selected',html)
        self.assertIn('value="newest" selected',html)
        self.assertIn('href="/news" class="reset-filters"',html)
        selected=app.news_page({'range':['24h'],'sort':['oldest']})
        self.assertIn('value="24h" selected',selected)
        self.assertIn('value="oldest" selected',selected)
        self.assertIn('value="all" selected',app.news_page({}))

    def test_navigation_and_category_units(self):
        from ui import NAV
        self.assertEqual([item[0] for item in NAV],['Home','News Feed','CVE Explorer','Threat Intelligence',
            'Watchlists','Reports','Settings'])
        self.assertIn('Shodan exposure monitoring',app.render('/threats'))
        self.assertIn('/settings/integrations',app.render('/threats'))
        self.assertIn('Local AI',app.render('/settings/local-ai'))
        feed=app.news_page({})
        self.assertIn('class="feed-filter-controls"',feed)
        self.assertIn('class="category-options"',feed)
        self.assertIn('class="category-check" title=',feed)
        self.assertIn('<span>Ransomware</span></label>',feed)

    def test_home_briefing_precedes_metrics_and_does_not_duplicate(self):
        day=date.today().isoformat()
        def generate(*args,**kwargs):
            time.sleep(.1)
            app.persist_briefing('daily:'+day,'local-model','one','Confirmed update [1].',
                [{'publisher':'Official','title':'Security advisory','url':'https://example.org/advisory',
                  'confidence':'Confirmed','priority':1}])
            return 'Confirmed update [1].'
        with patch.object(daily_briefing,'has_evidence',return_value=True),patch.object(app,'generate_briefing',side_effect=generate) as model:
            first=app.render('/')
            self.assertLess(first.index('id="briefing-widget"'),first.index('class="overview-metric'))
            self.assertIn('Preparing today’s intelligence briefing',first)
            app.render('/')
            for _ in range(100):
                if (daily_briefing.state() or {}).get('status')=='ready':break
                time.sleep(.01)
            later=app.render('/')
            self.assertIn('Security advisory',later)
            self.assertIn('https://example.org/advisory',later)
            self.assertEqual(model.call_count,1)

    def test_one_background_job_per_local_day_and_history(self):
        day=date.today().isoformat()
        def generate(*args,**kwargs):
            time.sleep(.12)
            app.persist_briefing('daily:'+day,'local-model','evidence','Priority [1].',
                                 [{'publisher':'Official','title':'Advisory','url':'https://example.org/advisory'}])
            return 'Priority [1].'
        with patch.object(daily_briefing,'has_evidence',return_value=True),patch.object(app,'generate_briefing',side_effect=generate) as model:
            before=time.monotonic()
            self.assertTrue(daily_briefing.request())
            self.assertLess(time.monotonic()-before,.1)
            self.assertFalse(daily_briefing.request())
            for _ in range(100):
                if (daily_briefing.state() or {}).get('status')=='ready':break
                time.sleep(.01)
            self.assertEqual(daily_briefing.state()['status'],'ready')
            self.assertFalse(daily_briefing.request())
            self.assertEqual(model.call_count,1)
            self.assertEqual(len(app.briefing_history()),1)
            self.assertIn('Priority [1].',app.render('/watchlists?view=news&kind=briefings'))

    def test_local_inference_failure_is_retryable(self):
        with patch.object(daily_briefing,'has_evidence',return_value=True),patch.object(app,'generate_briefing',side_effect=RuntimeError('Ollama is unreachable')):
            self.assertTrue(daily_briefing.request())
            for _ in range(100):
                if (daily_briefing.state() or {}).get('status')=='unavailable':break
                time.sleep(.01)
            self.assertEqual(daily_briefing.state()['status'],'unavailable')
            self.assertFalse(daily_briefing.request())
            self.assertIn('Local AI is unavailable',app.news_home())
            self.assertNotIn('Preparing today’s intelligence briefing',app.news_home())

    def test_generation_failure_and_no_data_have_distinct_states(self):
        with patch.object(daily_briefing,'has_evidence',return_value=False):
            self.assertFalse(daily_briefing.request())
            self.assertEqual(daily_briefing.state()['status'],'no_data')
            panel=app.news_home()
            self.assertIn('Refresh news sources',panel)
            self.assertNotIn('Preparing today’s intelligence briefing',panel)
            self.assertNotIn('Local AI is unavailable',panel)
        with patch.object(daily_briefing,'has_evidence',return_value=True),patch.object(app,'generate_briefing',side_effect=RuntimeError('Database save did not complete')):
            self.assertTrue(daily_briefing.request(force=True))
            for _ in range(100):
                if (daily_briefing.state() or {}).get('status')=='failed':break
                time.sleep(.01)
            self.assertEqual(daily_briefing.state()['status'],'failed')
            panel=app.news_home()
            self.assertIn('Today’s briefing could not be generated.',panel)
            self.assertIn('>Retry</button>',panel)
            self.assertNotIn('Preparing today’s intelligence briefing',panel)
            self.assertNotIn('Local AI is unavailable',panel)

    def test_modal_expansion_and_persistence_after_reload(self):
        day=date.today().isoformat()
        ident=app.persist_briefing('daily:'+day,'qwen2.5-coder:7b','source-one',
            '## Security posture\nConfirmed update [1].',
            [{'publisher':'Official','title':'Advisory','url':'https://example.org/advisory',
              'confidence':'Confirmed','priority':1}])
        with storage.connect() as db:
            db.execute("INSERT INTO daily_briefing_jobs(day,status,briefing_id,model,source_count,period) VALUES(?,'ready',?,?,1,'24h')",
                       (day,ident,'qwen2.5-coder:7b'))
        for _ in range(2):
            home=app.news_home()
            self.assertNotIn('daily-dialog',home)
            self.assertNotIn('View detailed briefing',home)
            self.assertIn('class="brief-exec"><p>',home)
            self.assertNotIn('Top Priorities',home)
            self.assertIn('https://example.org/advisory',home)
            self.assertNotIn('class="briefing-full"',home)
            self.assertNotIn('href="/library?type=briefings"',home)
            self.assertNotIn('Preparing today’s intelligence briefing',home)
        self.assertEqual(len(app.briefing_history()),1)

    def test_uncited_model_output_uses_source_derived_summary(self):
        refs=[{'publisher':'CISA KEV','title':'CVE-2027-12345','url':'https://example.org/advisory',
               'confidence':'Confirmed','priority':1}]
        with patch.object(app,'briefing_facts',return_value=('24h',['[1] CISA KEV | CVE-2027-12345'],refs)),\
             patch.object(app.ai_service,'model_status',return_value={'connected':True,'selected':'qwen2.5-coder:7b'}),\
             patch.object(app.ai_service,'settings',return_value=('qwen2.5-coder:7b','0')),\
             patch.object(app.ollama_cve,'verify_model'),\
             patch.object(app.ollama_cve,'stream_chat',return_value='Uncited answer'):
            answer=app.generate_briefing('24h',force=True,daily_day=date.today().isoformat())
        self.assertNotIn('Uncited answer',answer)
        self.assertIn('CVE-2027-12345',answer)
        self.assertIn('[CISA KEV](https://example.org/advisory)',answer)
        with storage.connect() as db:
            model=db.execute('SELECT model FROM briefings LIMIT 1').fetchone()[0]
        self.assertIn('evidence summary',model)

    def test_kev_precedes_source_reported_news_and_has_citations(self):
        from datetime import datetime
        with storage.connect() as db:
            db.execute('INSERT INTO products(id,vendor,product,added) VALUES(?,?,?,?)',
                       ('CVE-2027-12345','Example Vendor','Example Product',date.today().isoformat()))
        article=(1,'publisher','Active exploitation reported in Example Product',
                 'https://example.org/report','Researchers report active exploitation',time.time(),
                 None,None,None,None,None,None,'Example Source')
        with patch.object(app.news,'list_articles',return_value=[article]):
            _,facts,refs=app.briefing_facts('24h')
        self.assertEqual(refs[0]['publisher'],'CISA KEV')
        self.assertEqual(refs[0]['priority'],1)
        self.assertIn('[1]',facts[0])
        self.assertTrue(all(ref['url'].startswith('https://') for ref in refs))


if __name__=='__main__':unittest.main()
