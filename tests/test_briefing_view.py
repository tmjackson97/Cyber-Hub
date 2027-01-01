"""Readable, non-repeating daily intelligence presentation."""
from html.parser import HTMLParser
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import storage
import briefing_view


class TextOnly(HTMLParser):
    def __init__(self):super().__init__();self.parts=[]
    def handle_data(self,value):self.parts.append(value)


class BriefingViewTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.enterContext(patch.object(storage,'DB',Path(temp.name)/'test.sqlite3'))
        storage.init()
        with storage.connect() as db:
            db.execute("INSERT INTO products(id,vendor,product,added) VALUES('CVE-2027-12345','Halo','HaloPSA','2027-01-01')")
            db.execute("INSERT INTO records(id,published,modified,score,description,platforms,patch,source) VALUES('CVE-2027-12345','2027-01-01','2027-01-01',9.3,'HaloPSA contains an authentication bypass vulnerability.','HaloPSA',1,'NVD')")
            db.execute("INSERT INTO news_sources(id,name,url,category,enabled) VALUES('source','The Hacker News','https://example.org/feed','Security news',1)")
            db.execute("INSERT INTO news_articles(id,source_id,guid,title,url,excerpt,retrieved,fingerprint,publisher) VALUES(1,'source','story','CISA warns about HaloPSA flaw','https://example.org/story','CVE-2027-12345 is actively exploited.',100,'story','The Hacker News')")

    def test_same_cve_becomes_one_item_with_two_citations(self):
        refs=[{'publisher':'CISA KEV','title':'CVE-2027-12345','url':'https://www.cisa.gov/kev',
               'priority':1,'confidence':'Confirmed'},
              {'publisher':'The Hacker News','title':'CISA warns about HaloPSA flaw','url':'https://example.org/story',
               'priority':2,'confidence':'Source-reported'}]
        items=briefing_view.prepare(refs)
        self.assertEqual(len(items),1)
        self.assertEqual(items[0]['title'],'HaloPSA authentication bypass')
        self.assertEqual(len(items[0]['sources']),3)
        html=briefing_view.render(items)
        parsed=TextOnly();parsed.feed(html);visible=' '.join(parsed.parts)
        self.assertEqual(visible.count('CVE-2027-12345'),1)
        self.assertIn('[CISA KEV]',visible)
        self.assertIn('[The Hacker News]',visible)
        self.assertIn('[NVD]',visible)
        self.assertIn('New CISA KEV Entries',visible)
        self.assertNotIn('https://',visible)
        self.assertEqual(html.count('class="brief-item"'),1)

    def test_news_priority_is_not_repeated_in_news_section(self):
        refs=[{'publisher':'Publisher','title':'Distinct breach of Example Corp','url':'https://example.org/one','priority':2},
              {'publisher':'Publisher','title':'Other security story','url':'https://example.org/two','priority':8}]
        items=briefing_view.prepare(refs);html=briefing_view.render(items)
        parsed=TextOnly();parsed.feed(html);visible=' '.join(parsed.parts)
        self.assertEqual(visible.count('Distinct breach of Example Corp'),1)
        self.assertEqual(visible.count('Other security story'),1)

    def test_close_headlines_group_without_merging_distinct_incidents(self):
        refs=[{'publisher':'First Publisher','title':'Example Corp confirms customer data breach',
               'url':'https://example.org/one','priority':7},
              {'publisher':'Second Publisher','title':'Example Corp confirms customer data breach today',
               'url':'https://example.org/two','priority':7},
              {'publisher':'Third Publisher','title':'Example Corp releases new security advisory',
               'url':'https://example.org/three','priority':8}]
        items=briefing_view.prepare(refs)
        self.assertEqual(len(items),2)
        self.assertEqual(len(items[0]['sources']),2)
        self.assertEqual(items[1]['title'],'Example Corp releases new security advisory')

    def test_executive_summary_is_concise_prose(self):
        refs=[{'publisher':'CISA KEV','title':'CVE-2027-12345','url':'https://www.cisa.gov/kev',
               'priority':1,'confidence':'Confirmed'},
              {'publisher':'First Publisher','title':'Example Corp confirms customer data breach',
               'url':'https://example.org/one','priority':7}]
        summary=briefing_view.executive_summary(briefing_view.prepare(refs))
        self.assertLessEqual(len(summary.split()),190)
        self.assertIn('HaloPSA authentication bypass',summary)
        self.assertIn('watchlist match',summary)
        self.assertNotIn('https://',summary)
        self.assertNotIn('Confirmed ·',summary)


if __name__=='__main__':unittest.main()
