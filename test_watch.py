import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import storage as s
import index_db as idx
import sync_nvd as sync


class Watch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(s,'DB',Path(tmp.name)/'watch.db'))
        self.enterContext(patch('cve_watch.reports',{}))
        s.init()

    def test_restart(self):
        s.save('a','note')
        s.put('kev',{'a':1})
        s.init()
        self.assertEqual(s.saved(), [('a','note')])
        self.assertEqual(s.cached('kev')[1],{'a':1})
        s.save('a',None)
        self.assertFalse(s.saved())

    def test_pages(self):
        s.publish('x',[(str(i),'',i or None,'',False) for i in range(26)])
        self.assertEqual(s.results('x','high',1)[3][0][2],25)
        self.assertIsNone(s.results('x','low',2)[3][0][2])

    def test_fallback(self):
        import cve_watch as w
        record={'cveID':'CVE-2020-1234','dateAdded':'2024-01-01','vulnerabilityName':'demo'}
        with patch.object(w,'read',side_effect=[TimeoutError(),{'vulnerabilities':[record]}]):
            self.assertTrue(w.catalog())
        with s.connect() as db:
            db.execute("UPDATE cache SET stamp=1")
        with patch.object(w,'last_failure',0), patch.object(w,'read',return_value={}):
            self.assertTrue(w.catalog())
            self.assertIn('Stale',w.feed())

    def test_cached_search(self):
        import cve_watch as w
        with s.connect() as db:
            idx.store(db,('CVE-2020-1234','2020-01-01',None,None,'demo',set(),None,'summary'))
        with patch.object(w,'Thread') as worker:
            self.assertIn('CVE-2020-1234',w.browse('Demo',{}))
            worker.assert_not_called()

    def test_dashboard(self):
        import cve_watch as w
        self.assertIn('Database status',w.render('/'))
        self.assertIn('Alias matches',w.render('/?id=Log4Shell'))
        s.save('CVE-2020-1234','</textarea><script>')
        self.assertIn('&lt;script&gt;',w.render('/saved'))
        with patch.object(w,'read',side_effect=TimeoutError()),patch.object(w,'last_failure',0):
            from concurrent.futures import wait
            w.lookup('CVE-2020-1234')
            wait(w.reports['CVE-2020-1234'][1][1].values(),timeout=3)
            html=w.render('/?id=CVE-2020-1234')
            self.assertIn('timed out',html)
            self.assertIn('&lt;/textarea&gt;',html)

    def test_http(self):
        import cve_watch as w
        from io import BytesIO
        from unittest.mock import Mock
        def request(origin):
            body=b'id=CVE-2020-1234&note=demo'
            sock=Mock()
            sock.makefile.return_value=BytesIO((f'POST /saved HTTP/1.0\r\nHost: {w.address}\r\nOrigin: http://{origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n').encode()+body)
            w.Handler(sock,('127.0.0.1',1),Mock())
            return sock.sendall.call_args_list[0].args[0]
        self.assertIn(b'403',request('example.com'))
        self.assertFalse(s.saved())
        self.assertIn(b'303',request(w.address))
        self.assertEqual(s.saved()[0][1],'demo')

    def test_mcp(self):
        import subprocess, os, sys, json
        s.save('CVE-2020-1234','demo')
        requests=[dict(jsonrpc='2.0',id=i,method=m,params=p) for i,(m,p) in enumerate([
            ('initialize',{}),('tools/list',{}),('tools/call',dict(name='saved_cves')),
            ('tools/call',dict(name='cached_search',arguments=dict(query='demo'))),
            ('tools/call',dict(name='delete'))])]
        result=subprocess.run([sys.executable,'watch_mcp.py'],check=True,text=True,
            env=dict(os.environ,CVE_WATCH_DB=str(s.DB)),capture_output=True,
            input=''.join(json.dumps(r)+'\n' for r in requests),timeout=5)
        replies=list(map(json.loads,result.stdout.splitlines()))
        self.assertEqual(len(replies[1]['result']['tools']),2)
        self.assertIn('demo',str(replies[2]['result']))
        self.assertIn('false',str(replies[3]['result']))
        self.assertEqual(replies[4]['error']['code'],-32602)

    def test_local_products(self):
        s.put('kev',{'CVE-2020-1234':dict(vendorProject='Example Inc',product='Widget',dateAdded='2020-01-01')})
        self.assertEqual(s.products('exampleinc'),s.products('WIDGET'))
        self.assertEqual(len(s.products('widget')),1)

    def test_incomplete_refresh(self):
        import cve_watch as w
        with s.connect() as db:
            idx.store(db,('CVE-2020-1234','2020-01-01',None,None,'demo',set(),None,'summary'))
        delay=sync.step(lambda url:dict(startIndex=0,totalResults=2,vulnerabilities=[]))
        self.assertGreater(delay,0)
        with s.connect() as db:
            self.assertEqual(sync.state(db)['offset'],0)
        self.assertEqual(idx.search('demo')[0],1)

    def test_report_navigation(self):
        import cve_watch as w
        import re
        data={'CISA':{'requiredAction':'Apply updates'},'FIRST':None,
              'CVE.org':{'affected':[dict(vendor='Example',product='Widget',versions=[
                  dict(status='affected',version='1',lessThan='2')])],
                  'references':[dict(tags=['patch'],url='https://vendor.example/fix')]},
              'NVD':{'references':[dict(tags=['Exploit','Patch'],url='https://untrusted.example/code')]}}
        with patch.object(w,'lookup',return_value=(data,['NVD · stale cache'],[])):
            html=w.render('/?id=CVE-2020-1234')
        for target in re.findall('href="#([^"]+)"',html):
            self.assertEqual(html.count(f'id="{target}"'),1)
        self.assertIn('1 to before 2',html)
        self.assertLess(html.index('Apply updates'),html.index('Personal research notebook'))
        self.assertIn('older cached data',html)
        self.assertIn('1 reference tagged as an exploit',html)
        self.assertIn('https://vendor.example/fix',html)
        self.assertIn('untrusted.example',html)

    def test_poc_missing(self):
        import cve_watch as w
        html=w.poc_status('CVE-2020-1234',{},dict(references=[]),'Unknown')
        self.assertIn('Reference data unavailable',html)
        self.assertIn('No exploit tags found',html)

    def test_reference_snapshot(self):
        import cve_watch as w
        import os, json
        path=s.DB.parent/'metadata.json'
        self.enterContext(patch.dict(os.environ,CVE_WATCH_METADATA=str(path)))
        c='CVE-2020-1234'
        s.sync_references()
        self.assertIn('No local metadata',w.metadata_panel(c))
        path.write_text(json.dumps({'example':{'references':[c,c,'https://ignored.example']}}))
        os.utime(path,(1,1))
        s.sync_references()
        self.assertIn('CVE cited',w.poc_status(c,{}, {},'Unknown'))
        self.assertIn('30 days old',w.metadata_panel(c))
        with s.connect() as db:
            self.assertEqual(db.execute('SELECT * FROM ms_refs').fetchall(),[(c,)])
        with patch.object(s.json,'load',side_effect=AssertionError):
            s.sync_references()
        path.write_text('{')
        s.sync_references()
        self.assertIn('Refresh failed',w.metadata_panel(c))
        self.assertIn('CVE cited',w.metadata_panel(c))
        path.write_text(json.dumps({'second':{'references':['CVE-2026-9999']}}))
        s.sync_references()
        self.assertIn('No matching citation',w.metadata_panel(c))

    def test_progressive_report(self):
        import cve_watch as w
        from threading import Event
        from concurrent.futures import wait
        c='CVE-2024-1234'
        s.publish('demo',[(c,'',9.8,'Search description',False)])
        blocked=Event()
        def slow(ident,name,url):
            if name=='NVD':
                blocked.wait(3)
                return {'descriptions':[dict(lang='en',value='Full description')]},''
            return None,''
        with patch.object(w,'fetch_source',side_effect=slow) as provider:
            try:
                html=w.render('/?id='+c)
                self.assertIn('9.8 / 10',html)
                self.assertIn('Search description',html)
                self.assertIn('data-loading',html)
                self.assertNotIn('<textarea',w.render('/report?id='+c))
            finally:
                blocked.set()
                wait(w.reports[c][1][1].values(),timeout=4)
            html=w.render('/report?id='+c)
            self.assertIn('Full description',html)
            self.assertNotIn('data-loading',html)
            self.assertEqual(provider.call_count,9)

    def test_search_badges(self):
        import cve_watch as w
        for score,level in [(9.8,'Critical'),(7,'High'),(4,'Medium'),(3.9,'Low'),(0,'None')]:
            self.assertIn(f'CVSS {score:.1f} · {level}',w.badge(score))
        self.assertIn('Unscored',w.badge(None))
        with s.connect() as db:
            idx.store(db,('CVE-2024-1234','2024-01-01',None,9.8,'demo',set(),None,'summary'))
        self.assertIn('CVSS 9.8 · Critical',w.browse('demo',{}))

    def record(self, number=1, year=2026, score=9.8):
        return dict(id=f'CVE-{year}-{number:05}',published=f'{year}-01-01T00:00:00.000',
                    lastModified='2026-11-01T00:00:00.000',
                    descriptions=[dict(lang='en',value='System update')],
                    configurations=[dict(nodes=[dict(cpeMatch=[
                        dict(vulnerable=True,criteria='cpe:2.3:o:microsoft:windows_11:*'),
                        dict(vulnerable=True,criteria='cpe:2.3:a:other:application:*')])])],
                    references=[dict(tags=['Patch'])],
                    metrics={'cvssMetricV31':[dict(cvssData={'baseScore':score})]})

    def test_filters_and_index(self):
        import cve_watch as w
        r=self.record()
        s.save(r['id'],'preserved')
        s.put('kev',{r['id']:dict(vendorProject='Microsoft',product='Windows')})
        s.put(r['id']+'/NVD',r)
        with s.connect() as db:
            db.execute("DELETE FROM cache WHERE key!='kev'")
        s.init()
        self.assertEqual(s.saved(),[(r['id'],'preserved')])
        opts=dict(vendor='Microsoft',product='Windows 11',year='2026',severity='Critical',kev='Yes',patch='Yes')
        self.assertEqual(idx.search('Windows',**opts)[0],1)
        for field,value in dict(vendor='Other',product='application',year='2013',
                                severity='High',kev='No',patch='No').items():
            self.assertEqual(idx.search('Windows',**{**opts,field:value})[0],0,field)
        self.assertIn('Database status',w.render('/status'))
        with patch.object(w,'read',side_effect=AssertionError):
            self.assertIn('CVSS 9.8',w.render('/?id=Windows&patch=Yes'))
            self.assertIn('CVSS 9.8',w.render('/?vendor=microsoft'))
        self.assertEqual(idx.search('" OR * !')[0],0)

    def test_global_order(self):
        with s.connect() as db:
            for i in range(60):
                idx.store(db,idx.extract(self.record(i,2013 if i<30 else 2026,i%11)))
            idx.store(db,('CVE-2014-9999',None,None,None,'Windows',set(),None,'KEV'))
        for order in idx.ORDERS:
            rows=[row for page in (1,2,3) for row in idx.search('Windows',order,page)[2]]
            self.assertEqual(len(set(r[0] for r in rows)),61)
            self.assertIsNone(rows[-1][1])
            if order in ('new','old'):
                self.assertTrue(rows[0][1].startswith('2026' if order=='new' else '2013'))
            else:
                self.assertEqual(rows[0][2],10 if order=='high' else 0)

    def test_resume_then_delta(self):
        from urllib.parse import urlsplit,parse_qs
        now=1798502400000
        calls=[]
        def send(row,offset=0,total=1):
            def fetch(url):
                calls.append(parse_qs(urlsplit(url).query))
                return dict(startIndex=offset,totalResults=total,vulnerabilities=[dict(cve=row)])
            return fetch
        with patch.object(sync,'FLOOR',now-2*sync.DAY+1):
            self.assertEqual(sync.step(send(self.record(),total=2),now),0)
            s.init()
            self.assertEqual(sync.step(send(self.record(2),1,2),now),0)
        self.assertEqual(calls[0]['pubEndDate'],[sync.iso(now)])
        self.assertEqual(calls[1]['startIndex'],['1'])
        self.assertGreater(sync.step(lambda _:self.fail(),now),0)
        row=self.record()
        row.update(lastModified='2026-12-29T01:00:00.000',configurations=[],
                   descriptions=[dict(lang='en',value='Palo Alto Networks')])
        sync.step(send(row),now+sync.INTERVAL)
        self.assertIn('lastModStartDate',calls[-1])
        self.assertEqual(idx.search('Windows')[0],1)
        for alias in ('Palo Alto','PaloAlto','PANW'):
            self.assertEqual(idx.search(alias)[0],1)
        row.update(vulnStatus='Rejected',lastModified='2026-12-29T02:00:00.000')
        sync.step(send(row),now+2*sync.INTERVAL)
        self.assertEqual(idx.search('PANW')[0],0)
        with s.connect() as db:
            idx.store(db,idx.extract(self.record()))
            db.execute("INSERT INTO documents(documents,rank) VALUES('integrity-check',1)")
        self.assertEqual(idx.search('Windows')[0],1)

    def test_backfill_retry(self):
        from urllib.error import HTTPError
        now=1798502400000
        def fail(url):
            raise HTTPError(url,429,'Busy',{'Retry-After':'240'},None)
        self.assertEqual(sync.step(fail,now),240)
        with s.connect() as db:
            first=sync.state(db)
        self.assertEqual(sync.step(lambda _:self.fail(),now+1000),239)
        sync.step(lambda _:dict(startIndex=0,totalResults=0,vulnerabilities=[]),now+240000)
        with s.connect() as db:
            second=sync.state(db)
        self.assertEqual(second['end'],first['start']-1)
        self.assertFalse(second['error'])

    def test_reader_during_page_commit(self):
        from concurrent.futures import ThreadPoolExecutor
        with s.connect() as db:
            idx.store(db,idx.extract(self.record(1,2013)))
        with s.connect() as db, ThreadPoolExecutor(1) as pool:
            db.execute('BEGIN IMMEDIATE')
            idx.store(db,idx.extract(self.record(2,2026)))
            self.assertEqual(pool.submit(idx.search,'Windows').result(timeout=1)[0],1)
        self.assertEqual(idx.search('Windows')[2][0][1][:4],'2026')

    def test_migration(self):
        s.save('CVE-2020-1111','private note')
        s.publish('old',[('CVE-2020-1111','2020-02-01',8,'Windows example',True)])
        with s.connect() as db:
            db.execute("DELETE FROM sync_meta WHERE key='seeded'")
        s.init()
        s.init()
        with s.connect() as db:
            db.execute('DELETE FROM hits')
        self.assertEqual(idx.search('Windows')[0],1)
        self.assertEqual(s.saved(),[('CVE-2020-1111','private note')])

    def test_search_links(self):
        import cve_watch as w
        with s.connect() as db:
            for i in range(26):
                idx.store(db,idx.extract(self.record(i)))
        html=w.render('/?id=Windows&vendor=Microsoft&year=2026&patch=Yes&sort=high')
        self.assertIn('Page 1 of 2',html)
        self.assertIn('sort=high&amp;p=2&amp;vendor=Microsoft',html)
        self.assertIn('patch=Yes',html)
        self.assertIn('Page 2 of 2',w.render('/?id=Windows&p=2'))

    def test_sidebar_and_help(self):
        import cve_watch as w
        import re, ui
        for path,active in [('/','Dashboard'),('/library','Library'),('/saved','Saved'),('/?id=Windows','Dashboard')]:
            html=w.render(path)
            sidebar=html.split('<aside')[1].split('</aside>')[0]
            self.assertEqual(sidebar.count('aria-current="page"'),1)
            self.assertIn(f'aria-label="{active}" aria-current="page"',sidebar)
            self.assertEqual(re.findall('href="([^"]+)"',sidebar),['/','/library','/saved','/ai-settings'])
            self.assertNotIn('<header>',html)
            self.assertIn('LOCAL',sidebar)
        with patch.object(w,'lookup',return_value=({'NVD':self.record()},[],[])):
            html=w.render('/?id=CVE-2026-00001')
        self.assertEqual(set(re.findall('data-help="([^"]+)"',html.replace('&amp;','&'))),set(ui.HELP))
        self.assertIn('windows_11',html)
        self.assertIn('data-help="MITRE ATT&amp;CK"',w.render('/library'))

    def test_collapsed_filters(self):
        import cve_watch as w
        html=w.render('/?sort=old')
        self.assertIn('Filters · 0 active',html)
        self.assertIn('value="old" selected',html)
        html=w.render('/?id=Windows&patch=Yes&year=2025')
        self.assertIn('class="filters-panel" open',html)
        self.assertIn('Filters · 2 active',html)
        for name in w.filters:
            self.assertIn(f'name="{name}"',html)

    def test_poc_links_are_read_only(self):
        import cve_watch as w
        c='CVE-2026-1234'
        refs=[{'tags':['Exploit'],'url':'https://example.org/poc?x=1&y=2'},
              {'tags':['Exploit'],'url':'javascript:alert(1)'},
              {'tags':['Exploit'],'url':'https://127.0.0.1/test'},
              {'tags':['Exploit'],'url':'https://example.org/poc?x=1&y=2'},
              {'tags':['Patch'],'url':'https://example.org/patch'}]
        html=w.poc_status(c,{'references':refs},{'references':[refs[0]]},'Unknown')
        self.assertEqual(html.count('href="https://example.org/poc?x=1&amp;y=2"'),1)
        self.assertIn('rel="noopener noreferrer"',html)
        self.assertIn('Tagged by NVD, CVE.org',html)
        self.assertNotIn('javascript:',html)
        self.assertNotIn('127.0.0.1/test',html)
        self.assertNotIn('example.org/patch',html)
        self.assertNotIn('<iframe',html)
        self.assertNotIn('<script',html)

    def test_technical_analysis_escaping(self):
        import technical
        n={'weaknesses':[{'description':[{'value':'CWE-89'}]}],
           'descriptions':[{'lang':'en','value':'<img src=x onerror=alert(1)>'}]}
        html=technical.analysis('CVE-2026-1234',n,{})
        self.assertIn('id="technical"',html)
        self.assertIn('class="technical-grid"',html)
        self.assertIn('CWE-89',str(n))
        self.assertNotIn('record = input_value',html)
        self.assertNotIn('class="line-no"',html)
        self.assertIn('Vendor security change',html)
        import cve_watch as w
        report=w.report('CVE-2026-1234',{'NVD':n})
        self.assertIn('&lt;img',report)
        self.assertNotIn('<img',report)
        self.assertNotIn('onclick=',html)
        with patch.dict('os.environ',{'CVE_WATCH_OLLAMA_MODEL':'test-model'}):
            self.assertIn('Generate AI Analysis',technical.analysis('CVE-2026-1234',n,{}))

    def test_eternalblue_mechanism(self):
        import cve_watch as w
        html=w.poc_status('CVE-2017-0144',{}, {},'Unknown')
        self.assertIn('How this vulnerability works',html)
        self.assertIn('SMBv1',html)
        self.assertIn('MS17-010',html)
        self.assertNotIn('<script',html)
        self.assertEqual(w.mechanism('CVE-2024-1234'),'')

    def test_research_notebook_and_export(self):
        import research_export, cve_watch as w
        c='CVE-2026-1234'
        s.save(c,'# Finding\n<do not render>',tags='windows, triage',progress='Researching',remediation='Planned')
        s.init()
        self.assertEqual(s.notebook(c),('# Finding\n<do not render>','windows, triage','Researching','Planned'))
        html=w.notebook(c)
        self.assertIn('&lt;do not render&gt;',html)
        self.assertIn('Export PDF',html)
        md=research_export.markdown(c)
        self.assertIn('# Finding',md)
        self.assertIn('windows, triage',md)
        pdf=research_export.pdf(md)
        self.assertTrue(pdf.startswith(b'%PDF-1.4'))
        self.assertIn(b'%%EOF',pdf)
        self.assertNotIn(b'/JavaScript',pdf)

    def test_workspace_uses_source_data(self):
        import workspace
        n={'metrics':{'cvssMetricV31':[{'cvssData':{'version':'3.1','baseScore':8.1,'vectorString':'CVSS:3.1/AV:N'}}]},
           'published':'2026-01-01','lastModified':'2026-02-01',
           'weaknesses':[{'description':[{'value':'CWE-79'}]}]}
        a={'descriptions':[{'lang':'en','value':'<script>untrusted</script>'}],
           'affected':[{'vendor':'Example','product':'Widget','versions':[{'version':'1.0','status':'affected'}]}]}
        html=workspace.overview(n,a)+workspace.products(a,n,[],{})+workspace.detection(n,{})+workspace.patch(n,a,{})
        self.assertIn('CVSS:3.1/AV:N',html)
        self.assertIn('Example · Widget',html)
        self.assertIn('&lt;script&gt;',html)
        self.assertNotIn('<script>untrusted',html)
        self.assertIn('No verified rule',html)

    def test_export_http_and_existing_notes(self):
        import cve_watch as w
        from io import BytesIO
        from unittest.mock import Mock
        s.save('CVE-2026-1234','# Private\nline two',tags='triage',progress='Reviewed',remediation='Verified')
        for kind,expected in [('md',b'# Private'),('pdf',b'%PDF-1.4')]:
            sock=Mock()
            sock.makefile.return_value=BytesIO((f'GET /export?id=CVE-2026-1234&format={kind} HTTP/1.0\r\nHost: {w.address}\r\n\r\n').encode())
            w.Handler(sock,('127.0.0.1',1),Mock())
            response=b''.join(args.args[0] for args in sock.sendall.call_args_list)
            self.assertIn(b'200 OK',response)
            self.assertIn(expected,response)
        self.assertEqual(s.notebook('CVE-2026-1234')[1:3],('triage','Reviewed'))

    def test_cve_specific_technical_analysis(self):
        import technical
        for cve,component,language in [
            ('CVE-2014-0160','heartbeat processing','C'),
            ('CVE-2021-44228','Log4j Core','Java'),
            ('CVE-2017-0144','SMBv1','Implementation language not stated')]:
            html=technical.analysis(cve,{}, {})
            self.assertIn(component,html)
            self.assertIn(language,html)
            self.assertIn('Vendor security change',html)
            self.assertNotIn('record = input_value',html)
        heart=technical.analysis('CVE-2014-0160',{}, {})
        self.assertIn('s-&gt;s3-&gt;rrec.length',heart)
        self.assertIn('openssl/openssl/commit/731f431',heart)
        self.assertIn('class="line-no"',heart)
        unknown=technical.analysis('CVE-2026-1234',{}, {})
        self.assertIn('No verified vendor source diff',unknown)
        self.assertNotIn('code-view',unknown)

    def test_ai_model_preference_and_offline(self):
        import ai_service, ollama_cve
        self.assertEqual(ollama_cve.choose(['qwen2.5:7b','qwen2.5-coder:7b']), 'qwen2.5-coder:7b')
        self.assertEqual(ollama_cve.choose(['cloud:latest']), '')
        with patch.object(ollama_cve,'models',side_effect=RuntimeError('offline')):
            self.assertFalse(ai_service.model_status()['connected'])
        with patch.object(ollama_cve,'models',return_value=['qwen2.5-coder:7b']),patch.object(ollama_cve,'_request',return_value={}):
            ai_service.update_settings('qwen2.5-coder:7b','0')
            self.assertEqual(ai_service.model_status()['selected'],'qwen2.5-coder:7b')
        self.assertEqual(ai_service.settings(),('qwen2.5-coder:7b','0'))

    def test_ai_cache_invalidation_and_private_notes(self):
        import ai_service, ai_ui
        c='CVE-2026-1234'
        s.save(c,'SECRET NOTE',tags='private')
        s.put(c+'/NVD',{'id':c,'descriptions':[{'lang':'en','value':'First public record'}]})
        digest,context=ai_service.context(c)
        self.assertNotIn('SECRET NOTE',context)
        ai_service.put(c,'qwen2.5-coder:7b',digest,'Local analysis')
        self.assertEqual(ai_service.cached(c,'qwen2.5-coder:7b',digest),'Local analysis')
        s.put(c+'/NVD',{'id':c,'descriptions':[{'lang':'en','value':'Updated public record'}]})
        changed,_=ai_service.context(c)
        self.assertNotEqual(changed,digest)
        self.assertIsNone(ai_service.cached(c,'qwen2.5-coder:7b',changed))
        ai_service.append(c,'user','What changed?')
        ai_service.append(c,'assistant','New record')
        self.assertEqual(len(ai_service.history(c)),2)
        ai_service.clear_history(c)
        self.assertEqual(ai_service.history(c),[])
        ai_service.clear_cache()
        self.assertIsNone(ai_service.cached(c,'qwen2.5-coder:7b',digest))
        self.assertNotIn('<script>',ai_ui.markdown('# Heading\n<script>alert(1)</script>'))

    def test_ollama_stream_and_duplicate_guard(self):
        import ollama_cve, io
        class Response:
            status=200
            def __init__(self):self.stream=io.BytesIO(b'{"message":{"content":"CVE-"}}\n{"message":{"content":"specific"},"done":true}\n')
            def readline(self):return self.stream.readline()
        class Connection:
            def __init__(self,*args,**kwargs):pass
            def request(self,*args,**kwargs):pass
            def getresponse(self):return Response()
            def close(self):pass
        with patch.object(ollama_cve.http.client,'HTTPConnection',Connection):
            chunks=[]
            self.assertEqual(ollama_cve.stream_chat('qwen2.5-coder:7b',[],on_chunk=chunks.append),'CVE-specific')
            self.assertEqual(chunks,['CVE-','specific'])
            self.assertTrue(ollama_cve._lock.acquire(False))
            try:
                with self.assertRaisesRegex(RuntimeError,'already running'):
                    ollama_cve.stream_chat('qwen2.5-coder:7b',[])
            finally:
                ollama_cve._lock.release()

    def test_ai_routes_stream_cache_and_history(self):
        import ai_routes,ai_service,ollama_cve,json
        from io import BytesIO
        c='CVE-2026-1234'
        s.put(c+'/NVD',{'id':c,'descriptions':[{'lang':'en','value':'Unique test flaw'}]})
        class Handler:
            def __init__(self):self.wfile=BytesIO();self.headers=[]
            def send_response(self,status):self.status=status
            def send_header(self,key,value):self.headers.append((key,value))
            def end_headers(self):pass
        h=Handler()
        status={'connected':True,'selected':'qwen2.5-coder:7b','keep_alive':'0'}
        def generate(model,messages,keep_alive,callback):
            self.assertIn('Unique test flaw',str(messages))
            self.assertEqual(keep_alive,'0')
            callback('CVE-specific')
            return 'CVE-specific **analysis**'
        with patch.object(ai_service,'model_status',return_value=status),patch.object(ollama_cve,'verify_model'),patch.object(ollama_cve,'stream_chat',side_effect=generate) as model:
            ai_routes.stream(h,c)
            self.assertEqual(h.status,200)
            events=[json.loads(line) for line in h.wfile.getvalue().splitlines()]
            self.assertEqual(events[-1]['type'],'done')
            self.assertIn('<strong>analysis</strong>',events[-1]['html'])
            h2=Handler()
            ai_routes.stream(h2,c)
            self.assertTrue(json.loads(h2.wfile.getvalue())['cached'])
            self.assertEqual(model.call_count,1)
            h3=Handler()
            ai_routes.stream(h3,c,mode='chat',question='What should I verify?')
            self.assertEqual(len(ai_service.history(c)),2)
            self.assertIn('CVE-specific',str(ai_service.history(c)))

    def test_ollama_cli_failure_keeps_settings_usable(self):
        import ollama_cve,ai_routes
        import subprocess
        with patch.object(ollama_cve.subprocess,'run',side_effect=subprocess.CalledProcessError(1,['ollama','list'])):
            self.assertIn('Ollama endpoint unavailable',ai_routes.settings_page())

    def test_offline_cached_ai_is_readable(self):
        import ai_service,ai_routes,json
        from io import BytesIO
        c='CVE-2026-1234'
        s.put(c+'/NVD',{'id':c,'descriptions':[{'lang':'en','value':'Public detail'}]})
        digest,_=ai_service.context(c)
        ai_service.put(c,'qwen2.5-coder:7b',digest,'Saved answer')
        with patch.object(ai_service,'model_status',return_value={'connected':False,'models':[],'selected':'','keep_alive':'2m'}):
            self.assertTrue(json.loads(ai_routes.source_cache(c))['cached'])
            class Handler:
                def __init__(self):self.wfile=BytesIO()
                def send_response(self,status):self.status=status
                def send_header(self,*args):pass
                def end_headers(self):pass
            h=Handler()
            ai_routes.stream(h,c)
            self.assertEqual(h.status,200)
            self.assertTrue(json.loads(h.wfile.getvalue())['cached'])

    def test_chat_always_names_selected_cve_and_uses_public_facts(self):
        import ai_service,json
        for cve,desc in [('CVE-2017-0144','SMBv1'),('CVE-2021-44228','Log4j'),('CVE-2014-0160','heartbeat')]:
            s.put(cve+'/NVD',{'id':cve,'descriptions':[{'lang':'en','value':desc}]})
            s.save(cve,'SECRET PRIVATE NOTES')
            ai_service.append(cve,'user','Earlier question')
            ai_service.append(cve,'assistant','Earlier answer')
            digest,messages=ai_service.messages(cve,'What is the root cause?')
            self.assertIn(cve,messages[0]['content'])
            self.assertIn(cve,messages[1]['content'])
            self.assertIn(desc,messages[1]['content'])
            self.assertNotIn('SECRET PRIVATE NOTES',str(messages))
            self.assertEqual(messages[-1]['content'],'What is the root cause?')
        self.assertNotEqual(ai_service.context('CVE-2017-0144')[0],ai_service.context('CVE-2021-44228')[0])

    def test_missing_cve_data_blocks_ai_answer(self):
        import ai_routes,ai_service
        c='CVE-2026-999999'
        class Handler:
            def send_error(self,status,message):self.status=status
        h=Handler()
        with patch.object(ai_service,'model_status',return_value={'connected':True,'selected':'qwen2.5-coder:7b','keep_alive':'2m'}):
            ai_routes.stream(h,c)
        self.assertEqual(h.status,409)

    def test_technical_analysis_is_visible_near_report_top(self):
        import cve_watch as w,technical,re
        n={'descriptions':[{'lang':'en','value':'A specific vulnerability'}]}
        panel=technical.analysis('CVE-2026-1234',n,{})
        self.assertIn('<section id="technical"',panel)
        self.assertNotIn('<details id="technical"',panel)
        self.assertIn('<details class="ai-chat"',panel)
        data={'NVD':n,'CVE.org':{},'FIRST':{},'CISA':{}}
        html=w.report('CVE-2026-1234',data)
        self.assertLess(html.index('id="overview"'),html.index('id="technical"'))
        self.assertLess(html.index('id="technical"'),html.index('id="fix"'))
        self.assertEqual(html.count('id="technical"'),1)

    def test_poc_and_detection_research_links(self):
        import cve_watch as w,workspace
        c='CVE-2026-1234'
        html=w.poc_status(c,{'references':[{'tags':['Exploit'],'url':'https://example.org/research'}]}, {},'Unknown')
        self.assertIn('Open reference at example.org',html)
        self.assertIn('https://pocindex.io/'+c,html)
        self.assertIn('not a verified match',html)
        detection=workspace.detection({}, {},c)
        self.assertIn('SigmaHQ/sigma/search?q='+c,detection)
        self.assertIn('Search result, not a verified rule',detection)
        self.assertIn('Suricata rule reference',detection)

    def test_multiple_poc_catalogs_are_cve_specific(self):
        import cve_watch as w
        c='CVE-2024-1234'
        html=w.poc_catalogs(c)
        self.assertIn('pocindex.io/'+c,html)
        self.assertIn('exploit-db.com/search?cve=2024-1234',html)
        for repo in ('rapid7/metasploit-framework','projectdiscovery/nuclei-templates','vulhub/vulhub'):
            self.assertIn(repo+'/search?q='+c,html)
        self.assertIn('github.com/search?q='+c,html)
        self.assertEqual(html.count('target="_blank"'),6)
        self.assertEqual(html.count('rel="noopener noreferrer"'),6)
        self.assertIn('not a verified match',html)
        self.assertNotIn('<script',html)

    def test_description_extraction_regression_2026_162294(self):
        import evidence, cve_watch as w
        c='CVE-2026-162294'
        description=('Serialize JavaScript serializes JavaScript values to a superset of JSON that includes regular expressions and functions. '
            'Prior to 7.1.5, serialize() reads the space, isJSON, unsafe, and ignoreFunction options through the prototype chain. '
            'If another vulnerability pollutes Object.prototype, attacker-selected inherited option values can be applied to calls that did not set them. '
            'A polluted space value can insert executable syntax into output that is later evaluated, while a polluted unsafe value can disable HTML escaping and permit cross-site scripting when output is embedded in a script element. '
            'This issue is fixed in version 7.1.5.')
        with s.connect() as db:
            idx.store(db,(c,'2026-12-29',None,8.1,description,set(),None,'serialize javascript'))
        facts=evidence.extract(c,{},(8.1,description))
        for field,value in [('language','JavaScript'),('product','Serialize JavaScript'),
                            ('vulnerable_versions','< 7.1.5'),('fixed_versions','7.1.5')]:
            self.assertEqual(facts[field][0]['value'],value)
            self.assertEqual(facts[field][0]['kind'],'Description')
        self.assertIn('prototype chain',facts['root_cause'][0]['value'])
        self.assertIn('Object.prototype',facts['preconditions'][0]['value'])
        self.assertIn('cross-site scripting',facts['impact'][0]['value'])
        html=w.report(c,{})
        self.assertIn('8.1 / 10 · High',html)
        self.assertIn('Fixed version</h4>',html)
        self.assertIn('7.1.5',html)
        self.assertIn('Local NVD index description · Description',html)
        self.assertNotIn('No structured fix returned',html)

    def test_extraction_multiple_vendors_and_conflicts(self):
        import evidence
        log=evidence.extract('CVE-2021-44228',{'CVE.org':{'affected':[{
            'vendor':'Apache','product':'Log4j Core','versions':[{'status':'affected','version':'2.0',
            'lessThan':'2.16.0'}]}], 'solutions':[{'value':'Upgrade Log4j Core'}],
            'descriptions':[{'lang':'en','value':'Java logging input can reach JNDI lookups and cause code execution. Fixed in version 2.16.0.'}]}})
        self.assertEqual(log['language'][0]['value'],'Java')
        self.assertEqual(log['product'][0]['kind'],'Structured record')
        self.assertEqual(log['fixed_versions'][0]['value'],'2.16.0')
        self.assertEqual(log['remediation'][0]['kind'],'Structured record')
        heart=evidence.extract('CVE-2014-0160',{'NVD':{'descriptions':[{'lang':'en','value':
            'OpenSSL 1.0.1 before 1.0.1g does not properly handle TLS Heartbeat packets, allowing sensitive information disclosure from a buffer over-read.'}]}})
        self.assertEqual(heart['vulnerable_versions'][0]['value'],'< 1.0.1g')
        self.assertIn('buffer over-read',heart['root_cause'][0]['value'])
        conflict=evidence.extract('CVE-2026-0001',{'CVE.org':{'affected':[{'vendor':'Vendor','product':'Widget',
            'versions':[{'status':'unaffected','version':'3.0'}]}],
            'descriptions':[{'lang':'en','value':'Widget is fixed in version 2.9.'}]}})
        self.assertEqual([r['value'] for r in conflict['fixed_versions']],['3.0','2.9'])
        self.assertEqual([r['kind'] for r in conflict['fixed_versions']],['Structured record','Description'])
        verified=evidence.extract('CVE-2026-0001',{'CVE.org':{'descriptions':[{'lang':'en',
            'value':'Java input causes code execution.'}]}},vendor={
            'advisory':'https://vendor.example/advisory','language':'C','root':'A bounds check was missing'})
        self.assertEqual([r['value'] for r in verified['language']],['C','Java'])
        self.assertEqual(verified['language'][0]['kind'],'Vendor advisory')

    def test_nvd_cpe_boundaries_and_source_states(self):
        import evidence, cve_watch as w
        c='CVE-2026-4321'
        nvd={'configurations':[{'nodes':[{'cpeMatch':[{'vulnerable':True,
            'criteria':'cpe:2.3:a:example:server:*:*:*:*:*:*:*:*',
            'versionStartIncluding':'4.0','versionEndExcluding':'4.3'}]}]}]}
        facts=evidence.extract(c,{'NVD':nvd})
        self.assertEqual(facts['product'][0]['value'],'example server')
        self.assertEqual(facts['vulnerable_versions'][0]['value'],'>= 4.0 and < 4.3')
        self.assertNotIn('fixed_versions',facts)  # Exclusive upper bound alone is not a confirmed fix.
        panel=w.source_panel(c,{'NVD':nvd,'GitHub':[]},(),('FIRST · HTTP 429', 'OSV · HTTP 503'))
        self.assertIn('Rate limited',panel)
        self.assertIn('Request failed or stale cache',panel)
        self.assertIn('Source response · no matching record',panel)
        self.assertIn('External search shortcuts',panel)
