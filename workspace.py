"""Source-attributed research panels. No code, rules, or exploit content is imported."""
from html import escape
from urllib.parse import urlsplit, quote


def section(ident,title,body):
    if ident == 'detection':
        body='<details open class="long-section"><summary>Show or hide detection guidance</summary>'+body+'</details>'
    return f'<article id="{ident}" class="research-section"><h3>{title}</h3>{body}</article>'


def overview(nvd,cna):
    rows=[]
    for ver in ('V40','V31','V30','V2'):
        for item in nvd.get('metrics',{}).get('cvssMetric'+ver,[])[:1]:
            cvss=item.get('cvssData',{})
            rows.append('<p><strong>CVSS '+escape(cvss.get('version',ver))+'</strong> · '+escape(str(cvss.get('baseScore','Unknown')))+
                        ' · Vector <code>'+escape(cvss.get('vectorString','Unavailable'))+'</code></p>')
            break
        if rows:break
    if not rows:rows.append('<p>CVSS vector unavailable from NVD.</p>')
    descriptions=[r.get('value','') for r in cna.get('descriptions',[]) if r.get('lang','').startswith('en')]
    text=descriptions[0] if descriptions else next((r.get('value','') for r in nvd.get('descriptions',[]) if r.get('lang','').startswith('en')),'')
    rows.append('<details><summary>Detailed technical description</summary><p>'+escape(text or 'No detailed description available.')+'</p></details>')
    weak=[v.get('value','') for item in nvd.get('weaknesses',[]) for v in item.get('description',[]) if v.get('value','').startswith('CWE-')]
    rows.append('<p><strong>CWE</strong> · '+escape(', '.join(dict.fromkeys(weak)) or 'Not classified')+'</p>')
    rows.append('<p><strong>Published</strong> · '+escape(nvd.get('published','Unknown'))+' · <strong>Modified</strong> · '+escape(nvd.get('lastModified','Unknown'))+'</p>')
    return section('research-overview','Record details · NVD and CVE.org',''.join(rows))


def products(cna,nvd,github,osv):
    rows=[]
    for item in cna.get('affected',[])[:50]:
        vendor=escape(str(item.get('vendor','Unknown')))
        product=escape(str(item.get('product','Unknown')))
        versions=[]
        for v in item.get('versions',[])[:20]:
            if v.get('status') in ('affected','unaffected'):
                versions.append(escape(str(v.get('version','Unspecified')))+' · '+escape(v['status'])+
                                (', before '+escape(str(v['lessThan'])) if v.get('lessThan') else ''))
        rows.append(f'<li><strong>{vendor} · {product}</strong><br>'+('; '.join(versions) or 'Check vendor version guidance')+'</li>')
    if rows:
        rows=['<p>Source · CVE.org affected-product records</p><ul>',''.join(rows),'</ul>']
    else:
        rows=['<p>Version details unavailable from CVE.org. Review vendor advisories and NVD CPE data.</p>']
    dependencies=[]
    for advisory in github if isinstance(github,list) else []:
        for item in advisory.get('vulnerabilities',[])[:15]:
            package=item.get('package',{})
            if package.get('name'):
                fixed=item.get('first_patched_version') or {}
                if isinstance(fixed,dict):fixed=fixed.get('identifier','Unspecified')
                dependencies.append(escape(package['name'])+' · first patch '+escape(str(fixed)))
    if dependencies:rows+=['<h4>Dependencies · GitHub advisories</h4><ul>',''.join('<li>'+d+'</li>' for d in dependencies[:30]),'</ul>']
    elif osv and isinstance(osv,dict) and osv.get('affected'):
        rows.append('<p>Package-level affected records available from OSV. Check the source links below.</p>')
    return section('affected','Affected products and dependencies',''.join(rows))


def detection(nvd,kev,cve=''):
    references=nvd.get('references',[])
    ids=[r for r in references if 'Third Party Advisory' in r.get('tags',[])]
    body='<p>Review affected assets, relevant service logs, unexpected network access, and application errors. Correlate findings with vendor guidance and incident timelines.</p>'
    body+='<p>Windows Event IDs, Sysmon events, Linux logs, Suricata or Sigma rules, Splunk SPL, and Elastic queries require product-specific evidence. No verified rule is attached to this record.</p>'
    body+='<p><strong>Indicators of compromise</strong> · No verified CVE-specific indicators are present in the loaded sources.</p>'
    body+='<p><strong>MITRE ATT&amp;CK mapping</strong> · No verified technique mapping is present in the loaded sources.</p>'
    body+='<details><summary>Investigation checklist</summary><ol><li>Confirm affected product, version, and exposure.</li><li>Find the vendor advisory and identify expected activity.</li><li>Review relevant logs for abnormal behavior around the event window.</li><li>Validate findings and document false-positive explanations.</li><li>Apply mitigation and verify the patched build.</li></ol></details>'
    if kev:body+='<p>CISA lists known exploitation. Prioritize incident review for exposed assets.</p>'
    body+=('<h4>Research detection content</h4><ul>'
           f'<li><a href="https://github.com/SigmaHQ/sigma/search?q={quote(cve or nvd.get("id", ""))}" target="_blank" rel="noopener noreferrer">Search SigmaHQ for this CVE ↗</a> · Search result, not a verified rule.</li>'
           '<li><a href="https://docs.suricata.io/en/latest/rules/intro.html" target="_blank" rel="noopener noreferrer">Suricata rule reference ↗</a> · Review network signatures and validate against local traffic.</li>'
           '</ul>')
    body+='<p>When reviewing public PoC material, look for observable protocol behavior, files, processes and destinations. Confirm each indicator against trusted telemetry before using it in a rule.</p>'
    if ids:body+='<p>NVD has additional third-party advisories. Review their scope before using any detection logic.</p>'
    return section('detection','Detection engineering · evidence and next checks',body)


def patch(nvd,cna,kev):
    refs=[]
    for source,items in [('NVD',nvd.get('references',[])),('CVE.org',cna.get('references',[]))]:
        for r in items:
            tags=set(r.get('tags',[]))
            url=r.get('url','')
            host=urlsplit(url).hostname if isinstance(url,str) and url.startswith('https://') else None
            if host and tags.intersection({'Patch','Vendor Advisory','Mitigation','patch','vendor-advisory'}):
                refs.append(f'<li><a href="{escape(url,quote=True)}" target="_blank" rel="noopener noreferrer">{escape(host)} ↗</a> · {source} · '+escape(', '.join(sorted(tags)))+'</li>')
    body='<ul>'+''.join(refs[:30])+'</ul>' if refs else '<p>No patch-tagged official reference is available in the current record.</p>'
    actions=[kev.get('requiredAction'),*[v.get('value') for v in cna.get('solutions',[])],*[v.get('value') for v in cna.get('workarounds',[])]]
    body+=''.join('<p>'+escape(a)+'</p>' for a in actions if isinstance(a,str))
    body+='<p>Verify installed build and affected configuration against the vendor advisory. Test operational impact in a maintenance window and recheck exposure afterward.</p>'
    return section('patch-review','Patch references and safe verification',body)
