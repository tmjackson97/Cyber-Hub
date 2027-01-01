"""Local, read-only Markdown and PDF research exports."""
import re
import textwrap
from datetime import datetime, timezone
import storage


def markdown(cve):
    saved=storage.notebook(cve)
    _,nvd=storage.cached(cve+'/NVD')
    _,cna=storage.cached(cve+'/CVE.org')
    _,kev=storage.cached('kev')
    nvd=nvd or {}
    cna=cna or {}
    kev=(kev or {}).get(cve,{})
    desc=next((item.get('value','') for item in cna.get('descriptions',[]) if item.get('lang','').startswith('en')),
              next((item.get('value','') for item in nvd.get('descriptions',[]) if item.get('lang','').startswith('en')),''))
    metrics=nvd.get('metrics',{})
    scores=[m.get('cvssData',{}) for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2') for m in metrics.get(key,[])]
    score=str(scores[0].get('baseScore','Unknown')) if scores else 'Unknown'
    status='Listed' if kev else ('Not listed in cached catalog' if storage.cached('kev')[0] else 'Catalog unavailable')
    lines=[f'# Cyber Hub Research Report · {cve}','','Exported '+datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),'','## Overview','',
           f'- CVSS: {score}',f'- Published: {nvd.get("published","Unknown")}',f'- Modified: {nvd.get("lastModified","Unknown")}',
           f'- CISA KEV: {status}','',desc or 'Description unavailable.','',
           '## Sources','',f'- NVD: https://nvd.nist.gov/vuln/detail/{cve}',f'- CVE.org: https://www.cve.org/CVERecord?id={cve}','']
    if saved and (saved[0] or saved[1] or saved[2:] != ('New','Unreviewed')):
        note,tags,progress,remediation=saved
        lines+=['## Research notebook','',f'- Tags: {tags or "None"}',f'- Progress: {progress}',f'- Remediation: {remediation}',
                '','### Notes','',note,'']
    return '\n'.join(lines)


def pdf(text):
    """Basic multipage text PDF. All content is PDF-escaped, with no actions."""
    clean=re.sub(r'[^\x20-\x7e\n]', '?',text)
    lines=[]
    for line in clean.splitlines():
        lines.extend(textwrap.wrap(line,width=96,replace_whitespace=False,drop_whitespace=False) or [''])
    pages=[lines[i:i+55] for i in range(0,len(lines),55)] or [[]]
    objects=[None,None,b'<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>']
    page_ids=[]
    for page in pages:
        content='BT /F1 10 Tf 48 790 Td 13 TL '+''.join('('+line.replace('\\','\\\\').replace('(','\\(').replace(')','\\)')+') Tj T* ' for line in page)+'ET'
        stream=content.encode('ascii')
        content_id=len(objects)+1
        objects.append(b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream')
        page_id=len(objects)+1
        objects.append(f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>'.encode())
        page_ids.append(page_id)
    objects[0]=b'<< /Type /Catalog /Pages 2 0 R >>'
    objects[1]=(f'<< /Type /Pages /Count {len(page_ids)} /Kids [ '+''.join(f'{i} 0 R ' for i in page_ids)+'] >>').encode()
    data=bytearray(b'%PDF-1.4\n')
    offsets=[0]
    for number,obj in enumerate(objects,1):
        offsets.append(len(data))
        data+=f'{number} 0 obj\n'.encode()+obj+b'\nendobj\n'
    start=len(data)
    data+=f'xref\n0 {len(objects)+1}\n0000000000 65535 f \n'.encode()
    for offset in offsets[1:]:
        data+=f'{offset:010} 00000 n \n'.encode()
    data+=f'trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n'.encode()
    return bytes(data)
