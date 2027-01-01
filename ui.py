"""Shared page shell and glossary. All assets are served inline from local files."""
from datetime import datetime
from html import escape
import json
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).parent
HELP = {
    'NVD': ('National Vulnerability Database', 'NIST adds severity, affected software and references to CVE records. The record count shows local coverage. A missing score can mean analysis is pending.'),
    'CVSS': ('Common Vulnerability Scoring System', 'Scores technical severity from 0 to 10. Higher scores indicate more severe impact or easier exploitation. A score of 9 or more is critical here. It does not predict attacks.'),
    'EPSS': ('Exploit Prediction Scoring System', 'Estimates the probability of exploitation in the wild over the next 30 days. A value of 10% means about a one-in-ten chance, independent of severity.'),
    'CISA KEV': ('Cybersecurity and Infrastructure Security Agency · Known Exploited Vulnerabilities', 'Listed means CISA has evidence of exploitation in the wild. Prioritize affected assets. Absence from the catalog does not establish safety.'),
    'PoC signal': ('Proof of Concept signal', 'Shows whether NVD tagged a reference as an exploit. A tag alone cannot verify working code. No tag means no such reference was found in the available data.'),
    'CWE': ('Common Weakness Enumeration', 'Classifies the underlying software weakness. Use the identifier to group related flaws and prevention steps. The number is an identifier, not a severity ranking.'),
    'CPE': ('Common Platform Enumeration', 'Names software, operating systems and hardware. Match the vendor and product to your inventory, then verify affected versions in the advisory. Missing mappings can make filters incomplete.'),
    'MITRE ATT&CK': ('MITRE Adversarial Tactics, Techniques, and Common Knowledge', 'A catalog of adversary behaviors. Tactics describe goals and techniques describe methods. Use them to review detection coverage. A technique ID alone does not prove an attack occurred.'),
    'Ransomware': ('Ransomware campaign use', 'CISA marks Known when a vulnerability has been used in ransomware campaigns. Prioritize exposed systems. Unknown means the catalog lacks confirmation.'),
    'Patch availability': ('Patch availability', 'Yes means the National Vulnerability Database lists a patch reference without a broken-link tag. No means no qualifying tag was indexed. Check the vendor for a fix that applies to your exact version.')
}


def help_button(term):
    if term not in HELP:
        return ''
    return f'<button type="button" class="help" data-help="{escape(term)}" aria-label="Explain {escape(term)}" aria-expanded="false">?</button>'


NAV = (
    ('Home','/','house'), ('News Feed','/news','newspaper'),
    ('CVE Explorer','/?sort=new','shield-alert'), ('Threat Intelligence','/threats','globe'),
    ('Watchlists','/watchlists','star'),
    ('CVE Library','/library','library'), ('Reports','/reports','chart-column'),
    ('Settings','/settings/sources','settings'),
)
# Local Lucide assets. License and attribution in lucide/LICENSE.
ICONS = {path.stem:path.read_text(encoding='utf-8') for path in (ROOT/'lucide/icons').glob('*.svg')}


def icon(name):
    return (ICONS[name].replace('<svg','<svg aria-hidden="true" focusable="false"',1)
            .replace('width="24"','width="20"').replace('height="24"','height="20"')
            .replace('stroke-width="2"','stroke-width="1.75"'))


LOGO = """<svg aria-hidden="true" width="26" height="26" viewBox="0 0 26 26" fill="none"
 stroke="currentColor" stroke-width="2" stroke-linejoin="round">
 <path d="M22 8 13 3 4 8v10l9 5 9-5v-5h-9"/><path d="m9 10 4-2 4 2M9 16l4 2 4-2"/></svg>"""


def shell(route,heading,query,body):
    params=parse_qs(query)
    active={'/threats':'Threat Intelligence','/briefing':'CVE Library','/search':'Search',
            '/news':'News Feed','/library':'CVE Library','/saved':'CVE Library','/ai-settings':'Settings',
            '/assistant':'Settings','/settings/local-ai':'Settings','/settings/integrations':'Settings',
            '/reports':'Reports','/settings/sources':'Settings',
            '/watchlists':'Watchlists'}.get(route,'CVE Explorer' if route=='/' and
            any(k in params for k in ('id','sort','vendor','product','year','severity','kev','patch','period')) else 'Home')
    links=''
    for name,url,symbol in NAV:
        current=' aria-current="page"' if name==active else ''
        links+=f'<a href="{url}" aria-label="{name}"{current}>{icon(symbol)}<span>{name}</span></a>'

    overview=heading=='Cyber Hub Overview'
    top=f'<h1>{heading}</h1>'
    glossary=HELP
    if overview:
        from overview import HELP as metric_help
        glossary={**HELP,**metric_help}
        now=datetime.now().astimezone()
        top=(f'<div class="overview-title"><h1>{heading}</h1>'
             f'<time id="local-clock" datetime="{now.isoformat()}">{now:%A, %B %d · %H:%M}</time>'
             '<span id="system-state">Local</span></div>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="color-scheme" content="dark"><title>{heading} · Cyber Hub</title><style>{STYLE}{OVERVIEW_STYLE if overview else ''}</style></head><body>
    <aside id="sidebar"><div class="brand">{LOGO}<span>CYBER HUB</span></div><small class="tagline">Self-hosted cybersecurity news, vulnerability intelligence, and research.</small>
    <button type="button" id="toggle" aria-controls="side-links" aria-label="Collapse sidebar">{icon('panel-left-close')}<span>Collapse</span></button>
    <nav id="side-links" aria-label="Primary">{links}</nav>
    <div class="local" aria-label="Local status"><i></i> LOCAL</div></aside>
    <div role="tooltip" id="rail-tip" hidden></div><div id="shade" hidden></div>
    <div id="tip" role="tooltip" hidden><strong></strong><div></div></div>
    <script>const glossary={json.dumps(glossary)};{SCRIPT}</script>
    <main class="{'ops' if overview else 'workspace'}"><div class="page-top">{top}
    <form class="query" action="/search">{icon('search')}<input aria-label="Search Cyber Hub" name="q"
      placeholder="Search news, CVEs, watchlists and saved items" list="suggestions" maxlength="120" required
      value="{escape(params.get('q',[''])[0] if route=='/search' else '')}"><button>Search</button></form>
    <datalist id="suggestions">{''.join('<option value="'+escape(name)+'">' for name in ('Windows','Palo Alto','Linux','Ransomware','Ubuntu','Cisco','Docker','Microsoft','Fortinet','Phishing','OpenSSH','Cloudflare','AI security'))}</datalist>
    </div>{body}
    <footer>Cyber Hub uses public vulnerability data. NVD is not endorsing or certifying this application. Sources and timestamps appear with records.</footer></main></body></html>"""


OVERVIEW_STYLE = (ROOT/'overview.css').read_text(encoding='utf-8')
STYLE = (ROOT/'dashboard.css').read_text(encoding='utf-8')
SCRIPT = (ROOT/'dashboard.js').read_text(encoding='utf-8')
