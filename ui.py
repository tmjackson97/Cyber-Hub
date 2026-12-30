"""Shared page shell and glossary. All assets are served inline from local files."""
from html import escape
import json
from pathlib import Path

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


def icon(name):
    paths = {
        'shield':'M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M7 12h3l2-4 2 8 2-4h2',
        'Dashboard':'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
        'Library':'M4 4v16 M8 4v16 M12 6v14 M16 4l5 15',
        'Saved':'M6 3h12v18l-6-4-6 4z',
        'AI Settings':'M12 2v3 M12 19v3 M2 12h3 M19 12h3 M5 5l2 2 M17 17l2 2 M19 5l-2 2 M7 17l-2 2 M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0',
        'toggle':'M3 4h18v16H3z M9 4v16 M16 9l-3 3 3 3',
        'search':'M18 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0 M16 16l5 5',
    }
    return f'<svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="{paths[name]}"/></svg>'


def shell(route, heading, query, body):
    active = {'/library':'Library','/saved':'Saved','/ai-settings':'AI Settings'}.get(route,'Dashboard')
    links = ''
    for name, url in [('Dashboard','/'),('Library','/library'),('Saved','/saved'),('AI Settings','/ai-settings')]:
        current = ' aria-current="page"' if name==active else ''
        links += f'<a href="{url}" title="{name}" aria-label="{name}"{current}>{icon(name)}<span>{name}</span></a>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{heading} · CVE Watch</title><style>{STYLE}</style></head><body>
    <aside id="sidebar"><div class="brand">{icon('shield')}<span>CVE WATCH</span></div>
    <button type="button" id="toggle" aria-controls="side-links" aria-label="Collapse sidebar">{icon('toggle')}<span>Collapse</span></button>
    <nav id="side-links" aria-label="Primary">{links}</nav>
    <div class="local" aria-label="Local status"><i></i> LOCAL</div></aside>
    <div id="shade" hidden></div>
    <div id="tip" role="tooltip" hidden><strong></strong><div></div></div>
    <script>const glossary={json.dumps(HELP)};{SCRIPT}</script>
    <main><h1>{heading}</h1>
    <form class="query" action="/" onsubmit="this.querySelector('button').textContent='Checking…'">
    {icon('search')}<input aria-label="CVE ID, vendor, service or name" name="id" placeholder="Search CVE ID, vendor, product or alias" required maxlength="90" value="{escape(query)}">
    <button>Search</button></form>{body}
    <footer>This product uses data from the NVD API but is not endorsed or certified by the NVD. · CISA refresh target · 30 minutes. Cached records may be older.</footer></main></body></html>"""


STYLE = (ROOT/'dashboard.css').read_text()
SCRIPT = (ROOT/'dashboard.js').read_text()
