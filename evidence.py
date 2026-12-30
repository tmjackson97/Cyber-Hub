"""Conservative, reusable extraction of explicitly stated CVE facts.

The extractor records provenance for each value and keeps conflicting claims.
Reference tags are links to review, not confirmation of advisory contents.
"""
import re

PRIORITY = {'Vendor advisory': 0, 'Structured record': 1, 'Description': 2}
VERSION = r'[0-9]+(?:\.[0-9A-Za-z_-]+){0,5}'


def _english(rows):
    return [row['value'] for row in rows or [] if isinstance(row, dict) and
            isinstance(row.get('value'), str) and row.get('lang', 'en').startswith('en')]


def extract(cve, sources, preview=None, vendor=None):
    """Return field -> [{value, source, evidence}], ordered by evidence priority."""
    facts = {}

    def add(field, value, source, kind, evidence=''):
        value = str(value or '').strip(' .;')
        if not value:
            return
        row = {'value': value[:500], 'source': source, 'kind': kind, 'evidence': evidence[:700]}
        rows = facts.setdefault(field, [])
        if not any(r['value'].casefold() == row['value'].casefold() and r['source'] == source for r in rows):
            rows.append(row)

    cna = sources.get('CVE.org') or {}
    nvd = sources.get('NVD') or {}
    github = sources.get('GitHub') or []
    osv = sources.get('OSV') or {}
    kev = sources.get('CISA') or {}
    if isinstance(vendor, dict) and str(vendor.get('advisory','')).startswith('https://'):
        source='Curated vendor advisory · '+vendor['advisory']
        for field,key in [('language','language'),('root_cause','root'),('impact','impact'),
                          ('remediation','remediation')]:
            value=vendor.get(key)
            if value and not str(value).startswith('Implementation language not stated'):
                add(field,value,source,'Vendor advisory')

    for item in cna.get('affected', []) or []:
        if not isinstance(item, dict):
            continue
        product = ' '.join(str(item.get(key, '')).strip() for key in ('vendor', 'product')).strip()
        add('product', product, 'CVE.org affected', 'Structured record')
        for version in item.get('versions', []) or []:
            if not isinstance(version, dict):
                continue
            base = str(version.get('version', '')).strip()
            end = version.get('lessThan')
            inclusive = version.get('lessThanOrEqual')
            if version.get('status') == 'affected':
                span = (base + ' to before ' + str(end)) if end else ((base + ' through ' + str(inclusive)) if inclusive else base)
                add('vulnerable_versions', span, 'CVE.org affected', 'Structured record')
            elif version.get('status') == 'unaffected' and base and base not in ('*', '0'):
                add('fixed_versions', base, 'CVE.org unaffected version', 'Structured record',
                    'Unaffected does not always mean first patched release')
    for config in (nvd.get('configurations') or [])[:30]:
        for node in (config.get('nodes') or [])[:30]:
            for match in (node.get('cpeMatch') or [])[:30]:
                if not isinstance(match, dict) or not match.get('vulnerable'):
                    continue
                parts = str(match.get('criteria', '')).split(':')
                if len(parts) < 6 or parts[3] in ('*', '-') or parts[4] in ('*', '-'):
                    continue
                add('product', parts[3].replace('_',' ')+' '+parts[4].replace('_',' '), 'NVD CPE', 'Structured record')
                start=match.get('versionStartIncluding')
                end=match.get('versionEndExcluding')
                through=match.get('versionEndIncluding')
                span=(('>= '+str(start)+' and ') if start else '')+('< '+str(end) if end else
                      ('<= '+str(through) if through else (str(parts[5]) if parts[5] not in ('*','-') else '')))
                add('vulnerable_versions', span, 'NVD CPE', 'Structured record')
    for item in github if isinstance(github, list) else []:
        if not isinstance(item, dict) or item.get('cve_id') != cve:
            continue
        for v in item.get('vulnerabilities', []) or []:
            package = v.get('package') or {}
            add('product', package.get('name'), 'GitHub advisory', 'Structured record')
            add('vulnerable_versions', v.get('vulnerable_version_range'), 'GitHub advisory', 'Structured record')
            fixed = v.get('first_patched_version') or {}
            add('fixed_versions', fixed.get('identifier') if isinstance(fixed, dict) else fixed,
                'GitHub advisory', 'Structured record')
    if isinstance(osv, dict) and osv.get('id') == cve:
        for item in osv.get('affected', []) or []:
            add('product', (item.get('package') or {}).get('name'), 'OSV', 'Structured record')
            for span in item.get('ranges', []) or []:
                for event in span.get('events', []) or []:
                    add('fixed_versions', event.get('fixed'), 'OSV', 'Structured record')
    add('remediation', kev.get('requiredAction'), 'CISA KEV', 'Structured record')
    for row in cna.get('solutions', []) or []:
        if isinstance(row, dict):
            add('remediation', row.get('value'), 'CVE.org solution', 'Structured record')
    for row in cna.get('workarounds', []) or []:
        if isinstance(row, dict):
            add('mitigation', row.get('value'), 'CVE.org workaround', 'Structured record')

    descriptions = [(source, text) for source, record in [('CVE.org', cna), ('NVD', nvd)]
                    for text in _english(record.get('descriptions'))]
    if preview and preview[1] and not any(preview[1] == text for _, text in descriptions):
        descriptions.append(('Local NVD index', preview[1]))
    for source, text in descriptions:
        label = source + ' description'
        language = re.search(r'\b(JavaScript|TypeScript|Python|PHP|Ruby|Java|Go|Rust|C\+\+|C#)\b', text, re.I)
        if language:
            add('language', language.group(), label, 'Description', language.group())
        for match in re.finditer(r'\b(?:prior to|before|earlier than|versions? (?:before|below))\s+('+VERSION+r')\b', text, re.I):
            add('vulnerable_versions', '< ' + match.group(1), label, 'Description', match.group())
        for match in re.finditer(r'\b(?:fixed in (?:version |release )?|patched in (?:version |release )?|resolved in (?:version |release )?)('+VERSION+r')\b', text, re.I):
            add('fixed_versions', match.group(1), label, 'Description', match.group())
        for match in re.finditer(r'\b(?:versions? )?('+VERSION+r')\s+(?:through|to)\s+('+VERSION+r')\b', text, re.I):
            add('vulnerable_versions', match.group(1)+' through '+match.group(2), label, 'Description', match.group())
        # Common opening forms: "Product prior to...", "Product 1.0 before...", and
        # "Product serializes... Prior to...". Do not guess from arbitrary nouns.
        first = re.split(r'(?<=[.!?])\s+', text, maxsplit=1)[0]
        product = re.match(r'^(.{2,90}?)\s+(?:prior to|before|versions? '+VERSION+r'|serializes?\b|is a\b)', first, re.I)
        if product:
            add('product', product.group(1), label, 'Description', first)
        for sentence in re.split(r'(?<=[.!?])\s+', text):
            low = sentence.lower()
            if any(term in low for term in ('root cause', 'prototype chain', 'prototype pollution', 'out-of-bounds',
                                            'buffer over-read', 'improper validation', 'insufficient validation',
                                            'does not properly', 'do not protect', 'mishandl')):
                add('root_cause', sentence, label, 'Description', sentence)
            if re.match(r'^(?:if |when |an attacker who |to exploit |exploitation requires )', sentence, re.I):
                add('preconditions', sentence, label, 'Description', sentence)
            if any(term in low for term in ('cross-site scripting', 'code execution', 'information disclosure',
                                            'sensitive information', 'executable syntax', 'denial of service',
                                            'privilege escalation')):
                add('impact', sentence, label, 'Description', sentence)
            if re.search(r'\b(?:fixed in|patched in|upgrade to|update to|resolved in)\b', sentence, re.I):
                add('remediation', sentence, label, 'Description', sentence)
    for rows in facts.values():
        rows.sort(key=lambda row: PRIORITY.get(row['kind'], 9))
    return facts
