"""Safe presentation of model text. Model output is never interpreted as raw HTML."""
from html import escape
import re
from urllib.parse import urlsplit


def inline(text):
    safe=escape(text)
    def link(match):
        url=match.group(2)
        parsed=urlsplit(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
            return escape(match.group(0))
        return '<a href="'+escape(url,quote=True)+'" target="_blank" rel="noopener noreferrer">'+escape(match.group(1))+'</a>'
    safe=re.sub(r'\[([^\]\n]+)\]\((https?://[^\s)]+)\)',link,safe)
    safe=re.sub(r'`([^`]+)`',r'<code>\1</code>',safe)
    safe=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',safe)
    return safe


def markdown(text):
    rows=[]
    code=False
    listing=None
    table=False
    for line in text[:30000].splitlines():
        list_line=not code and bool(re.match(r'^\s*(?:[-*] |\d+\. )',line))
        table_line=not code and line.startswith('|') and line.endswith('|')
        if listing and not list_line:rows.append('</'+listing+'>');listing=None
        if table and not table_line:rows.append('</table>');table=False
        if line.strip().startswith('```'):
            rows.append('</code></pre>' if code else '<pre class="ai-code"><code>')
            code=not code
            continue
        if code:
            rows.append(escape(line)+'\n')
        elif re.match(r'^\s*(?:[-*] |\d+\. )',line):
            kind='ol' if re.match(r'^\s*\d+\. ',line) else 'ul'
            if listing!=kind:
                if listing:rows.append('</'+listing+'>')
                rows.append('<'+kind+'>');listing=kind
            rows.append('<li>'+inline(re.sub(r'^\s*(?:[-*] |\d+\. )','',line))+'</li>')
            continue
        elif line.startswith('|') and line.endswith('|'):
            if not table:rows.append('<table>');table=True
            cells=[x.strip() for x in line.strip('|').split('|')]
            if not all(re.fullmatch(r':?-{3,}:?',x) for x in cells):
                rows.append('<tr>'+''.join('<td>'+inline(x)+'</td>' for x in cells)+'</tr>')
            continue
        elif line.startswith('### '):
            rows.append('<h5>'+inline(line[4:])+'</h5>')
        elif line.startswith('## '):
            rows.append('<h4>'+inline(line[3:])+'</h4>')
        elif line.startswith('# '):
            rows.append('<h3>'+inline(line[2:])+'</h3>')
        elif line.strip():
            rows.append('<p>'+inline(line)+'</p>')
    if code:rows.append('</code></pre>')
    if listing:rows.append('</'+listing+'>')
    if table:rows.append('</table>')
    return ''.join(rows)
