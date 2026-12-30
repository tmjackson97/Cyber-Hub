"""Safe presentation of model text. Model output is never interpreted as raw HTML."""
from html import escape
import re


def inline(text):
    safe=escape(text)
    safe=re.sub(r'`([^`]+)`',r'<code>\1</code>',safe)
    safe=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',safe)
    return safe


def markdown(text):
    rows=[]
    code=False
    for line in text[:30000].splitlines():
        if line.strip().startswith('```'):
            rows.append('</code></pre>' if code else '<pre class="ai-code"><code>')
            code=not code
            continue
        if code:
            rows.append(escape(line)+'\n')
        elif line.startswith('### '):
            rows.append('<h5>'+inline(line[4:])+'</h5>')
        elif line.startswith('## '):
            rows.append('<h4>'+inline(line[3:])+'</h4>')
        elif line.startswith('# '):
            rows.append('<h3>'+inline(line[2:])+'</h3>')
        elif re.match(r'^\s*[-*] ',line):
            rows.append('<p class="ai-bullet">• '+inline(re.sub(r'^\s*[-*] ','',line))+'</p>')
        elif line.strip():
            rows.append('<p>'+inline(line)+'</p>')
    if code:rows.append('</code></pre>')
    return ''.join(rows)
