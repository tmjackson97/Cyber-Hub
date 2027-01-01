"""Home-only presentation. Widget spans use twelve columns on desktop."""
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

import ui

HELP = {
    'News Activity': ('News Activity', 'Articles published in the last 24 hours. If the publisher provided no date, the collection time is used.'),
    'Vulnerability Risk': ('Vulnerability Risk', 'Critical CVEs have a CVSS score of 9 or higher and were published in the last 24 hours. CISA Known Exploited Vulnerabilities (KEVs) use seven UTC calendar dates. These counts can overlap.'),
    'Watchlist Activity': ('Watchlist Activity', 'Matching stories and newly published CVEs from the past 24 hours. Each record counts once even if it matches multiple watch items.'),
    'System Health': ('System Health', 'The ring shows healthy feeds out of all enabled feeds. Color also reflects cached NVD synchronization and CISA catalog freshness. No external service is contacted for this check.'),
}


@dataclass(frozen=True)
class Widget:
    key: str
    title: str
    icon: str
    span: int
    rows: int = 1
    href: str = ''
    tone: str = 'neutral'
    state: str = 'ready'
    value: str = ''
    action: str = ''
    body: str = ''
    empty: str = 'No recent activity.'

    def render(self):
        if self.state == 'inactive':
            return ''
        if not (1 <= self.span <= 12 and self.rows >= 1):
            raise ValueError('Invalid widget dimensions')
        title = escape(self.title)
        if self.href:
            title = f'<a href="{escape(self.href)}">{title}</a>'
        value = f'<strong>{escape(self.value)}</strong>' if self.value else ''
        message = {'loading':'Updating…','error':'Temporarily unavailable. Try again later.',
                   'empty':self.empty}.get(self.state)
        body = f'<p class="widget-empty" role="status">{escape(message)}</p>' if message else self.body
        return (f'<article class="widget" style="--span:{self.span};--rows:{self.rows}" '
                f'data-tone="{self.tone}" data-state="{self.state}" id="{self.key}">'
                f'<header><h2>{ui.icon(self.icon)}{title}</h2>{value}{self.action}</header>{body}</article>')


# Inactive slots occupy no space and create no navigation or network traffic.
RESERVED = (
    Widget('exposure','Exposure findings','shield-alert',7,state='inactive'),
    Widget('investigations','Investigation results','search',5,state='inactive'),
    Widget('reputation','Reputation alerts','globe',4,state='inactive'),
    Widget('assets','Asset inventory','library',4,state='inactive'),
    Widget('usage','API usage','chart-column',4,state='inactive'),
)


def ring(symbol, fraction=None):
    # Counts have no denominator. Only source health encodes a proportion.
    meter = ''
    if fraction is not None:
        pct = max(0,min(100,100*fraction))
        meter = (f'<svg viewBox="0 0 48 48" class="meter" aria-hidden="true">'
                 f'<circle cx="24" cy="24" r="21" pathLength="100" fill="none" '
                 f'stroke="currentColor" stroke-width="3" stroke-dasharray="{pct:.2f} 100"/></svg>')
    return f'<span aria-hidden="true" class="ring">{meter}{ui.icon(symbol)}</span>'


def metric(title, symbol, value, detail, link, tone='teal', fraction=None):
    label = escape(f'{title} · {value} · {detail}')
    return (f'<div class="overview-metric {tone}" style="--span:3">'
            f'<a href="{escape(link)}" aria-label="{label}">{ring(symbol,fraction)}'
            f'<span class="measure"><strong>{escape(value)}</strong><span>{title}</span>'
            f'<small>{escape(detail)}</small></span></a>'
            f'<button type="button" class="help" data-help="{title}" aria-label="Explain {title}" '
            'aria-expanded="false">?</button></div>')


def relative(stamp, now):
    if not stamp:
        return 'Undated'
    if isinstance(stamp,str):
        try:
            dt=datetime.fromisoformat(stamp)
            if len(stamp)==10:
                days=(datetime.fromtimestamp(now,timezone.utc).date()-dt.date()).days
                return 'Today' if days==0 else 'Yesterday' if days==1 else f'{days}d ago' if days>1 else stamp
            stamp=(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
        except (ValueError,OverflowError):
            return 'Undated'
    age=max(0,int(now-stamp))
    if age<60:return 'Just now'
    if age<3600:return f'{age//60}m ago'
    if age<86400:return f'{age//3600}h ago'
    return f'{age//86400}d ago'


def line(url,label,title,source,when,style=''):
    return (f'<a class="overview-line" href="{escape(url)}"><span class="signal {style}">{escape(label)}</span>'
            f'<span class="overview-text"><span>{escape(title)}</span><small>{escape(source)}</small></span>'
            f'<small>{escape(when)}</small></a>')


def vulnerability(row,product):
    ident,date,score,desc=row[:4]
    severity='Critical' if score>=9 else 'High'
    title=product or (desc or 'Product unavailable').split('. ')[0]
    if len(title)>72:
        title=title[:69].rsplit(' ',1)[0]+'…'
    return (f'<a class="vuln-line" href="/?id={escape(ident)}">'
            f'<span class="signal {"urgent" if score>=9 else "high"}">{severity} {score:.1f}</span>'
            f'<strong>{escape(ident)}</strong><span class="short-title">{escape(title)}</span>'
            f'<small>{escape(date[:10])}</small></a>')


def topics_widget(trend, rows, categories):
    periods=''.join(f'<a href="/?trend={key}"'+(' aria-current="true"' if key==trend else '')+f'>{key}</a>'
                    for key in ('24h','7d','30d'))
    topics=''
    for rank,(topic,count) in enumerate(rows[:5],1):
        field='category' if topic in categories else 'q'
        target=escape(urlencode({field:topic,'range':trend}))
        topics+=(f'<a class="topic-row" href="/news?{target}"><span><small>{rank}</small> {escape(topic)}</span>'
                 f'<strong aria-label="{count} articles">{count}</strong></a>')
    return Widget('topics','Trending Topics','chart-column',5,body=topics,
                  action=f'<nav aria-label="Trend period">{periods}</nav>',
                  state='ready' if topics else 'empty',empty='No topics in this period.')
