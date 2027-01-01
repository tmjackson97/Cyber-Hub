"""Built-in publisher directory. Live health belongs to each local database."""
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Source:
    name: str
    category: str
    url: str = ''
    status: str = 'manual_only'
    note: str = 'Official feed/API endpoint requires validation.'


GROUPS={
'Cybersecurity news and journalism':[
'Krebs on Security','BleepingComputer','The Hacker News','Dark Reading','SecurityWeek',
'The Record by Recorded Future News','CyberScoop','Help Net Security','Infosecurity Magazine',
'Ars Technica Security','Cybersecurity Dive','SC Media','The Register Security','Cybernews',
'Wired Security','TechCrunch Security','ZDNET Security','CSO Online','Hackread','Cyber Security News'],
'Threat intelligence and technical research':[
'Cisco Talos','Palo Alto Networks Unit 42','Google Threat Intelligence Group','Google Project Zero',
'Google Security Blog','Microsoft Security Blog','Microsoft Security Response Center',
'SANS Internet Storm Center','Securelist','ESET WeLiveSecurity','Rapid7','Huntress','CrowdStrike',
'SentinelOne Labs','Sophos X-Ops','Check Point Research','FortiGuard Labs','Trend Micro Research',
'Malwarebytes Labs','Elastic Security Labs','Red Canary','Recorded Future','Proofpoint Threat Insight',
'Volexity','Arctic Wolf Labs','CERT Orange Cyberdefense','Zscaler ThreatLabz','Cloudflare Security',
'Akamai Security Research','Wiz Research','Qualys Threat Research','Tenable Research','Snyk Security Research'],
'Government and national security':[
'CISA Cybersecurity Advisories','CISA Alerts','CISA Known Exploited Vulnerabilities updates',
'CISA Industrial Control Systems Advisories','FBI Internet Crime Complaint Center','FBI Cybersecurity News',
'NSA Cybersecurity Advisories','US-CERT publications','CERT/CC Vulnerability Notes',
'UK National Cyber Security Centre','Australian Cyber Security Centre',
'Canadian Centre for Cyber Security','ENISA','Europol Cybercrime','INTERPOL Cybercrime'],
'Industrial control systems and OT security':[
'Dragos','Claroty Team82','Nozomi Networks Labs','Industrial Cyber','SecurityWeek ICS/OT',
'CISA ICS Advisories','Siemens ProductCERT','Schneider Electric Security Notifications'],
'Vendor security advisories':[
'Microsoft Security Response Center','Apple Security Releases','Ubuntu Security Notices',
'Debian Security Advisories','Red Hat Security Advisories','Cisco Security Advisories',
'Fortinet PSIRT','Palo Alto Networks Security Advisories','VMware/Broadcom Security Advisories',
'GitHub Security Advisories','Android Security Bulletins','Mozilla Security Advisories',
'Google Chrome Releases','Docker Security','Kubernetes Security Announcements','AWS Security Bulletins'],
'Open-source and software supply chain security':[
'OpenSSF','GitHub Security Blog','Sonatype','Socket','Chainguard','OSV',
'Major package ecosystem security advisories'],
}


# Publisher-declared URLs and the two feeds checked by the user.
FEEDS = {
    'Krebs on Security': 'https://krebsonsecurity.com/feed/',
    'BleepingComputer': 'https://www.bleepingcomputer.com/feed/',
    'SecurityWeek': 'https://www.securityweek.com/feed',
    'The Hacker News': 'https://feeds.feedburner.com/TheHackersNews',
    'SANS Internet Storm Center': 'https://isc.sans.edu/rssfeed.xml',
    'Ubuntu Security Notices': 'https://ubuntu.com/security/notices/atom.xml',
    'Debian Security Advisories': 'https://www.debian.org/security/dsa',
    'AWS Security Bulletins': 'https://aws.amazon.com/security/security-bulletins/rss/feed/',
    'Google Security Blog': 'https://blog.google/security/rss/',
    'Cloudflare Security': 'https://blog.cloudflare.com/tag/security/rss',
    'Wiz Research': 'https://www.wiz.io/feed/rss.xml',
    'Palo Alto Networks Security Advisories': 'https://security.paloaltonetworks.com/rss.xml',
    'Google Threat Intelligence Group': 'https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v',
    'Kubernetes Security Announcements': 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml',
    'Chainguard': 'https://www.chainguard.dev/api/rss',
    'Red Hat Security Advisories': 'https://security.access.redhat.com/data/meta/v1/rhsa.rss',
    'Cisco Security Advisories': 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml',
}


def registry():
    dedup={}
    for category,names in GROUPS.items():
        for name in names:
            if name not in dedup:dedup[name]=[]
            if category not in dedup[name]:dedup[name].append(category)
    return [Source(name, '; '.join(categories), FEEDS[name], 'configured', '')
            if name in FEEDS else Source(name, '; '.join(categories))
            for name, categories in sorted(dedup.items())]


def slug(name):
    return re.sub(r'[^a-z0-9]+','-',name.casefold()).strip('-')


def sync_registry(db):
    """Populate empty directory stubs once. A configured source owns its settings."""
    for source in registry():
        sid = slug(source.name)
        duplicate = source.url and db.execute(
            'SELECT 1 FROM news_sources WHERE url=? AND id<>?', (source.url, sid)).fetchone()
        url = '' if duplicate else source.url
        db.execute("""
            INSERT INTO news_sources(id,name,url,category,enabled,custom)
            VALUES(?,?,?,?,?,0)
            ON CONFLICT(id) DO UPDATE SET category=excluded.category,
                url=excluded.url, enabled=excluded.enabled, error=''
            WHERE news_sources.custom=0 AND news_sources.url=''
              AND news_sources.attempted IS NULL AND news_sources.success IS NULL
              AND news_sources.user_enabled IS NULL AND news_sources.article_count=0
              AND (excluded.url<>'' OR news_sources.error<>'')
            """, (sid, source.name, url, source.category, int(bool(url))))


def enable_supported(db):
    """Respect individual opt-outs, including sources disabled before migration."""
    ids = [slug(name) for name in FEEDS]
    marks = ','.join('?' for _ in ids)
    return db.execute(f"""UPDATE news_sources SET enabled=1
        WHERE custom=0 AND url<>'' AND enabled=0 AND user_enabled IS NULL
          AND id IN ({marks})""", ids).rowcount
