"""Host-only check for the installed local model and a real 24-hour briefing."""
import re
from time import monotonic
import ai_service
import cve_watch
import ollama_cve
import storage


def main():
    installed=ollama_cve.models()
    configured,_=ai_service.settings()
    model=ollama_cve.choose(installed,configured)
    if not model:
        print('Local AI unavailable · no installed local model')
        return 1
    ollama_cve.verify_model(model)
    _,facts,refs=cve_watch.briefing_facts('24h')
    print('Selected model',model,'evidence sources',len(refs),'endpoint 127.0.0.1:11434')
    if not facts:
        print('No recent news or CVE evidence available')
        return 2
    started=monotonic()
    answer=cve_watch.generate_briefing('24h',force=True)
    with storage.connect() as db:
        row=db.execute("SELECT id,model,citations FROM briefings WHERE period='24h' ORDER BY created DESC LIMIT 1").fetchone()
    ok=bool(row and re.search(r'\[[1-9][0-9]*\]',answer))
    print('Briefing', 'PASS' if ok else 'INCOMPLETE','elapsed',round(monotonic()-started,2),'s',
          'saved id',row[0] if row else 'none','model',row[1] if row else 'none')
    return 0 if ok else 1


if __name__=='__main__':
    raise SystemExit(main())
