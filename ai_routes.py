"""HTTP helpers for local model settings and on-demand streamed inference."""
import json
from html import escape
from urllib.parse import parse_qs
import ai_service
import ai_ui
import ollama_cve
import daily_briefing
from datetime import datetime


def settings_page():
    status=ai_service.model_status()
    job=daily_briefing.state()
    reasons={'local_ai':'Local Ollama connection or installed model could not be confirmed.',
             'citations':'The generated answer omitted a usable source citation.',
             'generation':'Generation or database saving did not complete.',
             'legacy_unknown':'An earlier briefing attempt failed before detailed status was recorded.',
             'interrupted':'The application restarted while generation was running.',
             'no_data':'No recent source evidence was available.'}
    detail=(f'<p>Today’s briefing · {escape(job["status"])} · {escape(reasons.get(job.get("error"),"No error recorded."))}</p>'
            f'<p>Last attempt · {escape(datetime.fromtimestamp(job["started"]).strftime("%Y-%m-%d %I:%M %p")) if job.get("started") else "Not started"}</p>') if job else '<p>No briefing attempt recorded today.</p>'
    selected=status['selected']
    options=''.join(f'<option value="{escape(name,quote=True)}" {"selected" if name==selected else ""}>{escape(name)}</option>' for name in status['models'])
    connection=('Connected to local Ollama · '+selected) if status['connected'] else ('Ollama endpoint unavailable · '+'Start Ollama and check your installed models.')
    return f'''<article><h2>AI Settings</h2><p>{escape(connection)}</p>
    <p>Local inference only</p>
    <form method="post" action="/ai/settings"><label>Installed model<select name="model">{options}</select></label>
    <label>Keep alive after generation<select name="keep_alive">'''+''.join(f'<option value="{v}" {"selected" if status["keep_alive"]==v else ""}>{v}</option>' for v in ('0','1m','2m','5m','10m'))+'''</select></label><button>Save settings</button></form>
    <button type="button" id="ai-test">Test connection</button><p id="ai-test-result" role="status"></p>
    <form method="post" action="/ai/clear"><button>Clear AI analysis cache</button></form>
    <small>0 unloads the model when a response finishes. Credentials are never sent to Ollama.</small>
    <details><summary>Diagnostics</summary>'''+detail+'''<p>Endpoint · 127.0.0.1:11434</p></details></article>'''


def public_status():
    status=ai_service.model_status()
    return json.dumps(status).encode()


def source_cache(cve):
    model=ai_service.model_status()['selected']
    digest,record=ai_service.context(cve)
    text=ai_service.cached(cve,model,digest) if model else None
    if not text:
        prior=ai_service.cached_any(cve,digest)
        text=prior[0] if prior else None
    facts=json.loads(record)
    return json.dumps({'cached':bool(text),'text':text or '', 'html':ai_ui.markdown(text) if text else '',
                       'sources':facts['sources'],'evidence':facts['source_evidence'],
                       'missing':facts['missing_sources'],'history':ai_service.history(cve)}).encode()


def stream(handler,cve,mode='analysis',question='',force=False):
    status=ai_service.model_status()
    digest,record=ai_service.context(cve)
    if not json.loads(record)['sources']:
        handler.send_error(409,'No CVE record is available for this analysis')
        return
    if mode=='analysis' and not force and not status['connected']:
        prior=ai_service.cached_any(cve,digest)
        if prior:
            return _send_single(handler,{'type':'done','text':prior[0],'html':ai_ui.markdown(prior[0]),'cached':True})
    if not status['connected'] or not status['selected']:
        handler.send_error(503,'Check the selected model in AI Settings.')
        return
    model=status['selected']
    try:
        ollama_cve.verify_model(model)
    except (RuntimeError,ValueError,OSError) as error:
        handler.send_error(503,ai_service.failure_message(error))
        return
    digest,messages=ai_service.messages(cve,question if mode=='chat' else None)
    if mode=='analysis' and not force:
        cached=ai_service.cached(cve,model,digest)
        if cached:
            return _send_single(handler,{'type':'done','text':cached,'html':ai_ui.markdown(cached),'cached':True})
    handler.send_response(200)
    handler.send_header('Content-Type','application/x-ndjson; charset=utf-8')
    handler.send_header('Cache-Control','no-store')
    handler.send_header('X-Content-Type-Options','nosniff')
    handler.end_headers()
    def emit(event):
        handler.wfile.write(json.dumps(event).encode()+b'\n')
        handler.wfile.flush()
    try:
        answer=ai_service.constrain_citations(ollama_cve.stream_chat(model,messages,status['keep_alive'],lambda _chunk:None),record)
        if mode=='analysis':
            ai_service.put(cve,model,digest,answer)
        else:
            ai_service.append(cve,'user',question)
            ai_service.append(cve,'assistant',answer)
        emit({'type':'done','text':answer,'html':ai_ui.markdown(answer),'cached':False,
              'model':model,'source_count':len(json.loads(record)['source_evidence'])})
    except (RuntimeError,OSError,ValueError) as error:
        try:emit({'type':'error','message':ai_service.failure_message(error)})
        except OSError:pass


def _send_single(handler,event):
    payload=json.dumps(event).encode()+b'\n'
    handler.send_response(200)
    handler.send_header('Content-Type','application/x-ndjson; charset=utf-8')
    handler.send_header('Content-Length',str(len(payload)))
    handler.send_header('Cache-Control','no-store')
    handler.end_headers()
    handler.wfile.write(payload)
