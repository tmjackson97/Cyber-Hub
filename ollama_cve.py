"""Local Ollama transport adapted from the user-provided connector.

No cloud fallback. Public CVE and temporary article context. Nothing returned is executed.
"""
import http.client
import json
import re
import subprocess
import threading

HOST='127.0.0.1'
PORT=11434
_lock=threading.Lock()


def _request(route, data=None, timeout=5):
    conn=http.client.HTTPConnection(HOST,PORT,timeout=timeout)
    try:
        conn.request('POST' if data is not None else 'GET','/api/'+route,
                     json.dumps(data) if data is not None else None,
                     {'Content-Type':'application/json'})
        response=conn.getresponse()
        if response.status!=200:
            raise RuntimeError(f'Ollama HTTP {response.status}')
        return json.loads(response.read(2_000_001))
    except (OSError,http.client.HTTPException,ValueError) as exc:
        raise RuntimeError('Ollama is unreachable on 127.0.0.1:11434') from exc
    finally:
        conn.close()


def models():
    """Use ollama list; confirm installed tags through the local API."""
    try:
        result=subprocess.run(['ollama','list'],capture_output=True,text=True,timeout=5,check=True)
    except (OSError,subprocess.SubprocessError) as exc:
        raise RuntimeError('ollama list failed; check the local Ollama service') from exc
    listed={line.split()[0] for line in result.stdout.splitlines()[1:] if line.split()}
    api=_request('tags')
    installed={row.get('name') for row in api.get('models',[]) if isinstance(row,dict)}
    return sorted((listed & installed)-{None})


def choose(installed,configured=''):
    allowed=[m for m in installed if isinstance(m,str) and 'cloud' not in m.lower()]
    if configured in allowed:
        return configured
    for name in ('qwen2.5-coder:7b','qwen2.5:7b','qwen2.5-coder:latest','qwen2.5:latest'):
        if name in allowed:
            return name
    return allowed[0] if allowed else ''


def verify_model(model):
    if not re.fullmatch(r'[A-Za-z0-9_.:/-]{1,80}',model):
        raise ValueError('Invalid local model name')
    if model not in models():
        raise ValueError('Model is not installed locally')
    info=_request('show',{'model':model})
    if info.get('remote_host') or info.get('remote_model'):
        raise ValueError('Remote models are not permitted')


def stream_chat(model,messages,keep_alive='2m',on_chunk=None):
    """Stream local tokens to a callback and return the completed text."""
    if not _lock.acquire(blocking=False):
        raise RuntimeError('A local AI request is already running')
    conn=http.client.HTTPConnection(HOST,PORT,timeout=180)
    try:
        payload={'model':model,'stream':True,'keep_alive':keep_alive,
                 'options':{'temperature':0.1,'num_ctx':8192,'num_predict':900},'messages':messages}
        conn.request('POST','/api/chat',json.dumps(payload),{'Content-Type':'application/json'})
        response=conn.getresponse()
        if response.status!=200:
            raise RuntimeError(f'Ollama HTTP {response.status}')
        parts=[]
        while True:
            line=response.readline()
            if not line:
                raise RuntimeError('Ollama stream ended before completion')
            packet=json.loads(line)
            if packet.get('error'):
                raise RuntimeError('Ollama generation failed')
            chunk=packet.get('message',{}).get('content','')
            if chunk:
                parts.append(chunk)
                if on_chunk:
                    on_chunk(chunk)
            if packet.get('done'):
                if packet.get('done_reason')=='length':
                    raise RuntimeError('Ollama reached the response limit. Try a narrower question.')
                break
        answer=''.join(parts).strip()
        if not answer:
            raise RuntimeError('Ollama returned no analysis')
        return answer
    except (OSError,http.client.HTTPException,ValueError) as exc:
        raise RuntimeError('Local Ollama generation failed') from exc
    finally:
        conn.close()
        _lock.release()
