"""Local, read-only MCP tools over newline-delimited JSON-RPC."""
import json
import sys
import storage

TOOLS = [
    {"name":"saved_cves","description":"Read up to 50 saved vulnerabilities and private notes, newest edits first.",
     "inputSchema":{"type":"object","properties":{"offset":{"type":"integer","minimum":0,"maximum":1000000}},"additionalProperties":False}},
    {"name":"cached_search","description":"Read one page of the local vulnerability index. No network access.",
     "inputSchema":{"type":"object","properties":{"query":{"type":"string","minLength":2,"maxLength":90},
                   "page":{"type":"integer","minimum":1,"maximum":1000000}},"required":["query"],"additionalProperties":False}}
]


def call(name, args):
    if not isinstance(args,dict):
        raise ValueError()
    if name=='saved_cves' and args.keys() <= {'offset'}:
        offset=args.get('offset',0)
        if type(offset) is int and 0<=offset<=1000000:
            return [dict(id=c,note=n) for c,n in storage.saved(offset=offset)]
    if name=='cached_search' and args.keys() <= {'query','page'}:
        import index_db, sync_nvd
        q=args.get('query')
        page=args.get('page',1)
        if (isinstance(q,str) and 2<=len(q.strip())<=90 and
                type(page) is int and 1<=page<=1000000):
            count,pos,rows=index_db.search(q.strip(),page=page)
            with storage.connect() as db:
                stamp=sync_nvd.state(db).get('last_page',0)/1000
            return dict(cached=bool(count),updated_unix=stamp,total=count,page=pos,
                        matches=[dict(id=c,published=d,cvss=s,title=t) for c,d,s,t,*_ in rows])
    raise ValueError()


def dispatch(req):
    method=req.get('method')
    params=req.get('params',{})
    if method=='initialize':
        version=params.get('protocolVersion')
        if version not in ('2024-11-05','2025-03-26','2025-06-18','2025-11-25'):
            version='2025-06-18'
        return dict(protocolVersion=version,capabilities={'tools':{}},
                    serverInfo={'name':'cve-watch','version':'4.0'})
    if method=='ping':
        return {}
    if method=='tools/list':
        return {'tools':TOOLS}
    if method=='tools/call':
        result=call(params.get('name'),params.get('arguments',{}))
        return {'content':[{'type':'text','text':json.dumps(result)}]}
    raise LookupError()


if __name__=='__main__':
    storage.init()
    for line in sys.stdin:
        reply={'jsonrpc':'2.0','id':None}
        try:
            request=json.loads(line)
            if not isinstance(request,dict) or request.get('jsonrpc')!='2.0':
                reply['error']=dict(code=-32600,message='Invalid request')
            elif 'id' not in request:
                continue
            else:
                reply['id']=request['id']
                reply['result']=dispatch(request)
        except json.JSONDecodeError:
            reply['error']=dict(code=-32700,message='Parse error')
        except LookupError:
            reply['error']=dict(code=-32601,message='Method not found')
        except (AttributeError,TypeError,ValueError):
            reply['error']=dict(code=-32602,message='Invalid tool or parameters')
        except Exception:
            reply['error']=dict(code=-32603,message='Local data unavailable')
        print(json.dumps(reply),flush=True)
