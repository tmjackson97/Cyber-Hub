"""Opt-in local diagnostics. Never include request content, URLs or exception messages."""
import os
import sys


def record(operation, error):
    if os.environ.get('CYBER_HUB_DIAGNOSTICS') != '1':
        return
    code = getattr(error,'code',None)
    status = str(code) if isinstance(code,int) and 100<=code<=599 else ''
    print('Cyber Hub',operation,type(error).__name__,status,file=sys.stderr)
