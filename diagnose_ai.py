"""Print nonsecret local AI configuration and prerequisites."""
import os
import shutil
import socket

model=os.environ.get('CVE_WATCH_OLLAMA_MODEL','')
print('Provider: Ollama (optional, local)')
print('Model:',model or 'not configured')
print('Endpoint: http://127.0.0.1:11434/api/generate')
print('Ollama executable:',shutil.which('ollama') or 'not found')
try:
    with socket.create_connection(('127.0.0.1',11434),timeout=1):
        print('Local endpoint: reachable')
except OSError:
    print('Local endpoint: unreachable')
print('Requirements: local Ollama service, installed model, CVE_WATCH_OLLAMA_MODEL set before launch')
