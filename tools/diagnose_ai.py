"""Show the actual CLI and API selection without exposing credentials."""
import os
import shutil
import sqlite3

import ai_service
import ollama_cve
import storage


def main():
    print('Provider: local Ollama')
    print(f'Endpoint: http://{ollama_cve.HOST}:{ollama_cve.PORT}/api/chat')
    print('CLI:',shutil.which('ollama') or 'not installed')
    configured = os.environ.get('CVE_WATCH_MODEL','')
    if storage.DB.exists():
        try:
            configured,_ = ai_service.settings()
        except sqlite3.Error:
            print('Settings unavailable. Start Cyber Hub to initialize the database.')
    print('Preference:',configured or 'automatic')
    try:
        installed = ollama_cve.models()
        model = ollama_cve.choose(installed,configured)
        if not model:
            print('No installed local model. Install a model in Ollama first.')
            return 1
        ollama_cve.verify_model(model)
        print('Verified local model:',model)
        return 0
    except (RuntimeError,ValueError,OSError) as error:
        print('Unable to verify local model:',error)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
