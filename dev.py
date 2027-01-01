"""Local development launcher. Restart only after a valid source change."""
import subprocess
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parent
files = [root / name for name in ('cve_watch.py', 'storage.py', 'index_db.py', 'sync_nvd.py','sync_lock.py','ui.py','dashboard.css','dashboard.js','technical.py','research_export.py','workspace.py','ai_service.py','ollama_cve.py','ai_routes.py','ai_ui.py','evidence.py','news.py','source_registry.py','news_sync.py','article_reader.py','diagnostics.py','overview.py','overview.css')]


def snapshot():
    return [file.stat().st_mtime_ns for file in files]


if __name__ == '__main__':
    process = None
    previous = None
    try:
        while True:
            current = snapshot()
            if current != previous:
                previous = current
                try:
                    for file in files:
                        if file.suffix!='.py': continue
                        compile(file.read_bytes(), str(file), 'exec')
                except SyntaxError as error:
                    print(error)
                else:
                    if process:
                        process.terminate()
                        process.wait()
                    # Use UTF-8 for terminal output even on legacy Windows code pages.
                    process = subprocess.Popen([sys.executable, '-X', 'utf8', files[0], '--no-browser'])
            if process and process.poll() is not None:
                sys.exit(process.returncode)
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        if process:
            process.terminate()
            process.wait()
