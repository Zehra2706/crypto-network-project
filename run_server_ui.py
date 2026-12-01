import os
import sys
import webbrowser
import threading
import time

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server_ui.server_app import run_server_ui

def open_browser():
    time.sleep(1.2)
    try:
        webbrowser.open("http://localhost:5000")
    except Exception:
        pass

if __name__ == '__main__':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

    threading.Thread(target=open_browser, daemon=True).start()
    run_server_ui()
