import os
import sys
import webbrowser
import threading
import time
import argparse

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from client_ui.client_app import app, socketio
#tek seferligine tarayicida adresi acar
def open_browser(port):
    time.sleep(1.2)
    try:
        webbrowser.open(f"http://localhost:{port}")
    except Exception:
        pass

if __name__ == '__main__':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="Güvenli Haberleşme İstemci Web Arayüzü")
    parser.add_argument("--port", type=int, default=5001, help="Web arayüz portu (varsayılan: 5001)")
    args = parser.parse_args()

    print("=" * 60)
    print("  [ISTEMCI ARAYUZU] Guvenli Haberlesme Istemci Paneli")
    print(f"  Tarayicida aciliyor: http://localhost:{args.port}")
    print(f"   veya baska port icin: python run_client_ui.py --port {args.port + 1})")
    print("=" * 60)

    threading.Thread(target=open_browser, args=(args.port,), daemon=True).start()
    socketio.run(app, host='0.0.0.0', port=args.port, debug=False, allow_unsafe_werkzeug=True)
