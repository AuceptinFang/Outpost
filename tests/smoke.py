"""Run the embedded web server in isolation with an empty temporary database."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request


def smoke(binary):
    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, OUTPOST_PORT="0", OUTPOST_DATA_DIR=directory)
        with subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True) as process:
            try:
                line = process.stderr.readline().strip()
                if not line.startswith("Outpost http://127.0.0.1:"):
                    raise RuntimeError(line)
                base = line.split()[1]
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

                def get(path):
                    with client.open(base + path, timeout=5) as response:
                        assert response.status == 200
                        return response.read().decode()

                get("/healthz")
                stats = json.loads(get("/api/v1/overview"))
                assert stats["applications"] == stats["users"] == stats["devices"] == 0
                assert stats["audit_window_seconds"] == 1200
                assert Path(directory, "outpost.sqlite3").exists()
                assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', get("/"))
                assert assets and all(get(path) for path in assets)
                print("OK", stats, assets)
            finally:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    smoke(sys.argv[1] if len(sys.argv) > 1 else "target/debug/outpost-server")
