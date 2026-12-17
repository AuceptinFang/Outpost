"""Exercise the real server with isolated SQLite, Unix IPC and two local HTTP sinks."""

import base64
import hashlib
import hmac
import http.server
import json
import os
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/outpost-server"
received = []
online = threading.Event()


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        received.append((self.path, self.headers, body))
        self.send_response(200 if online.is_set() else 503)
        self.end_headers()


def wait(check):
    for _ in range(150):
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("audit condition timed out")


def start(env):
    proc = subprocess.Popen([BINARY], env=env, stderr=subprocess.PIPE, text=True)
    line = proc.stderr.readline().strip()
    assert line.startswith("Outpost http://127.0.0.1:"), line
    return proc, line.split()[1]


def stop(proc):
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=10) == 0
    logs = proc.stderr.read()
    assert "test-key" not in logs and "private-path" not in logs, logs


def api(path, data=None):
    req = urllib.request.Request(
        origin + path,
        data=None if data is None else json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-Outpost-Console": "1"},
    )
    with urllib.request.urlopen(req, timeout=4) as r:
        return json.loads(r.read() or b"null")


def audit():
    return api("/api/v1/audit")


def send_batch(path, ident):
    rows = []
    for action in ["allow", "deny"]:
        bucket = {
            "start": 1200,
            "seconds": 1200,
            "destination": "192.0.2.88",
            "user_id": 1,
            "action": action,
        }
        rows.append({"bucket": bucket, "packets": 2, "bytes": 120})
    raw = json.dumps({"id": ident * 32, "rows": rows, "dropped_packets": 1}).encode()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.sendall(struct.pack(">I", len(raw)) + raw)
        assert s.recv(1) == b"\1"


def verify():
    kinds = set()
    for path, headers, body in received:
        if path == "/private-path":
            ts = headers["X-Outpost-Timestamp"].encode()
            mac = hmac.new(b"test-key", ts + b"." + body, "sha256").hexdigest()
            assert headers["X-Outpost-Signature"] == "sha256=" + mac
            event = json.loads(body)
            assert event["event_id"] == headers["Idempotency-Key"]
            assert event["targets"] == ["192.0.2.88/32"]
            assert event["reason"] == "审计测试"
            assert (event["invalidated_at"] is None) == (
                event["event"] == "application.submitted"
            )
            kinds.add(event["event"])
        else:
            assert path == "/logstores/test-store/shards/lb"
            assert headers["Content-Type"] == "application/x-protobuf"
            assert headers["x-log-compresstype"] == "lz4"
            assert int(headers["x-log-bodyrawsize"]) > 0
            digest = hashlib.md5(body).hexdigest().upper()
            assert digest == headers["Content-MD5"]
            assert headers["x-log-signaturemethod"] == "hmac-sha256"
            canonical = "".join(
                f"{k.lower()}:{v}\n"
                for k, v in sorted(headers.items())
                if k.lower().startswith(("x-log-", "x-acs-"))
            )
            text = f"POST\n{digest}\napplication/x-protobuf\n{headers['Date']}\n{canonical}{path}"
            signature = hmac.new(b"test-key", text.encode(), "sha256").digest()
            assert (
                headers["Authorization"]
                == "LOG test-id:" + base64.b64encode(signature).decode()
            )
            kinds.add("sls")
    assert kinds == {"application.submitted", "application.revoked", "sls"}


with (
    tempfile.TemporaryDirectory() as tmp,
    http.server.HTTPServer(("127.0.0.1", 0), Receiver) as receiver,
):
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    root = Path(tmp)
    (root / "secret").write_text("test-key\n")
    endpoint = f"http://127.0.0.1:{receiver.server_port}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("OUTPOST_")}
    env.update(
        OUTPOST_PORT="0",
        OUTPOST_DATA_DIR=tmp,
        OUTPOST_WEBHOOK_URL=endpoint + "/private-path",
        OUTPOST_WEBHOOK_SECRET_FILE=str(root / "secret"),
        OUTPOST_SLS_ENDPOINT=endpoint,
        OUTPOST_SLS_LOGSTORE="test-store",
        OUTPOST_SLS_ACCESS_KEY_ID="test-id",
        OUTPOST_SLS_ACCESS_KEY_SECRET_FILE=str(root / "secret"),
    )
    incomplete = subprocess.run(
        [BINARY],
        check=False,
        env={**env, "OUTPOST_SLS_LOGSTORE": ""},
        capture_output=True,
        timeout=5,
    )
    assert incomplete.returncode != 0 and b"test-key" not in incomplete.stderr
    proc, origin = start(env)
    try:
        for path in ["/healthz", "/livez", "/readyz"]:
            api(path)
        assert audit()["pending"] == 0
        try:
            api(
                "/api/v1/applications",
                {
                    "targets": "127.0.0.1",
                    "reason": "invalid",
                    "hours": 1,
                    "accepted_version": "v1",
                },
            )
            raise AssertionError("invalid rule accepted")
        except urllib.error.HTTPError as e:
            assert e.code == 400
        assert audit()["pending"] == 0
        api(
            "/api/v1/applications",
            {
                "targets": "192.0.2.88",
                "reason": "审计测试",
                "hours": 1,
                "accepted_version": "v1",
            },
        )
        api("/api/v1/applications/1/revoke", {})
        for ident in ["a", "a", "b"]:
            send_batch(root / "outpost.audit.sock", ident)
        summary = audit()
        assert summary["dropped_packets"] == 2
        assert summary["pending"] == 8, summary
        assert len(summary["flows"]) == 2
        assert all(r["packets"] == 4 and r["bytes"] == 240 for r in summary["flows"])
        assert (
            len(api("/api/v1/audit?action=deny&user_id=1&dest_ip=192.0.2.88")["flows"])
            == 1
        )
        assert not api("/api/v1/audit?user_id=2")["flows"]
        wait(lambda: audit()["retrying"] == 8)
    finally:
        stop(proc)
    online.set()
    proc, origin = start(env)
    try:
        wait(lambda: audit()["pending"] == 0)
        verify()
        assert len(audit()["flows"]) == 2
        with sqlite3.connect(root / "outpost.sqlite3") as db:
            db.execute("DELETE FROM console_settings")
        try:
            api("/readyz")
            raise AssertionError("missing settings must fail readiness")
        except urllib.error.HTTPError as e:
            assert e.code == 503
        api("/livez")
    finally:
        stop(proc)
        receiver.shutdown()
print("Audit delivery, signing, deduplication, restart and readiness passed")
