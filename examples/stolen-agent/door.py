"""The only way into the customer database: a small service that holds the
database and hands out a record only after spending an Archytan Lite
permission for that exact record. It works out the action and the record
from the request itself, never from what the caller says it was granted.

This is example code, kept short enough to read in a minute.
"""

import json
import sqlite3
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def redeem(gate, door_token, permission, action, record):
    """Spends the permission at the gate. Anything but a clear yes is a no."""
    body = {"token": permission, "action": action, "resource_type": "customer", "resource_id": record}
    request = urllib.request.Request(
        gate + "/v1/redeem", json.dumps(body).encode(),
        {"Authorization": "Bearer " + door_token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return 200 if json.load(answer).get("decision") == "ALLOW" else 403
    except urllib.error.HTTPError as error:
        return 429 if error.code == 429 else 403
    except (OSError, ValueError):
        return 503


def serve(database, gate, door_token, broken=False):
    """Returns a server on a free local port. `broken` skips the gate: the
    demo uses it to show that its checks can fail."""

    class Door(BaseHTTPRequestHandler):
        def do_GET(self):
            parts = self.path.strip("/").split("/")
            if parts == ["export"]:
                action, record = "customer.export", "all"
            elif len(parts) == 2 and parts[0] == "customers":
                action, record = "customer.read", parts[1]
            else:
                return self.answer(404, None)
            permission = self.headers.get("X-Permission", "")
            status = 200 if broken else 403 if not permission else redeem(gate, door_token, permission, action, record)
            if status != 200:
                return self.answer(status, None)
            with sqlite3.connect(database) as db:
                if action == "customer.export":
                    rows = db.execute("SELECT id, name, email FROM customers").fetchall()
                else:
                    rows = db.execute("SELECT id, name, email FROM customers WHERE id = ?", (record,)).fetchall()
            self.answer(200, rows)

        def answer(self, status, rows):
            body = json.dumps({"rows": rows or []}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    return ThreadingHTTPServer(("127.0.0.1", 0), Door)
