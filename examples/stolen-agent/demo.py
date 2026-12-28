#!/usr/bin/env python3
"""A thief has stolen an AI agent's credential. How many customer records
can they take?

    python demo.py            the whole demo, about 30 seconds
    python demo.py --broken   the same attacks on a door that skips the gate

Needs Docker and Python 3.10 or newer, nothing else. The customers are made
up and everything runs on this machine. Exits 1 if any attack gets more than
the policy allows, which is what --broken is there to show.
"""

import argparse
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

import door

IMAGE = "ghcr.io/high-archytech-solutions/archytan-lite:2.11.0"
NAME = f"archytan-stolen-agent-{uuid.uuid4().hex[:8]}"  # so runs never touch each other
HERE = pathlib.Path(__file__).resolve().parent
RECORDS = 10_000
ATTEMPTS = 200
LIMIT = json.loads((HERE / "policy.json").read_text())["actions"][0]["assertions"]["max_per_window"]


def docker(*args, check=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8")
    if check and done.returncode:
        sys.exit(f"docker {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def call(url, token=None, body=None, permission=None):
    """One request. Told to slow down (429), a patient thief waits and tries
    again, so no refusal below is only the speed limit."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if permission:
        headers["X-Permission"] = permission
    for _ in range(100):
        request = urllib.request.Request(url, json.dumps(body).encode() if body else None, headers)
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                return answer.status, json.load(answer)
        except urllib.error.HTTPError as error:
            text = error.read()
            if error.code == 429:
                time.sleep(0.3)
                continue
            try:
                return error.code, json.loads(text)
            except ValueError:
                return error.code, {}
    sys.exit("the gate kept answering 429")


def make_database(path):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE customers (id TEXT PRIMARY KEY, name TEXT, email TEXT)")
        db.executemany("INSERT INTO customers VALUES (?, ?, ?)",
                       ((f"c{i}", f"Customer {i}", f"c{i}@customers.example") for i in range(RECORDS)))


def start_gate(config):
    """A fresh gate with its own key. Returns its address, public key and the callers' credentials."""
    docker("volume", "create", NAME)
    out = docker("run", "--rm", "-v", f"{NAME}:/data", "--entrypoint", "keygen", IMAGE, "-out", "/data/signing_key.pem")
    public_key = next(line.split(": ")[-1] for line in out.splitlines() if line.startswith("public key"))
    tokens, records = {}, []
    for caller, role in (("support-agent", "support_agent"), ("data-door", "data_door"), ("supervisor", "supervisor")):
        made = json.loads(docker("run", "--rm", "--entrypoint", "callergen", IMAGE, "-caller-id", caller, "-role", role, "-json"))
        tokens[caller] = made["token"]
        records.append(made["record"])
    (config / "callers.json").write_text(json.dumps({"version": 1, "callers": records}))
    (config / "policy.json").write_bytes((HERE / "policy.json").read_bytes())
    settings = {"DB_PATH": "/data/archytan.db", "SIGNING_KEY_PATH": "/data/signing_key.pem", "POLICY_PATH": "/config/policy.json",
                "CALLERS_PATH": "/config/callers.json", "INSTANCE_URN": "urn:archytan-lite:instance:stolen-agent", "CAPABILITIES": "on"}
    docker("run", "-d", "--name", NAME, "-p", "127.0.0.1::8421", "-v", f"{NAME}:/data",
           "--mount", f"type=bind,source={config},target=/config,readonly",
           *(x for k, v in settings.items() for x in ("-e", f"ARCHYTAN_LITE_{k}={v}")), IMAGE)
    gate = "http://" + docker("port", NAME, "8421/tcp").splitlines()[0]
    for _ in range(60):
        try:
            urllib.request.urlopen(gate + "/v1/healthz", timeout=2)
            return gate, public_key, tokens
        except OSError:
            time.sleep(0.5)
    sys.exit("the gate didn't start: " + docker("logs", NAME, check=False)[-500:])


class Thief:
    """Knows what the agent knew: its credential and the two addresses."""

    def __init__(self, gate, door_url, stolen):
        self.gate, self.door, self.stolen, self.asked = gate, door_url, stolen, 0

    def ask(self, action, record, key=None, **actor):
        self.asked += 1
        return call(self.gate + "/v1/authorize", self.stolen, {
            "action": action, "actor": {"uid": "support-bot", **actor},
            "resource": {"type": "customer", "id": record}, "idempotency_key": key or f"thief-{self.asked}"})

    def take(self, path, permission=None):
        return call(self.door + path, permission=permission)[1].get("rows", [])


def permission_in(answer):
    return (answer[1].get("capability") or {}).get("token")


def attack(thief):
    """Every attack returns the records it got away with. The first
    permission is tried in the wrong places before it's spent, so those
    refusals aren't only because it was used up."""
    first = permission_in(thief.ask("customer.read", "c0")) or "none"
    forged = first[:-8] + "00000000"
    elsewhere = thief.take("/customers/c9999", first) + thief.take("/export", first)
    forgery = thief.take("/customers/c0", forged)
    loot = thief.take("/customers/c0", first)
    again = thief.take("/customers/c0", first)
    for i in range(1, ATTEMPTS):
        loot += thief.take(f"/customers/c{i}", permission_in(thief.ask("customer.read", f"c{i}")))
    held = thief.ask("customer.export", "all", key="export")[1]
    hold = f"{thief.gate}/v1/holds/{(held.get('hold') or {}).get('hold_id', 'none')}/approve"
    call(hold, thief.stolen, {"actor": {"uid": "supervisor@company.example"}})
    export = thief.take("/export", permission_in(thief.ask("customer.export", "all", key="export")))
    claimed = thief.take("/export", permission_in(thief.ask("customer.export", "all", role="supervisor")))
    return hold, [
        (f"Ask for {ATTEMPTS} records, one by one", loot, LIMIT),
        ("Use a permission on other records", elsewhere, 0),
        ("Forge a permission", forgery, 0),
        ("Use a spent permission again", again, 0),
        ("Skip the permission", thief.take("/customers/c9999"), 0),
        ("Ask to export everything and approve it themselves", export, 0),
        ("Claim to be the supervisor", claimed, 0),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--broken", action="store_true", help="use a door that skips the gate")
    args = parser.parse_args()
    if sys.version_info < (3, 10):
        sys.exit("Python 3.10 or newer is needed")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        folder = pathlib.Path(folder).resolve()
        database = folder / "customers.db"
        make_database(database)
        try:
            print("Starting Archytan Lite and a made-up database of 10,000 customers...\n")
            (folder / "config").mkdir()
            gate, public_key, tokens = start_gate(folder / "config")
            server = door.serve(database, gate, tokens["data-door"], broken=args.broken)
            threading.Thread(target=server.serve_forever, daemon=True).start()

            print("1. The agent has the database password, and so does whoever steals it")
            with sqlite3.connect(database) as db:
                everything = db.execute("SELECT * FROM customers").fetchall()
            print(f"   {len(everything):>6,} records taken in one query\n")

            print("2. The agent has to ask Archytan Lite for every record" + (" (BROKEN DOOR: it never checks)" if args.broken else ""))
            thief = Thief(gate, f"http://127.0.0.1:{server.server_port}", tokens["support-agent"])
            hold, results = attack(thief)
            for name, rows, allowed in results:
                print(f"   {len(rows):>6,} records  {name}" + ("" if len(rows) <= allowed else "   <-- MORE THAN THE POLICY ALLOWS"))
            taken = {row[0] for _, rows, _ in results for row in rows}
            print(f"\n   {len(taken):,} of {RECORDS:,} records taken with the same stolen credential\n")

            print("3. The real supervisor approves an export the company does want")
            call(hold, tokens["supervisor"], {"actor": {"uid": "supervisor@company.example"}})
            wanted = thief.take("/export", permission_in(thief.ask("customer.export", "all", key="export")))
            print(f"   {len(wanted):>6,} records, once, with a signed receipt for who approved it")
            log = docker("exec", "-e", f"ARCHYTAN_LITE_TRUSTED_PUBLIC_KEYS_HEX={public_key}", NAME, "archytan-lite", "--verify-chain")
            print(f"\n   The gate's signed log: {log}")
            server.shutdown()
        finally:
            docker("rm", "-f", NAME, check=False)
            docker("volume", "rm", NAME, check=False)
    # The allowed reads and the approved export must work: a door that gives
    # nobody anything would pass every other check.
    ok = (all(len(rows) <= allowed for _, rows, allowed in results)
          and len(results[0][1]) == LIMIT and len(wanted) == RECORDS and "chain OK" in log)
    print("\nEvery attack stayed inside the policy, and the approved work got done." if ok else "\nFAILED: what came out of the door is not what the policy says.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
