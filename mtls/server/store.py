"""Write access is serialized across request workers; SQLite commits before download."""

from contextlib import closing
from collections import deque
import io
import json
import sqlite3
import threading
import hashlib
import time
import zipfile

from . import pki

NGINX = """ssl_client_certificate /config/mtls/ca.crt;
ssl_verify_client on;
ssl_verify_depth 1;
ssl_crl /config/mtls/clients.crl;"""


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.failures = deque()
        with closing(sqlite3.connect(path)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS vault(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)"
            )

            db.execute(
                "CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY, at TEXT, body TEXT)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS runtime(k TEXT PRIMARY KEY, v TEXT)")

    def runtime(self, k, default=None):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT v FROM runtime WHERE k=?", (k,)).fetchone()
            return json.loads(row[0]) if row else default

    def remember(self, k, value):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO runtime VALUES (?,?)", (k, json.dumps(value))
            )

    def backups(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [
                dict(id=row[0], at=row[1])
                for row in db.execute(
                    "SELECT id,at FROM snapshots ORDER BY id DESC LIMIT 5"
                )
            ]

    def material(self):
        with closing(sqlite3.connect(self.path)) as db:
            state = self.load(db)
            if state:
                return {k: state[k] for k in ("ca", "crl", "number", "devices")}

    def verified(self, tag):
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            s = self.load(db)
            if hashlib.sha256((s["ca"] + s["crl"]).encode()).hexdigest() != tag:
                return False
            if s.get("verified") != tag or s["applied"] != s["number"]:
                s["applied"] = s["number"]
                s["verified"] = tag
                s["events"] = [
                    dict(
                        at=pki.iso(pki.now()),
                        user="Supervisor",
                        op="sync",
                        detail="CRL " + str(s["number"]),
                    )
                ] + s["events"][:999]
                db.execute("UPDATE vault SET body=? WHERE id=1", (json.dumps(s),))
            return True

    @staticmethod
    def load(db):
        rec = db.execute("SELECT body FROM vault WHERE id=1").fetchone()
        return json.loads(rec[0]) if rec else None

    def snapshot(self):
        with closing(sqlite3.connect(self.path)) as db:
            state = self.load(db)
            return pki.public(state) if state else None

    def act(self, payload, actor):
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            while self.failures and self.failures[0] < time.monotonic() - 60:
                self.failures.popleft()
            if len(self.failures) >= 5:
                raise pki.Problem("Te veel pogingen. Wacht een minuut.")
            db.execute("BEGIN IMMEDIATE")
            state = self.load(db)
            try:
                return self.change(payload, actor, db, state)
            except pki.BadPassword:
                self.failures.append(time.monotonic())
                raise

    def change(self, q, actor, db, state):
        op = q.get("op")
        pw = q.get("password", "")
        if not isinstance(pw, str) or len(pw) > 128:
            raise pki.Problem("Ongeldig wachtwoord.")
        result, subject = None, ""
        if state is None:
            if op == "init":
                state = pki.setup(q.get("name"), pw)
            elif op == "restore":
                state = pki.restore(q.get("backup"), pw)
            else:
                raise pki.Problem("Stel eerst de CA in.")
        elif op == "publish":
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                archive.writestr("ca.crt", state["ca"])
                archive.writestr("clients.crl", state["crl"])
            subject = "CRL " + str(state["number"])
            result = (data.getvalue(), f"nginx-mtls-{state['number']}.zip")
        else:
            if op not in (
                "issue",
                "renew",
                "revoke",
                "backup",
                "confirm",
                "retry",
                "archive",
            ):
                raise pki.Problem("Deze actie is niet beschikbaar. Vernieuw de pagina.")
            key = pki.unlock(state, pw)
            if op in ("issue", "renew"):
                if q.get("export") == pw:
                    raise pki.Problem("Kies voor het apparaat een ander wachtwoord.")
                previous = q.get("serial") if op == "renew" else None
                if op == "renew" and not previous:
                    raise pki.Problem("Selecteer een apparaat.")
                dev, bundle = pki.issue(
                    state,
                    key,
                    q.get("device"),
                    q.get("owner"),
                    q.get("days"),
                    q.get("export"),
                    previous,
                )
                subject = dev["device"] + " · " + dev["serial"][-8:]
                result = (bundle, f"client-{dev['serial'][-8:]}.p12")
            elif op == "revoke":
                pki.revoke(state, key, q.get("serial"))
                subject = (
                    pki.get_device(state, q["serial"])["device"]
                    + " · "
                    + q["serial"][-8:]
                )
            elif op == "archive":
                idx = q.get("archive")
                if type(idx) is not int:
                    raise pki.Problem("Kies een reservekopie.")
                item = db.execute(
                    "SELECT at, body FROM snapshots WHERE id=?", (idx,)
                ).fetchone()
                if not item:
                    raise pki.Problem("Deze kopie is niet meer beschikbaar.")
                subject = item[0]
                result = (item[1].encode(), f"archief-{idx}.mtls")
            elif op == "confirm":
                if q.get("number") != state["number"]:
                    raise pki.Problem(
                        "De lijst is gewijzigd. Download de nieuwste versie."
                    )
                state["applied"] = state["number"]
                subject = "CRL " + str(state["number"])
        event = dict(at=pki.iso(pki.now()), user=actor, op=op, detail=subject)
        state["events"] = [event] + state["events"][:999]
        if op in ("init", "restore", "issue", "renew", "revoke"):
            db.execute(
                "INSERT INTO snapshots(at,body) VALUES (?,?)",
                (event["at"], pki.backup(state, pw)),
            )
            db.execute(
                "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT 5)"
            )
        if op == "backup":
            result = (
                pki.backup(state, pw).encode(),
                "backup-" + pki.now().strftime("%Y%m%d-%H%M%S") + ".mtls",
            )
        db.execute("INSERT OR REPLACE INTO vault VALUES (1, ?)", (json.dumps(state),))
        return result
