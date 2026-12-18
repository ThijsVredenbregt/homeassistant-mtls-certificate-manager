import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mtls"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from update_crl import update
from server.web import create
from server.mqtt import messages
from server.store import NGINX


class Manager(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.root = Path(self.home.name)
        self.pw = secrets.token_urlsafe(24)
        self.exp = secrets.token_urlsafe(20)
        self.app = create(
            self.root / "s.sqlite", {"automatic": False, "notifications": False}
        )
        self.headers = {"X-Remote-User-Id": "admin", "X-MTLS-Action": "1"}
        self.c = self.client(self.app)
        self.post("init", name="Test CA")

    def client(self, app):
        return TestClient(app, headers=self.headers, client=("172.30.32.2", 10000))

    def post(self, op, expected=200, **body):
        res = self.c.post("/api/action", json={"op": op, "password": self.pw, **body})
        self.assertEqual(
            res.status_code,
            expected,
            res.text[:120] if res.status_code != expected else op,
        )
        return res.content

    def snapshot(self):
        return self.c.get("/api/state").json()["state"]

    def issue(self, name):
        return self.post("issue", device=name, owner="Test", days=730, export=self.exp)

    def test_install_new_crl(self):
        self.issue("Phone")
        issued = self.snapshot()["devices"][0]["serial"]
        first = self.root / "first.zip"
        first.write_bytes(self.post("publish"))
        with zipfile.ZipFile(first) as z:
            z.extractall(self.root)
        self.post("revoke", serial=issued)
        second = self.root / "second.zip"
        second.write_bytes(self.post("publish"))
        update(second, self.root)
        with self.assertRaises(ValueError):
            update(first, self.root)
        with self.assertRaises(ValueError):
            update(second, self.root)
        replacement = self.client(create(self.root / "foreign.sqlite", {}))
        self.c = replacement
        self.post("init", name="Foreign")
        other = self.root / "other.zip"
        other.write_bytes(self.post("publish"))
        with self.assertRaises(ValueError):
            update(other, self.root)

    def test_ingress(self):
        foreign = TestClient(
            self.app, headers={**self.headers, "X-Forwarded-For": "172.30.32.2"}
        )
        self.assertEqual(foreign.get("/api/state").status_code, 403)
        local = TestClient(self.app, client=("172.30.32.2", 123))
        self.assertEqual(local.get("/api/state").status_code, 403)
        self.assertEqual(
            local.post(
                "/api/action", headers={"X-Remote-User-Id": "test"}, json={}
            ).status_code,
            403,
        )
        self.assertEqual(
            self.c.post(
                "/api/action", headers={"Sec-Fetch-Site": "cross-site"}, json={}
            ).status_code,
            403,
        )
        self.assertEqual(self.c.get("/api/state").headers["cache-control"], "no-store")
        self.assertEqual(self.c.get("/docs").status_code, 404)
        self.post("init", 400, name="Bad")
        self.post("issue", 400, device="<x>", owner="Test", days=90, export=self.exp)
        self.post("issue", 400, device="test", owner="Test", days=90, export=self.pw)
        for i in range(5):
            self.post("backup", 400, password="bad")
        self.assertIn(b"minuut", self.post("backup", 400))

    def test_renew_restore(self):
        first = self.issue("Device")
        key, cert, _ = pkcs12.load_key_and_certificates(first, self.exp.encode())
        self.assertEqual(key.public_key(), cert.public_key())
        with self.assertRaises(ValueError):
            pkcs12.load_key_and_certificates(first, b"bad")
        old = self.snapshot()["devices"][0]["serial"]
        self.post("confirm", number=1)
        self.post("renew", serial=old, days=365, export=self.exp)
        second = self.snapshot()["devices"][0]
        self.assertEqual(second["previous"], old)
        self.assertEqual(self.snapshot()["devices"][1]["status"], "active")
        self.post("revoke", serial=old)
        self.post("confirm", 400, number=1)
        self.post("revoke", 400, serial=old)
        self.assertEqual(self.snapshot()["number"], 2)
        b = self.post("backup").decode()
        self.post("restore", 400, backup=b)
        for secret in (self.pw, self.exp, "PRIVATE KEY", '"secret"'):
            self.assertNotIn(secret, json.dumps(self.snapshot()))
            self.assertNotIn(secret, b)
        self.c = self.client(create(self.root / "new.sqlite", {}))
        self.post("restore", 400, backup=b, password="wrong")
        self.post("restore", 400, backup=b[:-15] + "B" * 15)
        self.post("restore", backup=b)
        self.assertEqual(self.snapshot()["applied"], 0)
        self.assertEqual(self.snapshot()["devices"][1]["status"], "revoked")
        self.assertEqual(self.snapshot()["devices"][0]["status"], "active")
        self.issue("Tablet")
        self.assertNotIn(self.pw.encode(), (self.root / "s.sqlite").read_bytes())

    def test_p12_imports_on_apple(self):
        # macOS/iOS reject PBES2/AES + HMAC-SHA256 bundles (OSStatus -26276).
        bundle = self.issue("Mac")
        des3_pbe = bytes.fromhex("060a2a864886f70d010c0103")  # 1.2.840.113549.1.12.1.3
        sha1 = bytes.fromhex("06052b0e03021a")  # 1.3.14.3.2.26
        pbes2 = bytes.fromhex("06092a864886f70d01050d")  # 1.2.840.113549.1.5.13
        self.assertEqual(bundle.count(des3_pbe), 2)  # cert bag and key bag
        self.assertIn(sha1, bundle)
        self.assertNotIn(pbes2, bundle)
        key, cert, _ = pkcs12.load_key_and_certificates(bundle, self.exp.encode())
        self.assertEqual(key.public_key(), cert.public_key())

    def test_export_and_discovery(self):
        self.issue("Mobile")
        state = self.snapshot()
        sn = state["devices"][0]["serial"]
        self.post("revoke", serial=sn)
        files = zipfile.ZipFile(io.BytesIO(self.post("publish")))
        self.assertEqual(sorted(files.namelist()), ["ca.crt", "clients.crl"])
        ca = x509.load_pem_x509_certificate(files.read("ca.crt"))
        crl = x509.load_pem_x509_crl(files.read("clients.crl"))
        self.assertTrue(crl.is_signature_valid(ca.public_key()))
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(int(sn, 16)))
        discovery = dict(messages(state, "homeassistant"))
        deleted = dict(messages(self.snapshot(), "homeassistant"))
        k = next(t for t in discovery if t.endswith("/" + sn.lower() + "/config"))
        self.assertEqual(json.loads(discovery[k])["device_class"], "timestamp")
        self.assertEqual(deleted[k], "")
        self.assertNotIn("PRIVATE", str(discovery))

    def test_version(self):
        root = Path(__file__).resolve().parents[1]
        config = (root / "mtls/config.yaml").read_text()
        version = re.search(r'^version: "([^"]+)"$', config, re.M)[1]
        package = json.loads((root / "mtls/frontend/package.json").read_text())
        readme = (root / "README.md").read_text()
        self.assertEqual(package["version"], version)
        self.assertIn(f"Versie {version} ·", readme)
        app = (root / "mtls/frontend/src/app.tsx").read_text()
        self.assertIsNone(re.search(r"\bv\d+\.\d+\.\d+", app))
        with patch.dict(os.environ, {"APP_VERSION": version}):
            self.assertEqual(self.c.get("/api/state").json()["version"], version)
        with patch.dict(os.environ, {"APP_VERSION": ""}):
            self.assertIsNone(self.c.get("/api/state").json()["version"])

    @unittest.skipUnless(
        os.environ.get("NGINX_BIN"), "Set NGINX_BIN to a local nginx binary"
    )
    def test_nginx(self):
        def client(name):
            key, cert, _ = pkcs12.load_key_and_certificates(
                self.issue(name), self.exp.encode()
            )
            fn = self.root / (name + ".pem")
            fn.write_bytes(
                cert.public_bytes(ser.Encoding.PEM)
                + key.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                )
            )
            return fn

        def deploy():
            zipfile.ZipFile(io.BytesIO(self.post("publish"))).extractall(self.root)

        def request(cert=None):
            ctx = ssl.create_default_context(cafile=str(self.root / "tls.crt"))
            if cert:
                ctx.load_cert_chain(cert)
            with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname="localhost") as tls:
                    tls.sendall(
                        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    )
                    return tls.recv(100).split()[1]

        one = client("One")
        sn = self.snapshot()["devices"][0]["serial"]
        two = client("Two")
        deploy()
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-x509",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-keyout",
                "tls.key",
                "-out",
                "tls.crt",
            ],
            cwd=self.root,
            check=True,
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        (self.root / "nginx.conf").write_text(
            """
daemon off;
pid nginx.pid;
error_log stderr error;
events {}
http {
 access_log off;
 client_body_temp_path body;
 proxy_temp_path proxy;
 fastcgi_temp_path fastcgi;
 scgi_temp_path scgi;
 uwsgi_temp_path uwsgi;
 server {
   listen 127.0.0.1:PORT ssl;
   server_name localhost;
   ssl_certificate tls.crt;
   ssl_certificate_key tls.key;
   DIRECTIVES
   location / {return 200 'ok';}
 }
}""".replace("PORT", str(port)).replace(
                "DIRECTIVES", NGINX.replace("/config/mtls/", "")
            )
        )
        cmd = [
            os.environ["NGINX_BIN"],
            "-e",
            "stderr",
            "-p",
            str(self.root) + "/",
            "-c",
            "nginx.conf",
        ]
        for before in (True, False):
            proc = subprocess.Popen(cmd)
            try:
                for i in range(50):
                    try:
                        self.assertEqual(request(two), b"200")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.04)
                else:
                    self.fail("nginx failed to start")
                self.assertEqual(request(), b"400")
                self.assertEqual(request(one), b"200" if before else b"400")
                if before:
                    self.post("revoke", serial=sn)
                    deploy()
                    self.assertEqual(request(one), b"200")
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
