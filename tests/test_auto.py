"""Integration with a real ephemeral NGINX. Only /addons and /core are simulated."""

import os
from pathlib import Path
import tempfile, unittest, sys, ssl, subprocess, socket, sqlite3, time
from unittest.mock import patch
import secrets
from datetime import timedelta
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.serialization import pkcs12

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mtls"))
from server import deploy, pki
from server.web import create
from server.store import NGINX


class Auto(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.base = Path(dir.name)
        self.hosts = self.base / "nginx" / "proxy_host"
        self.hosts.mkdir(parents=True)
        self.dir = self.base / "mtls"
        self.w = create(self.base / "test.sqlite", {}).state.worker
        self.w.base = self.base
        self.store = self.w.store
        self.pw = secrets.token_urlsafe(24)
        self.exp = secrets.token_urlsafe(20)
        self.act("init", name="Test")
        self.mock = patch.object(
            deploy, "supervisor", return_value=dict(slug=deploy.SLUG, state="started")
        )
        self.api = self.mock.start()
        self.addCleanup(self.mock.stop)

    def act(self, op, **kw):
        return self.store.act(dict(op=op, password=self.pw, **kw), "tester")

    def make(self, name):
        blob, _ = self.act(
            "issue", device=name, owner="Test", days=730, export=self.exp
        )
        return self.store.snapshot()["devices"][0]["serial"], blob

    def host(self):
        (self.hosts / "1.conf").write_text(
            "server {\n server_name ha.example.org;\n" + deploy.INCLUDE + "\n}"
        )

    def test_safeguards(self):
        self.w.sync()
        self.assertEqual(self.w.status["code"], "setup")
        self.assertEqual(
            set(i.name for i in self.dir.iterdir()),
            {"ca.crt", "clients.crl", "ha-mtls.conf"},
        )
        old = self.store.material()
        signed, _ = self.make("Mobile")
        self.act("revoke", serial=signed)
        self.w.sync()
        with self.assertRaises(deploy.Blocked):
            deploy.install(self.base, old, lambda _: None)
        with self.assertRaises(deploy.Blocked):
            deploy.install(self.base, pki.setup("Foreign", self.pw), lambda _: None)
        (self.dir / "ha-mtls.conf").write_text("Own content")
        self.w.attempt()
        self.assertEqual(self.w.status["code"], "error")
        self.assertEqual((self.dir / "ha-mtls.conf").read_text(), "Own content")
        ca = self.dir / "ca.crt"
        ca.unlink()
        ca.symlink_to(self.base / "other")
        self.w.attempt()
        self.assertEqual(self.w.status["code"], "error")
        self.assertFalse((self.base / "other").exists())
        self.assertFalse(
            any("restart" in call.args[0] for call in self.api.call_args_list)
        )

    def test_retry(self):
        self.host()
        with patch.object(deploy, "probe", return_value=True):
            self.w.sync()
        sn, _ = self.make("Phone")
        self.act("revoke", serial=sn)
        with (
            patch.object(deploy, "restart", side_effect=TimeoutError()) as rest,
            patch.object(deploy, "probe", return_value=False),
        ):
            self.w.attempt()
            self.w.attempt()
            self.assertEqual(rest.call_count, 1)
            self.assertEqual(self.w.status["code"], "error")
            self.assertEqual(self.store.snapshot()["applied"], 1)
            self.w.alerts()
            self.assertIn("persistent_notification/create", self.api.call_args.args[0])
            rec = self.store.runtime("intent")
            rec.update(last=0)
            self.store.remember("intent", rec)
        with patch.object(deploy, "probe", side_effect=[False, True]):
            self.w.sync()
            self.w.sync()
            self.w.alerts()
            self.assertIn("persistent_notification/dismiss", self.api.call_args.args[0])
            self.assertEqual(self.store.snapshot()["applied"], 2)
            self.assertEqual(
                len(
                    [
                        c
                        for c in self.api.call_args_list
                        if c.args[0] == "/addons/" + deploy.SLUG + "/restart"
                    ]
                ),
                1,
            )

    def test_lost_restart_response(self):
        self.host()
        with patch.object(deploy, "probe", return_value=True):
            self.w.sync()
        sn, _ = self.make("Phone")
        self.act("revoke", serial=sn)
        with (
            patch.object(deploy, "restart", side_effect=TimeoutError()) as rest,
            patch.object(deploy, "probe", return_value=True),
        ):
            self.w.attempt()
            self.assertEqual(self.w.status["code"], "error")
            rec = self.store.runtime("intent")
            rec.update(last=0)
            self.store.remember("intent", rec)
            self.w.sync()
            self.assertEqual(rest.call_count, 1)
            self.assertEqual(self.w.status["code"], "ok")

    def test_auto_backups_and_alerts(self):
        for i in range(5):
            self.make(str(i))
        with sqlite3.connect(self.store.path) as db:
            rows = db.execute("SELECT body FROM snapshots ORDER BY id").fetchall()
            self.assertEqual(len(rows), 5)
            self.assertEqual(len(pki.restore(rows[-1][0], self.pw)["devices"]), 5)
        item = self.store.backups()[0]
        archive, _ = self.act("archive", archive=item["id"])
        self.assertEqual(archive.decode(), rows[-1][0])
        future = pki.now() + timedelta(days=718)
        with patch.object(pki, "now", return_value=future):
            self.w.alerts()
            self.w.alerts()
        self.assertEqual(self.api.call_count, 1)
        self.assertIn("14 dag", self.api.call_args.args[1]["message"])

    def test_manual_legacy(self):
        (self.hosts / "1.conf").write_text(NGINX)
        self.w.sync()
        self.assertEqual(self.w.status["code"], "legacy")
        sn, _ = self.make("Phone")
        self.act("revoke", serial=sn)
        self.w.sync()
        self.w.sync()
        self.assertEqual(self.w.status["code"], "legacy")
        self.assertNotEqual(self.store.snapshot()["applied"], 2)
        self.assertEqual(
            len([c for c in self.api.call_args_list if "restart" in c.args[0]]), 1
        )

    @unittest.skipUnless(os.getenv("NGINX_BIN"), "Set NGINX_BIN")
    def test_proxy(self):
        self.w.sync()
        self.host()
        self.assertEqual(deploy.targets(self.base), (["ha.example.org"], False))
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
                "/CN=ha.example.org",
                "-addext",
                "subjectAltName=DNS:ha.example.org",
                "-keyout",
                "tls.key",
                "-out",
                "tls.crt",
            ],
            cwd=self.base,
            check=True,
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = sock.getsockname()

        def ctx(bundle=None):
            context = ssl.create_default_context(cafile=str(self.base / "tls.crt"))
            if bundle:
                key, certificate, _ = pkcs12.load_key_and_certificates(
                    bundle, self.exp.encode()
                )
                file = self.base / "test.pem"
                file.write_bytes(
                    certificate.public_bytes(ser.Encoding.PEM)
                    + key.private_bytes(
                        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                    )
                )
                context.load_cert_chain(file)
                file.unlink()
            return context

        def request(bundle=None):
            with socket.create_connection(addr, timeout=3) as sock:
                with ctx(bundle).wrap_socket(
                    sock, server_hostname="ha.example.org"
                ) as tls:
                    tls.sendall(
                        b"GET / HTTP/1.1\r\nHost: ha.example.org\r\nConnection: close\r\n\r\n"
                    )
                    return int(tls.recv(100).split()[1])

        cfg = """daemon off;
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
   server_name ha.example.org;
   ssl_certificate tls.crt;
   ssl_certificate_key tls.key;
   include proxy.inc;
   location / {return 200 'ok';}
 }
}"""
        (self.base / "nginx.conf").write_text(cfg.replace("PORT", str(addr[1])))
        self.proc = None

        def stop():
            if self.proc is not None:
                self.proc.terminate()
                self.proc.wait(timeout=6)

        self.addCleanup(stop)

        def spawn():
            stop()
            (self.base / "proxy.inc").write_text(
                (self.dir / "ha-mtls.conf")
                .read_text()
                .replace("/config/mtls/", str(self.dir) + "/")
            )
            self.proc = subprocess.Popen(
                [
                    os.environ["NGINX_BIN"],
                    "-e",
                    "stderr",
                    "-p",
                    str(self.base) + "/",
                    "-c",
                    "nginx.conf",
                ]
            )
            for _ in range(70):
                try:
                    self.assertEqual(request(), 403)
                    return
                except ConnectionRefusedError:
                    time.sleep(0.03)
            self.fail("NGINX did not start")

        spawn()
        one, first = self.make("First")
        _, second = self.make("Second")
        real = deploy.probe

        def backend(domain, tag, address):
            return real(domain, tag, addr, ctx())

        with (
            patch.object(deploy, "probe", side_effect=backend),
            patch.object(deploy, "restart", side_effect=spawn) as restart,
        ):
            self.w.sync()
            self.assertEqual(self.w.status["code"], "ok")
            self.assertFalse(real("ha.example.org", "wrong", addr, ctx()))
            self.assertEqual(request(first), 200)
            self.assertEqual(request(second), 200)
            self.assertEqual(restart.call_count, 0)
            self.act("revoke", serial=one)
            self.w.sync()
            self.w.sync()
            self.w.sync()
            self.assertEqual(restart.call_count, 1)
            self.assertEqual(request(first), 400)
            self.assertEqual(request(second), 200)
            self.assertEqual(request(), 403)
            self.assertEqual(self.w.status["code"], "ok")
            self.assertEqual(self.store.snapshot()["applied"], 2)


if __name__ == "__main__":
    unittest.main()
