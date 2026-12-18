"""Optional, outbound-only MQTT discovery. Never accept commands on the broker."""

import json
import logging
import os
import re
import threading
from urllib.request import build_opener, ProxyHandler, Request, HTTPRedirectHandler
from paho.mqtt import client as mqtt


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def service():
    req = Request(
        "http://supervisor/services/mqtt",
        headers={"Authorization": "Bearer " + os.environ["SUPERVISOR_TOKEN"]},
    )
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=5) as r:
        data = json.load(r)
        return data.get("data", data)


def messages(state, prefix):
    ident = "mtls_" + state["ca"]["fingerprint"][:12].lower()
    base = "ha_mtls/" + ident
    devices = state["devices"]
    values = [
        (
            "active_certificates",
            "Geldig",
            sum(d["status"] in ("active", "soon") for d in devices),
        ),
        (
            "revoked_certificates",
            "Ingetrokken",
            sum(d["status"] == "revoked" for d in devices),
        ),
        (
            "expired_certificates",
            "Verlopen",
            sum(d["status"] == "expired" for d in devices),
        ),
        (
            "expiring_certificates",
            "Verloopt binnen 30 dagen",
            sum(d["status"] == "soon" for d in devices),
        ),
        (
            "crl_pending",
            "NGINX-versie in afwachting",
            int(state["number"] != state["applied"]),
        ),
        ("ca_expiration", "CA geldig tot", state["ca"]["expires"]),
    ]
    for d in devices:
        k = d["serial"].lower()
        if d["revoked"]:
            yield f"{prefix}/sensor/{ident}/{k}/config", ""
            yield f"{base}/{k}", ""
        else:
            values.append(
                (k, d["device"] + " · " + k[-6:] + " geldig tot", d["expires"])
            )
    for k, title, value in values:
        topic = base + "/" + k
        obj = dict(
            name=title,
            unique_id=ident + "_" + k,
            state_topic=topic,
            default_entity_id="sensor.mtls_" + k,
            expire_after=900,
            device=dict(
                identifiers=[ident],
                name="mTLS Certificate Manager",
                model="Clientcertificaten",
                manufacturer="Home Assistant lokaal",
            ),
        )
        if isinstance(value, str):
            obj["device_class"] = "timestamp"
        yield f"{prefix}/sensor/{ident}/{k}/config", json.dumps(obj)
        yield topic, str(value)


class Publisher:
    def __init__(self, options, store):
        self.enabled = options.get("mqtt", False)
        self.prefix = options.get("discovery_prefix", "homeassistant")
        self.store = store
        self.status = "wachten" if self.enabled else "uit"
        self.stop = threading.Event()
        self.changed = threading.Event()

    def send(self, state, cfg):
        if not re.fullmatch("[a-zA-Z0-9_-]+", self.prefix):
            raise ValueError("prefix")
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        if cfg.get("username"):
            client.username_pw_set(cfg["username"], cfg.get("password"))
        if cfg.get("ssl"):
            client.tls_set()
        client.connect_timeout = 6
        client.connect(cfg["host"], int(cfg["port"]), keepalive=30)
        client.loop_start()
        try:
            for topic, value in messages(state, self.prefix):
                info = client.publish(
                    topic, value, qos=1, retain=topic.endswith("/config") or not value
                )
                info.wait_for_publish(timeout=8)
                if not info.is_published():
                    raise TimeoutError()
        finally:
            client.disconnect()
            client.loop_stop()

    def run(self):
        while not self.stop.is_set():
            self.changed.clear()
            try:
                data = self.store.snapshot()
                if data:
                    worker = getattr(self, "automation", None)
                    if (
                        worker
                        and worker.auto
                        and (
                            worker.status["code"] != "ok"
                            or worker.status.get("number") != data["number"]
                        )
                    ):
                        data["applied"] = 0
                    self.send(data, service())
                    self.status = "verbonden"
            except Exception:
                self.status = "fout"
                logging.warning(
                    "MQTT-publicatie mislukt. Controleer broker, Supervisor-service en prefix."
                )
            self.changed.wait(60 if self.status == "fout" else 300)
