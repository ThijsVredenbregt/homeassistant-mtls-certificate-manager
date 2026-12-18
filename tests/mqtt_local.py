"""Publish discovery, state, and removal to an ephemeral local MQTT broker."""

import asyncio, socket, sys, time
from pathlib import Path
from amqtt.broker import Broker
from paho.mqtt import client as mqtt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mtls"))
from server.mqtt import Publisher


def test(port):
    received = []
    observer = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    observer.on_message = lambda c, u, m: received.append((m.topic, m.payload))
    observer.connect("127.0.0.1", port)
    observer.subscribe("#", qos=1)
    observer.loop_start()
    try:
        state = {
            "ca": {"fingerprint": "ABCD" * 16, "expires": "2036-12-17T00:00:00Z"},
            "number": 1,
            "applied": 0,
            "devices": [
                {
                    "serial": "DEADF00D",
                    "device": "Mobile",
                    "expires": "2028-12-17T00:00:00Z",
                    "revoked": None,
                    "status": "active",
                }
            ],
        }
        p = Publisher({}, None)
        cfg = {"host": "127.0.0.1", "port": port}
        p.send(state, cfg)
        state["devices"][0].update(revoked="2026-12-17T00:00:00Z", status="revoked")
        p.send(state, cfg)
        time.sleep(0.5)
        configs = [v for t, v in received if t.endswith("/deadf00d/config")]
        assert len(configs) == 2 and configs[0] and not configs[1], received
        assert any(
            t.endswith("/revoked_certificates") and v == b"1" for t, v in received
        )
        print("MQTT PASS", len(received))
    finally:
        observer.disconnect()
        observer.loop_stop()


async def main():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = {
        "listeners": {"default": {"type": "tcp", "bind": "127.0.0.1:" + str(port)}},
        "plugins": {
            "amqtt.plugins.authentication.AnonymousAuthPlugin": {
                "allow_anonymous": True
            }
        },
    }
    broker = Broker(cfg)
    await broker.start()
    try:
        await asyncio.to_thread(test, port)
    finally:
        await broker.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
