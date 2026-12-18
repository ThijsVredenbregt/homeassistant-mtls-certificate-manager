from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import threading

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from .store import Store, NGINX
from .worker import Automation
from .deploy import INCLUDE
from .pki import Problem
from .mqtt import Publisher

STATIC = Path(__file__).resolve().parents[1] / "static"
MAX = 4 * 1024 * 1024


def create(dbfile, options):
    store = Store(dbfile)
    broker = Publisher(options, store)

    worker = Automation(options, store, broker)

    @asynccontextmanager
    async def lifespan(app):
        if broker.enabled:
            threading.Thread(target=broker.run, daemon=True).start()
        threading.Thread(target=worker.run, daemon=True).start()
        yield
        worker.stop.set()
        worker.changed.set()
        broker.stop.set()
        broker.changed.set()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.worker = worker
    broker.automation = worker

    @app.middleware("http")
    async def ingress(req: Request, call_next):
        if (
            not req.client
            or req.client.host != "172.30.32.2"
            or not req.headers.get("x-remote-user-id")
        ):
            return Response(status_code=403)
        if req.method != "GET" and (
            req.headers.get("x-mtls-action") != "1"
            or req.headers.get("content-type", "").split(";")[0] != "application/json"
            or req.headers.get("sec-fetch-site") == "cross-site"
        ):
            return Response(status_code=403)
        res = await call_next(req)
        res.headers["Cache-Control"] = "no-store"
        res.headers["X-Content-Type-Options"] = "nosniff"
        res.headers["Referrer-Policy"] = "no-referrer"
        res.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
        )
        return res

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/app.js")
    def js():
        return FileResponse(STATIC / "app.js", media_type="application/javascript")

    @app.get("/app.css")
    def css():
        return FileResponse(STATIC / "app.css", media_type="text/css")

    @app.get("/api/state")
    def state():
        return {
            "state": store.snapshot(),
            "mqtt": broker.status,
            "nginx": INCLUDE if worker.auto else NGINX,
            "auto": worker.auto,
            "sync": worker.status,
            "copies": store.backups(),
            "alerts": worker.notice_status,
            "version": os.environ.get("APP_VERSION") or None,
        }

    @app.post("/api/action")
    async def action(req: Request):
        raw = bytearray()
        async for part in req.stream():
            if len(raw) + len(part) > MAX:
                return JSONResponse({"error": "Bestand te groot (max. 4 MiB)."}, 413)
            raw.extend(part)
        try:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError()
            if worker.auto and payload.get("op") == "confirm":
                raise Problem("Automatische controle staat aan.")
            uid = req.headers["x-remote-user-id"]
            user = (req.headers.get("x-remote-user-name") or uid)[:80]
            result = await run_in_threadpool(store.act, payload, user)
        except Problem as ex:
            return JSONResponse({"error": str(ex)}, 400)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return JSONResponse(
                {"error": "Controleer de invoer en het bestandsformaat."}, 400
            )
        except Exception:
            return JSONResponse(
                {"error": "Actie mislukt. Controleer de status en opslag."}, 500
            )
        if payload["op"] not in ("backup", "publish", "archive"):
            broker.changed.set()
        if payload["op"] == "retry":
            intent = store.runtime("intent", {})
            if intent.get("attempts", 0) >= 3:
                intent.update(attempts=0, last=0)
                store.remember("intent", intent)
        if payload["op"] not in ("backup", "publish", "archive"):
            if worker.auto and payload["op"] in ("init", "restore", "revoke", "retry"):
                worker.report("working", "De app controleert de NGINX-koppeling.")
            worker.changed.set()
        if result:
            data, filename = result
            return Response(
                data,
                media_type="application/octet-stream",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        return {"ok": True}

    return app
