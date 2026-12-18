"""One worker. Never trust X-Forwarded-For for Ingress authentication."""

import json
import os
from pathlib import Path
import uvicorn

from .web import create

os.umask(0o077)
data = Path("/data")
options = json.loads((data / "options.json").read_text())
app = create(data / "manager.sqlite", options)
uvicorn.run(
    app,
    host="0.0.0.0",
    port=8099,
    proxy_headers=False,
    access_log=False,
    server_header=False,
    limit_concurrency=24,
)
