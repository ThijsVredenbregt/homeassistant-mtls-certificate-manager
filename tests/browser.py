"""Playwright smoke test. No production bypass. Local Chromium talks to an isolated ASGI fixture."""

import os, sys, tempfile, secrets, threading, time, socket
from pathlib import Path
import uvicorn
from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mtls"))
from server.web import create

with tempfile.TemporaryDirectory() as td, sync_playwright() as pw:
    from server import deploy

    auto = not os.environ.get("TEST_MANUAL")
    app = create(Path(td) / "ui.sqlite", {"automatic": auto, "notifications": auto})
    w = app.state.worker
    w.base = Path(td)
    calls = []
    if auto:

        def mock(path, *args, **kw):
            calls.append(path)
            return dict(slug=deploy.SLUG, state="started")

        deploy.supervisor = mock
        deploy.probe = lambda *args: True
        hosts = w.base / "nginx" / "proxy_host"
        hosts.mkdir(parents=True)
        (hosts / "1.conf").write_text("server_name ha.example.org;\n" + deploy.INCLUDE)

    async def ingress(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = ("172.30.32.2", 10000)
            scope["headers"].append((b"x-remote-user-id", b"tester"))
            scope["path"] = scope["path"].removeprefix("/api/hassio_ingress/test")
        await app(scope, receive, send)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(
        uvicorn.Config(ingress, log_level="error", proxy_headers=False)
    )
    threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True).start()
    while not server.started:
        time.sleep(0.02)
    b = pw.chromium.launch(
        executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"),
        args=["--no-sandbox"],
    )
    p = b.new_page(viewport={"width": 1180, "height": 790})
    p.set_default_timeout(5500)
    p.on("pageerror", lambda e: print("error", e))
    p.on(
        "console",
        lambda m: print(m.text[:180]) if m.type in ("warning", "error") else None,
    )

    def click(name):
        p.get_by_role("button", name=name, exact=True).first.click()

    def field(name, value):
        p.locator('input[name="' + name + '"]').fill(value)

    def submit():
        p.locator("button[type=submit]").click()
        p.locator("form").wait_for(state="detached")

    def snap(name):
        if os.environ.get("PREVIEW"):
            p.screenshot(
                path=str(Path(os.environ["PREVIEW"]) / (name + ".png")), full_page=True
            )

    master = secrets.token_urlsafe(24)
    p.goto(
        "http://127.0.0.1:" + str(sock.getsockname()[1]) + "/api/hassio_ingress/test/"
    )
    p.wait_for_selector(".welcome")
    snap("start")
    click("CA aanmaken")
    field("master", master)
    field("repeat", master)
    submit()
    p.wait_for_selector(".stats")
    for device, owner in [
        ("iPhone 14", "Dagmar"),
        ("MacBook Pro", "Thijs"),
        ("iPhone", "Dagmar"),
        ("iPhone 16", "Thijs"),
    ]:
        click("Nieuw certificaat")
        field("device", device)
        field("owner", owner)
        exp = secrets.token_urlsafe(20)
        field("export", exp)
        field("again", exp)
        field("master", master)
        with p.expect_download() as dl:
            submit()
        assert dl.value.suggested_filename.endswith(".p12")
    p.locator("button.device").last.click()
    click("Intrekken")
    field("master", master)
    submit()
    p.wait_for_selector("pre")
    if auto:
        p.get_by_text("Versie 2 gecontroleerd").wait_for(timeout=18000)
        assert len([p for p in calls if p.endswith("/restart")]) == 1
        snap("nginx")
    click("Openbare bestanden downloaden" if auto else "NGINX-bestanden")
    with p.expect_download() as dl:
        submit()
    assert dl.value.suggested_filename.endswith(".zip")
    if not auto:
        click("Installatie bevestigen")
        p.locator("input[type=checkbox]").check()
        field("master", master)
        submit()
    click("Certificaten")
    p.wait_for_selector(".revoked.badge")
    p.wait_for_timeout(4800)
    snap("dashboard")
    p.set_viewport_size({"width": 390, "height": 844})
    snap("mobile")
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
    p.locator("button.device").first.click()
    click("Vernieuwen")
    field("master", master)
    field("export", exp)
    field("again", exp)
    with p.expect_download() as dl:
        submit()
    assert dl.value.suggested_filename.endswith(".p12")
    click("Beheer")
    click("Back-up maken")
    field("master", master)
    with p.expect_download() as dl:
        submit()
    assert dl.value.suggested_filename.endswith(".mtls")
    click("Lokale reservekopieën")
    field("master", master)
    with p.expect_download() as dl:
        submit()
    assert dl.value.suggested_filename.startswith("archief-")
    b.close()
    server.should_exit = True
    print("Browser PASS")
