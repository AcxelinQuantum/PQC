from pathlib import Path
import threading

from acxelin_core import console, shell

from .service import TOOLS


def build(service):
    invoke = service.gated(human=True)  # a signed-in person at this computer, who confirms each Challenge run

    def route(tool):
        def handle(body):
            return 200, invoke(tool, body)
        return handle

    routes = {("GET", "/api/inventory"): lambda _: (200, service.inventory())}
    routes.update({("POST", "/api/" + tool.removeprefix("verify_").replace("_", "-")): route(tool) for tool in TOOLS})
    page = shell.render(Path(__file__).with_name("console.html").read_text(encoding="utf-8"))
    return console.App(page, routes, body_limit=4096)


def run(service, port, no_browser, container):
    app = build(service)
    try:
        server = console.start(app, service.home, port, "0.0.0.0" if container else "127.0.0.1")
    except console.AlreadyRunning as running:
        return console.reopen(running.port, service.home, not no_browser)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/#{app.sessions.ticket()}"
    if not (not no_browser and not container and console.open_in_browser(url, service.home)):
        console.link_running(port, service.home)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    return 0
