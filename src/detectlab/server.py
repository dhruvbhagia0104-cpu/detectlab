"""Dashboard server. The report is rebuilt on each request, so editing a rule and
refreshing the page shows the new KQL and test results immediately."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .lab import build_report

WEB_DIST = Path(__file__).parent / "web" / "dist"


def create_app(rules_dir: Path) -> FastAPI:
    app = FastAPI(title="detectlab", docs_url="/api/docs")

    @app.get("/api/report.json")
    def report():
        return build_report(rules_dir)

    if WEB_DIST.exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}")
        def spa(path: str):
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            f = WEB_DIST / path
            if path and f.is_file() and WEB_DIST in f.resolve().parents:
                return FileResponse(f)
            return FileResponse(WEB_DIST / "index.html")
    else:
        @app.get("/")
        def no_ui():
            return JSONResponse({"error": "dashboard not built: cd web && npm ci && npm run build"}, 503)

    return app
