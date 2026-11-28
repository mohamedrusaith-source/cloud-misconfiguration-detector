"""Isolated zero-persistence OCI demo portal and sprint intake webhook."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional
import urllib.error
import urllib.request

from pydantic import BaseModel, ConfigDict, Field, field_validator

STATIC_DIR = Path(__file__).resolve().parent / "static"

_PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>7-Day Cloud &amp; VPS Security Readiness Sprint — Live Demo</title>
  <style>
    body { font-family: "Segoe UI", Arial, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }
    .wrap { max-width: 960px; margin: 36px auto; padding: 0 20px; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 24px; margin-bottom: 20px; }
    h1 { margin-top: 0; color: #0f4c81; }
    .btn { display: inline-block; background: #0f4c81; color: #fff; padding: 10px 16px; border-radius: 6px; text-decoration: none; border: 0; cursor: pointer; font-weight: 600; }
    .badge { display: inline-block; background: #dbeafe; color: #1e3a8a; padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
    label { display: block; font-size: 13px; font-weight: 600; margin: 10px 0 4px; }
    input, textarea { width: 100%; padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 14px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <span class="badge">SANDBOXED DEMO &bull; ZERO CLIENT DATA &bull; ZERO PERSISTENCE</span>
      <h1>7-Day Cloud &amp; VPS Security Readiness Sprint</h1>
      <p>Interactive sample deliverable generated strictly from anonymized offline fixtures (AWS, Azure, GCP + hybrid VPS host drift).</p>
      <p>
        <a class="btn" href="/demo-report">View Sample Executive Report</a>
        &nbsp; <a href="/api/demo-summary">Summary JSON</a>
      </p>
    </div>
    <div class="card">
      <h2>Request a 7-Day Readiness Sprint</h2>
      <form id="intake-form">
        <label for="name">Name</label>
        <input id="name" name="name" required maxlength="120" />
        <label for="email">Work Email</label>
        <input id="email" name="email" type="email" required maxlength="180" />
        <label for="company">Company / Organization</label>
        <input id="company" name="company" required maxlength="150" />
        <label for="environment_summary">Cloud &amp; VPS Footprint</label>
        <textarea id="environment_summary" name="environment_summary" rows="3" maxlength="800" placeholder="e.g., AWS + 2 Ubuntu OCI/VPS hosts"></textarea>
        <p><button class="btn" type="submit">Submit Sprint Intake</button></p>
      </form>
      <p id="status"></p>
    </div>
  </div>
  <script>
    document.getElementById("intake-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.target;
      const payload = {
        name: form.name.value,
        email: form.email.value,
        company: form.company.value,
        environment_summary: form.environment_summary.value
      };
      const res = await fetch("/api/sprint-intake", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const body = await res.json();
      document.getElementById("status").textContent = body.message || JSON.stringify(body);
      if (res.ok) form.reset();
    });
  </script>
</body>
</html>
"""


class SprintIntakeRequest(BaseModel):
    """Validated zero-persistence sprint intake payload."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=180)
    company: str = Field(..., min_length=1, max_length=150)
    environment_summary: str = Field(default="", max_length=800)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        if "@" not in value or "." not in value.split("@", 1)[-1]:
            raise ValueError("Invalid email address")
        return value


TelegramPoster = Callable[[str, Dict[str, str]], int]


def _default_telegram_poster(url: str, payload: Dict[str, str]) -> int:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return int(resp.status)


def send_telegram_notification(
    intake: SprintIntakeRequest,
    *,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    poster: Optional[TelegramPoster] = None,
) -> Dict[str, Any]:
    """Forward intake lead notification to Telegram when credentials are configured."""
    token = (bot_token if bot_token is not None else os.environ.get("TELEGRAM_BOT_TOKEN", "")).strip()
    target_chat = (chat_id if chat_id is not None else os.environ.get("TELEGRAM_CHAT_ID", "")).strip()

    if not token or not target_chat:
        return {"forwarded": False, "reason": "telegram_not_configured"}

    text = (
        "New 7-Day Security Readiness Sprint Intake\n"
        f"Name: {intake.name}\n"
        f"Company: {intake.company}\n"
        f"Email: {intake.email}\n"
        f"Scope: {intake.environment_summary or 'N/A'}"
    )
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    send_fn = poster or _default_telegram_poster
    try:
        status_code = send_fn(url, {"chat_id": target_chat, "text": text})
        return {"forwarded": 200 <= status_code < 300, "status_code": status_code}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"forwarded": False, "reason": str(exc)}


def process_sprint_intake(
    intake: SprintIntakeRequest,
    *,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    poster: Optional[TelegramPoster] = None,
) -> Dict[str, Any]:
    """Handle sprint intake statelessly without writing lead PII to disk."""
    notify_status = send_telegram_notification(
        intake,
        bot_token=bot_token,
        chat_id=chat_id,
        poster=poster,
    )
    return {
        "accepted": True,
        "persisted": False,
        "telegram_notified": bool(notify_status.get("forwarded")),
        "message": "Intake received (zero-persistence mode). We will follow up via email.",
    }


def load_demo_summary(static_dir: Path = STATIC_DIR) -> Dict[str, Any]:
    summary_file = Path(static_dir) / "demo_summary.json"
    if not summary_file.is_file():
        return {"demo_only": True, "client_data_present": False, "status": "assets_not_built"}
    return json.loads(summary_file.read_text(encoding="utf-8"))


def create_app(static_dir: Path = STATIC_DIR):
    """Create FastAPI application for the isolated OCI demo portal."""
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse

    app = FastAPI(title="Cloud & VPS Readiness Demo Portal", docs_url=None, redoc_url=None)

    @app.api_route("/healthz", methods=["GET", "HEAD"])
    def healthz() -> Dict[str, Any]:
        return {"status": "ok", "demo_only": True, "zero_persistence": True}

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(content=_PORTAL_HTML)

    @app.api_route("/demo-report", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def demo_report() -> HTMLResponse:
        report_file = Path(static_dir) / "demo_report.html"
        if not report_file.is_file():
            return HTMLResponse(content="<h1>Demo report not generated yet</h1>", status_code=404)
        return HTMLResponse(content=report_file.read_text(encoding="utf-8"))

    @app.get("/api/demo-summary")
    def demo_summary() -> JSONResponse:
        return JSONResponse(content=load_demo_summary(static_dir))

    @app.post("/api/sprint-intake")
    def sprint_intake(payload: SprintIntakeRequest) -> JSONResponse:
        return JSONResponse(content=process_sprint_intake(payload))

    return app


try:
    app = create_app()
except ImportError:
    app = None
