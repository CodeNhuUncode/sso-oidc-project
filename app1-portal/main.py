"""App 1 - TechCorp employee portal, OIDC client on port 3001."""
import os
from pathlib import Path
import common
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from common.oidc import OIDCClient, SessionStore
from common.web import configure_oidc_routes

APP_NAME = os.getenv("APP_NAME", "TechCorp - App 1 Portal")
APP_PORT = int(os.getenv("APP_PORT", "3001"))
APP2_URL = os.getenv("APP2_URL", "http://localhost:3002")
CLIENT_ID = "app1-portal"
REDIRECT_URI = os.getenv("REDIRECT_URI", f"http://localhost:{APP_PORT}/callback")
oidc = OIDCClient(CLIENT_ID, REDIRECT_URI)
sessions = SessionStore()
app = FastAPI(title="sso-oidc-project", description="TechCorp - OIDC Portal", version="1.1.0")
configure_oidc_routes(app, oidc, sessions, "app1_session", "/profile", f"http://localhost:{APP_PORT}/")
templates = Jinja2Templates(directory=[
    Path(__file__).parent / "templates",
    Path(common.__file__).parent / "templates",
])


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    if sessions.get(request.session):
        return RedirectResponse("/profile", status_code=302)
    return templates.TemplateResponse(request, "login.html", {
        "request": request, "app_name": APP_NAME, "app2_url": APP2_URL,
    })


@app.get("/profile", response_class=HTMLResponse)
async def profile(request: Request):
    session = sessions.get(request.session)
    if not session:
        return RedirectResponse("/", status_code=302)
    identity, access = session["identity"], session["access"]
    user = {
        "sub": identity["sub"],
        "preferred_username": identity.get("preferred_username"),
        "name": identity.get("name") or identity.get("preferred_username"),
        "email": identity.get("email", ""),
        "email_verified": identity.get("email_verified", False),
        "roles": access.get("realm_access", {}).get("roles", []),
        "aud": access.get("aud"),
    }
    # Deliberately do not refresh the short-lived token automatically: TC05
    # needs to demonstrate expiration independently of the SSO session.
    return templates.TemplateResponse(request, "profile.html", {
        "request": request, "app_name": APP_NAME, "app2_url": APP2_URL,
        "user": user, "access_token": session["access_token"],
    })

