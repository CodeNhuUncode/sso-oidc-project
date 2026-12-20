"""App 2 - OIDC client and RBAC-protected resource server on port 3002."""
from pathlib import Path
import common
from fastapi.templating import Jinja2Templates

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse

from common.oidc import SessionStore
from common.web import configure_oidc_routes
from security import oidc, require_roles

app = FastAPI(title="App 2 - TechCorp Admin")
templates = Jinja2Templates(directory=[
    Path(__file__).parent / "templates",
    Path(common.__file__).parent / "templates",
])


sessions = SessionStore()
configure_oidc_routes(app, oidc, sessions, "app2_session", "/", "http://localhost:3002/")


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    session = sessions.get(request.session)

    context = {
        "request": request,
        "app_name": "TechCorp - App 2 Admin"
    }

    if not session:
        return templates.TemplateResponse(request=request, name="login.html", context=context)

    u = session["access"]
    context.update({
        "username": u.get("preferred_username", ""),
        "roles": u.get("realm_access", {}).get("roles", []),
        "audience": u.get("aud", ""),
        "access_token": session["access_token"]
    })

    return templates.TemplateResponse(request=request, name="dashboard.html", context=context)


@app.get("/api/reports")
async def get_reports(claims: dict = Depends(require_roles(["role_user", "role_admin"]))):
    return {"status": "200 OK", "endpoint": "/api/reports", "user": claims.get("preferred_username"), "roles": claims.get("realm_access", {}).get("roles"), "data": ["Bao cao tai chinh Q3", "Bao cao van hanh TechCorp"]}

@app.post("/api/system-config")
async def update_system_config(claims: dict = Depends(require_roles(["role_admin"]))):
    return {"status": "200 OK", "endpoint": "/api/system-config", "admin": claims.get("preferred_username"), "message": "Cap nhat cau hinh bao mat he thong thanh cong!"}

@app.get("/api/audit-logs")
async def get_audit_logs(claims: dict = Depends(require_roles(["role_admin"]))):
    return {"status": "200 OK", "endpoint": "/api/audit-logs", "admin": claims.get("preferred_username"), "logs": [{"event": "SSO_LOGIN_PKCE", "user": "nv01", "client": "app1-portal"}]}
