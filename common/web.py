"""Shared browser-facing login and verified back-channel logout routes."""
import os
import secrets

import jwt
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

from common.oidc import OIDCUnavailable, SESSION_TTL


def configure_oidc_routes(app, oidc, store, cookie_name, login_success, logout_return):
    app.add_middleware(SessionMiddleware,
                       secret_key=os.getenv("SESSION_SECRET_KEY") or secrets.token_urlsafe(48),
                       session_cookie=cookie_name, max_age=SESSION_TTL,
                       same_site="lax", https_only=os.getenv("SESSION_HTTPS_ONLY", "false").lower() == "true")

    @app.middleware("http")
    async def no_store(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/login")
    async def login(request: Request):
        state, challenge, nonce = store.begin(request.session)
        return RedirectResponse(oidc.authorization_redirect(state, challenge, nonce), status_code=302)

    @app.get("/callback")
    async def callback(request: Request, code: str = "", state: str = "", error: str = ""):
        pending = store.consume(request.session, state)
        if not pending:
            return HTMLResponse("<h3>State không hợp lệ, đã hết hạn hoặc đã được dùng.</h3>", status_code=403)
        if error or not code:
            return HTMLResponse("<h3>Đăng nhập chưa thành công.</h3>", status_code=400)
        try:
            tokens = await oidc.exchange(code, pending.verifier, pending.nonce)
            store.establish(request.session, tokens)
        except jwt.PyJWTError:
            return HTMLResponse("<h3>Token hoặc thông tin xác thực không hợp lệ.</h3>", status_code=401)
        except OIDCUnavailable:
            return HTMLResponse("<h3>Không thể đổi token hoặc liên hệ Keycloak. Vui lòng thử lại.</h3>", status_code=502)
        return RedirectResponse(login_success, status_code=302)

    @app.get("/logout")
    async def logout(request: Request):
        session = store.get(request.session)
        id_token = session["id_token"] if session else ""
        store.clear(request.session)
        return RedirectResponse(oidc.end_session_redirect(id_token, logout_return), status_code=302)

    @app.post("/backchannel-logout", include_in_schema=False)
    async def backchannel_logout(request: Request):
        # Keycloak posts a signed Logout Token, not a browser cookie.
        try:
            form = await request.form()
            token = form.get("logout_token")
            if not isinstance(token, str):
                return Response(status_code=400)
            claims = await oidc.logout_claims(token)
            store.apply_logout(claims)
            return Response(status_code=200)
        except (jwt.PyJWTError, ValueError, TypeError):
            return Response(status_code=400)
        except OIDCUnavailable:
            return Response(status_code=503)
