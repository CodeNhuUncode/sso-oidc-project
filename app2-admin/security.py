"""Resource Server JWT verification and RBAC (no IdP introspection per API call)."""
import os
import jwt
from fastapi import Depends, Header, HTTPException
from common.oidc import OIDCClient, OIDCUnavailable

CLIENT_ID = "app2-admin"
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:3002/callback")
oidc = OIDCClient(CLIENT_ID, REDIRECT_URI)


async def get_current_token_claims(authorization: str | None = Header(default=None)) -> dict:
    unauthorized = {"WWW-Authenticate": "Bearer"}
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Thieu header Authorization: Bearer <token>", headers=unauthorized)
    try:
        return await oidc.access_claims(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(401, f"JWT khong hop le: {exc}", headers=unauthorized) from exc
    except OIDCUnavailable as exc:
        raise HTTPException(503, "Khong the tai JWKS tu Keycloak") from exc


def require_roles(allowed_roles: list[str]):
    async def role_checker(claims: dict = Depends(get_current_token_claims)) -> dict:
        realm_access = claims.get("realm_access")
        user_roles = realm_access.get("roles", []) if isinstance(realm_access, dict) else []
        if not isinstance(user_roles, list) or not any(role in user_roles for role in allowed_roles):
            raise HTTPException(403, f"403 Forbidden: Tai khoan khong co quyen {allowed_roles}")
        return claims
    return role_checker
