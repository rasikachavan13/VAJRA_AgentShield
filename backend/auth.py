"""OIDC access-token verification and role dependencies."""

import os
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Any, Protocol
from urllib.parse import urlsplit

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError


class Role(str, Enum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


ROLE_GRANTS = {
    Role.VIEWER: frozenset({Role.VIEWER}),
    Role.OPERATOR: frozenset({Role.VIEWER, Role.OPERATOR}),
    Role.ADMIN: frozenset({Role.VIEWER, Role.OPERATOR, Role.ADMIN}),
}


@dataclass(frozen=True)
class AuthPrincipal:
    subject: str
    roles: frozenset[Role]


@dataclass(frozen=True)
class OidcSettings:
    issuer: str
    audience: str
    jwks_url: str
    roles_claim: str

    @classmethod
    def from_env(cls) -> "OidcSettings":
        issuer = os.getenv("AGENTSHIELD_AUTH_ISSUER", "").strip()
        audience = os.getenv("AGENTSHIELD_AUTH_AUDIENCE", "").strip()
        jwks_url = os.getenv("AGENTSHIELD_AUTH_JWKS_URL", "").strip()
        roles_claim = os.getenv("AGENTSHIELD_AUTH_ROLES_CLAIM", "roles").strip()
        missing = [
            name
            for name, value in (
                ("AGENTSHIELD_AUTH_ISSUER", issuer),
                ("AGENTSHIELD_AUTH_AUDIENCE", audience),
                ("AGENTSHIELD_AUTH_JWKS_URL", jwks_url),
            )
            if not value
        ]
        if missing:
            raise AuthConfigurationError(
                "Missing required authentication setting(s): "
                + ", ".join(missing)
                + "."
            )
        if not roles_claim:
            raise AuthConfigurationError(
                "AGENTSHIELD_AUTH_ROLES_CLAIM must not be empty."
            )
        _validate_provider_url(issuer, "issuer")
        _validate_provider_url(jwks_url, "JWKS URL")
        return cls(issuer, audience, jwks_url, roles_claim)


class AuthConfigurationError(RuntimeError):
    """Raised when OIDC verification cannot be configured safely."""


class SigningKey(Protocol):
    key: Any


class SigningKeyProvider(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> SigningKey: ...


class OidcTokenVerifier:
    def __init__(
        self,
        settings: OidcSettings,
        key_provider: SigningKeyProvider | None = None,
    ):
        self.settings = settings
        self.key_provider = key_provider or PyJWKClient(
            settings.jwks_url,
            timeout=5,
            cache_jwk_set=True,
            lifespan=300,
        )

    def verify(self, token: str) -> AuthPrincipal:
        if not token or len(token) > 8192:
            raise jwt.InvalidTokenError("Invalid bearer token.")
        signing_key = self.key_provider.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            issuer=self.settings.issuer,
            audience=self.settings.audience,
            leeway=30,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise jwt.InvalidTokenError("Token subject is invalid.")
        role_values = claims.get(self.settings.roles_claim)
        if isinstance(role_values, str):
            role_values = [role_values]
        if (
            not isinstance(role_values, list)
            or not role_values
            or not all(isinstance(value, str) for value in role_values)
        ):
            raise AuthForbiddenError("A recognized role is required.")
        roles: set[Role] = set()
        try:
            for value in role_values:
                roles.update(ROLE_GRANTS[Role(value.lower())])
        except (KeyError, ValueError) as exc:
            raise AuthForbiddenError("A recognized role is required.") from exc
        return AuthPrincipal(subject=subject, roles=frozenset(roles))


class AuthForbiddenError(ValueError):
    """Raised when a valid token does not contain a supported role."""


@lru_cache(maxsize=1)
def get_token_verifier() -> OidcTokenVerifier:
    return OidcTokenVerifier(OidcSettings.from_env())


bearer_scheme = HTTPBearer(auto_error=False, scheme_name="BearerAuth")


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthPrincipal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return get_token_verifier().verify(credentials.credentials)
    except AuthConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured.",
        ) from exc
    except PyJWKClientConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication provider is unavailable.",
        ) from exc
    except (jwt.InvalidTokenError, PyJWKClientError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token is invalid or expired.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except AuthForbiddenError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A supported role is required.",
        ) from exc


def require_viewer(
    principal: AuthPrincipal = Depends(get_current_principal),
) -> AuthPrincipal:
    return _require_role(principal, Role.VIEWER)


def require_operator(
    principal: AuthPrincipal = Depends(get_current_principal),
) -> AuthPrincipal:
    return _require_role(principal, Role.OPERATOR)


def require_admin(
    principal: AuthPrincipal = Depends(get_current_principal),
) -> AuthPrincipal:
    return _require_role(principal, Role.ADMIN)


def _require_role(principal: AuthPrincipal, role: Role) -> AuthPrincipal:
    if role not in principal.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"The {role.value} role is required.",
        )
    return principal


def _validate_provider_url(value: str, label: str) -> None:
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
    except ValueError as exc:
        raise AuthConfigurationError(f"The authentication {label} is invalid.") from exc
    local_http = (
        parsed.scheme == "http"
        and hostname in {"localhost", "127.0.0.1", "::1"}
    )
    if (
        not parsed.netloc
        or (parsed.scheme != "https" and not local_http)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise AuthConfigurationError(
            f"The authentication {label} must use HTTPS "
            "or loopback HTTP and must not contain credentials."
        )
