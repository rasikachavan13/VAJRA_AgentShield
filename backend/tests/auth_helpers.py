from collections.abc import Callable

from fastapi import FastAPI

from backend.auth import AuthPrincipal, Role, get_current_principal


def override_admin_auth(app: FastAPI) -> Callable[[], None]:
    previous = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_principal] = lambda: AuthPrincipal(
        subject="pytest-admin",
        roles=frozenset({Role.VIEWER, Role.OPERATOR, Role.ADMIN}),
    )

    def restore() -> None:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)

    return restore
