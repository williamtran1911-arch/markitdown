
import os
import secrets
import uvicorn

from starlette.responses import JSONResponse
from markitdown_mcp.__main__ import mcp, create_starlette_app


class BearerAuthMiddleware:
    """Protect all MCP HTTP endpoints with a bearer token."""

    def __init__(self, app, token):
        self.app = app
        self.expected = f"Bearer {token}".encode("utf-8")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Public health check for Render
        if scope.get("path") == "/health":
            response = JSONResponse({"status": "ok"})
            await response(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        supplied = headers.get(b"authorization", b"")

        if not secrets.compare_digest(supplied, self.expected):
            response = JSONResponse(
                {"error": "Unauthorized"},
                status_code=401
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


def main():
    token = os.environ.get("MCP_API_TOKEN")

    if not token or len(token) < 32:
        raise RuntimeError(
            "MCP_API_TOKEN must be configured and at least 32 characters."
        )

    port = int(os.environ.get("PORT", "10000"))

    app = create_starlette_app(
        mcp,
        host="0.0.0.0",
        debug=False
    )

    app.add_middleware(
        BearerAuthMiddleware,
        token=token
    )

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level="info"
    )


if __name__ == "__main__":
    main()
