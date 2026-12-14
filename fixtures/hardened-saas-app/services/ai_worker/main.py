"""Hardened FastAPI AI worker fixture passing all AST security checks."""

from __future__ import annotations

import os
import subprocess
from typing import Any


def Depends(fn: Any) -> Any:  # noqa: N802
    return fn


def require_authenticated_user() -> dict[str, str]:
    return {"sub": "user-1", "workspace_id": "ws-1"}


class MockApp:
    def post(self, _path: str) -> Any:
        def decorator(fn: Any) -> Any:
            return fn

        return decorator


app = MockApp()


def get_openai_key() -> str:
    return os.environ.get("OPENAI_API_KEY", "")


@app.post("/api/ai/summarize")
async def summarize_document(
    cursor: Any,
    client: Any,
    workspace_id: str,
    file_path: str,
    current_user: dict[str, str] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    cursor.execute(
        "SELECT title, body FROM workspace_documents WHERE workspace_id = %s",
        (workspace_id,),
    )
    subprocess.run(["wc", "-w", file_path], shell=False, check=True)
    completion = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Summarize document"}],
        max_tokens=512,
        timeout=5.0,
    )
    return {"actor": current_user["sub"], "summary": str(completion)}
