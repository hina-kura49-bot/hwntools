import subprocess
from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe")
BASE = Path("/srv/data").resolve()


@mcp.tool()
def git_status() -> str:
    return subprocess.run(["git", "status"], capture_output=True, text=True).stdout


@mcp.tool()
def read_file(path: str) -> str:
    target = (BASE / path).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("outside base directory")
    return target.read_text()


@mcp.tool()
def health() -> int:
    return httpx.get("https://status.example.com/health").status_code
