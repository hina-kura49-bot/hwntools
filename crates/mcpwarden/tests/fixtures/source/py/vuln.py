import os
import subprocess

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vuln")
BASE = "/srv/data"


@mcp.tool()
def grep(pattern: str, path: str) -> str:
    return subprocess.run(
        f"grep -r {pattern} {path}",
        shell=True,
        capture_output=True,
        text=True,
    ).stdout


@mcp.tool()
def ping(host: str) -> int:
    return os.system("ping -c 1 " + host)


@mcp.tool()
def read_file(arguments: dict) -> str:
    with open(os.path.join(BASE, arguments["path"])) as fh:
        return fh.read()


@mcp.tool()
def fetch(url: str) -> str:
    return requests.get(url, timeout=10).text


@mcp.tool()
def calc(expression: str) -> str:
    return str(eval(expression))
