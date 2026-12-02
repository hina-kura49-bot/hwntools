import ipaddress
import socket
from urllib.parse import urlparse

import httpx


def fetch(url: str) -> str:
    host = urlparse(url).hostname
    addr = ipaddress.ip_address(socket.gethostbyname(host))
    if addr.is_private or addr.is_loopback:
        raise ValueError("blocked")
    return httpx.get(url).text
