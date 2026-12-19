"""DNS-резолвинг, в том числе через DNS-over-HTTPS (без утечек DNS)."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.parse
import urllib.request

DOH_ENDPOINTS = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _resolve_doh(host: str, timeout: float) -> list[str]:
    for base in DOH_ENDPOINTS:
        url = f"{base}?{urllib.parse.urlencode({'name': host, 'type': 'A'})}"
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "ProxyShield/1.0"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.load(response)
        answers = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
        if answers:
            return answers
    raise OSError(f"DoH не смог разрешить {host}")


def _resolve_system(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return seen


def resolve(host: str, prefer_doh: bool = True, timeout: float = 5.0) -> list[str]:
    """Возвращает IPv4-адреса хоста. DoH используется, чтобы не светить DNS-запросы."""
    if is_ip(host):
        return [host]
    if prefer_doh:
        try:
            return _resolve_doh(host, timeout)
        except Exception:
            pass
    return _resolve_system(host)
