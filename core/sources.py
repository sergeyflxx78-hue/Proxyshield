"""Загрузка бесплатных прокси-листов из открытых источников."""

from __future__ import annotations

import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .models import Proxy

USER_AGENT = "ProxyShield/1.0 (+https://78port.ru)"


@dataclass(frozen=True)
class Source:
    name: str
    protocol: str
    url: str


SOURCES: tuple[Source, ...] = (
    # TheSpeedX/PROXY-List
    Source("TheSpeedX", "http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    Source("TheSpeedX", "socks4", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt"),
    Source("TheSpeedX", "socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    # monosans/proxy-list
    Source("monosans", "http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    Source("monosans", "socks4", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt"),
    Source("monosans", "socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    # proxifly/free-proxy-list
    Source("proxifly", "http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    Source("proxifly", "socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    # ProxyScrape API
    Source(
        "proxyscrape",
        "http",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http"
        "&timeout=10000&country=all&ssl=all&anonymity=all",
    ),
    Source(
        "proxyscrape",
        "socks5",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5"
        "&timeout=10000&country=all&ssl=all&anonymity=all",
    ),
)


def parse_lines(text: str, protocol: str, source: str) -> list[Proxy]:
    """Разбирает текст вида ``host:port`` (по строке на прокси)."""
    result: list[Proxy] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "://" in line:
            line = line.split("://", 1)[1]
        line = line.strip().strip("/")
        # некоторые источники отдают "host:port;country" или "host:port | ..."
        line = line.replace(";", " ").split()[0] if line else line
        host, sep, port_text = line.rpartition(":")
        if not sep or not host:
            continue
        try:
            port = int(port_text)
        except ValueError:
            continue
        if not (0 < port < 65536):
            continue
        proxy = Proxy(host=host.strip("[]"), port=port, protocol=protocol, source=source)
        # При добавлении в список учитывается задержка: >= MAX_LATENCY_MS — пропуск.
        if not proxy.is_too_slow:
            result.append(proxy)
    return result


def fetch_source(source: Source, timeout: float = 20.0) -> list[Proxy]:
    request = urllib.request.Request(source.url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        text = response.read().decode("utf-8", "replace")
    return parse_lines(text, source.protocol, source.name)


def fetch_all(progress=None, timeout: float = 20.0) -> dict[str, Proxy]:
    """Скачивает все источники параллельно, возвращает уникальные прокси по ключу.

    ``progress(done, total, source_name, count, error)`` вызывается из рабочих потоков.
    """
    found: dict[str, Proxy] = {}
    total = len(SOURCES)
    done = 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch_source, src, timeout): src for src in SOURCES}
        for future in as_completed(futures):
            src = futures[future]
            count = 0
            error = ""
            try:
                for proxy in future.result():
                    if proxy.is_too_slow:
                        continue
                    if proxy.key not in found:
                        found[proxy.key] = proxy
                        count += 1
            except Exception as exc:  # сеть недоступна и т.п.
                error = f"{type(exc).__name__}: {exc}"
            done += 1
            if progress:
                progress(done, total, src.name, count, error)
    return found
