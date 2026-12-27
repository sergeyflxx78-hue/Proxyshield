"""Проверка прокси: доступность, задержка, внешний IP, уровень анонимности, страна."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from .models import Proxy
from .upstream import UpstreamError, open_tunnel

IPIFY_HOST = "api.ipify.org"
HEADERS_HOST = "httpbin.org"
GEO_HOST = "http://ip-api.com/batch"

_LEAK_HEADERS = {
    "x-forwarded-for",
    "via",
    "forwarded",
    "x-real-ip",
    "client-ip",
    "x-proxy-id",
    "proxy-agent",
    "x-forwarded-host",
}


def _http_get(sock: socket.socket, host: str, path: str = "/") -> tuple[int, bytes]:
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) ProxyShield/1.0\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n"
        "\r\n"
    )
    sock.sendall(request.encode("latin-1"))
    response = http.client.HTTPResponse(sock, method="GET")
    response.begin()
    body = response.read(262144)
    return response.status, body


def _tls(sock: socket.socket, host: str) -> ssl.SSLSocket:
    context = ssl.create_default_context()
    return context.wrap_socket(sock, server_hostname=host)


def get_real_ip(timeout: float = 6.0) -> str:
    """Внешний IP без прокси — нужен, чтобы распознать «прозрачные» прокси."""
    raw = socket.create_connection((IPIFY_HOST, 443), timeout=timeout)
    tls: ssl.SSLSocket | None = None
    try:
        tls = _tls(raw, IPIFY_HOST)
        _status, body = _http_get(tls, IPIFY_HOST, "/?format=json")
        return str(json.loads(body).get("ip", ""))
    finally:
        # После успешного wrap_socket fd принадлежит TLS-сокету, raw уже
        # detached; закрытие обоих идемпотентно и безопасно при ошибке wrap.
        for sock in (tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _exit_ip(proxy: Proxy, timeout: float) -> str:
    last_error: Exception | None = None
    for port, use_tls in ((443, True), (80, False)):
        sock = None
        try:
            sock = open_tunnel(proxy, IPIFY_HOST, port, timeout)
            if use_tls:
                sock = _tls(sock, IPIFY_HOST)
            _status, body = _http_get(sock, IPIFY_HOST, "/?format=json")
            ip = str(json.loads(body).get("ip", ""))
            if ip:
                return ip
            last_error = UpstreamError("пустой ответ от api.ipify.org")
        except Exception as exc:  # пробуем следующий вариант
            last_error = exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise last_error or UpstreamError("прокси не ответил")


def _anonymity(proxy: Proxy, real_ip: str, timeout: float) -> str:
    if real_ip and proxy.exit_ip == real_ip:
        return "transparent"
    sock: socket.socket | None = None
    tls: ssl.SSLSocket | None = None
    try:
        sock = open_tunnel(proxy, HEADERS_HOST, 443, timeout)
        tls = _tls(sock, HEADERS_HOST)
        _status, body = _http_get(tls, HEADERS_HOST, "/headers")
        headers = {str(k).lower() for k in json.loads(body).get("headers", {})}
        return "anonymous" if headers & _LEAK_HEADERS else "elite"
    except Exception:
        # не смогли проверить заголовки, но IP уже не наш -> считаем анонимным
        return "anonymous" if proxy.exit_ip and proxy.exit_ip != real_ip else "unknown"
    finally:
        for s in (tls, sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def check_proxy(proxy: Proxy, real_ip: str = "", timeout: float = 8.0) -> Proxy:
    proxy.error = ""
    start = time.monotonic()
    try:
        exit_ip = _exit_ip(proxy, timeout)
        proxy.latency_ms = round((time.monotonic() - start) * 1000, 1)
        proxy.exit_ip = exit_ip
        proxy.alive = True
        proxy.anonymity = _anonymity(proxy, real_ip, timeout)
    except Exception as exc:
        proxy.alive = False
        proxy.exit_ip = ""
        proxy.latency_ms = None
        proxy.anonymity = "unknown"
        proxy.error = str(exc)[:200]
    proxy.touch()
    return proxy


def check_many(
    proxies,
    workers: int = 32,
    timeout: float = 8.0,
    progress=None,
    should_stop=None,
    resolve_real_ip: bool = True,
) -> list[Proxy]:
    """Проверяет прокси параллельно. ``progress(done, total, proxy)`` зовётся из потоков."""
    items = list(proxies)
    if not items:
        return []
    real_ip = ""
    if resolve_real_ip:
        try:
            real_ip = get_real_ip(timeout=min(timeout, 6.0))
        except Exception:
            real_ip = ""

    done = 0
    finished: list[Proxy] = []
    # Снимки состояния до проверки: если в большой партии не ответил
    # ни один сервер, это почти наверняка упал сам проверочный endpoint
    # или локальная сеть, а не все прокси сразу. В таком случае результаты
    # откатываем, чтобы вызывающий код не удалил весь список как «мёртвый».
    snapshot = {
        id(p): (p.alive, p.latency_ms, p.exit_ip, p.anonymity, p.error) for p in items
    }
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        pending = {pool.submit(check_proxy, p, real_ip, timeout) for p in items}
        while pending:
            # Опрашиваем should_stop каждые 0.2 с: прежний as_completed не
            # замечал остановку, пока не завершится очередная проверка,
            # а выход из with-блока затем ждал все запущенные потоки.
            completed, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
            if should_stop and should_stop():
                for f in pending:
                    f.cancel()
                break
            for future in completed:
                try:
                    proxy = future.result()
                except Exception:
                    continue
                done += 1
                finished.append(proxy)
                if progress:
                    progress(done, len(items), proxy)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    if len(finished) >= 10 and not any(p.alive for p in finished):
        for proxy in finished:
            state = snapshot.get(id(proxy))
            if state is not None:
                proxy.alive, proxy.latency_ms, proxy.exit_ip, proxy.anonymity, proxy.error = state
    return finished


def enrich_countries(proxies, timeout: float = 8.0, max_requests: int = 10) -> int:
    """Best-effort геолокация exit-IP через ip-api.com (бесплатно, лимит запросов).

    Возвращает количество обогащённых прокси.
    """
    by_ip: dict[str, list[Proxy]] = {}
    for proxy in proxies:
        if proxy.alive and proxy.exit_ip and not proxy.is_too_slow:
            by_ip.setdefault(proxy.exit_ip, []).append(proxy)
    if not by_ip:
        return 0

    ips = list(by_ip)[: max_requests * 100]
    updated = 0
    for start in range(0, len(ips), 100):
        batch = ips[start : start + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "query,status,countryCode,country,city"} for ip in batch]
        ).encode("utf-8")
        request = urllib.request.Request(
            GEO_HOST,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "ProxyShield/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.load(response)
        except Exception:
            break  # лимит или сеть — прекращаем тихо
        for item in data:
            if item.get("status") != "success":
                continue
            for proxy in by_ip.get(item.get("query", ""), []):
                proxy.country = item.get("countryCode") or ""
                proxy.city = item.get("city") or ""
                updated += 1
        if start + 100 < len(ips):
            time.sleep(4.2)  # ip-api: не более 15 запросов в минуту
    return updated
