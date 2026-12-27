"""Локальный SOCKS5/HTTP-прокси, который туннелирует трафик через пул внешних прокси.

Архитектура::

    приложение -> 127.0.0.1:SOCKS5/HTTP -> [пул прокси] -> интернет

Прямых соединений нет: если ни один прокси не доступен, соединение отклоняется
(kill-switch). Для HTTPS трафик шифруется end-to-end силами самого приложения.
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct
import threading
from collections import Counter

from .models import MAX_LATENCY_MS, Proxy
from .resolver import is_ip, resolve
from .upstream import open_tunnel

STRATEGIES = {
    "round_robin": "По кругу",
    "random": "Случайно",
    "sticky": "Липкий (один прокси)",
    "best": "Лучший по задержке",
}


class ProxyPool:
    """Пул прокси с ротацией и отбраковкой неработающих."""

    def __init__(self, proxies, strategy: str = "round_robin", max_failures: int = 3):
        # Медленные серверы (задержка >= MAX_LATENCY_MS) в пул не попадают.
        self._items = [p for p in proxies if p.alive is not False and not p.is_too_slow]
        self.strategy = strategy if strategy in STRATEGIES else "round_robin"
        self.max_failures = max_failures
        self._index = 0
        self._sticky: Proxy | None = None
        self._failures: Counter[str] = Counter()
        self._banned: set[str] = set()
        self._lock = asyncio.Lock()

    def __len__(self) -> int:
        return len(self._items)

    @property
    def available(self) -> list[Proxy]:
        return [p for p in self._items if p.key not in self._banned]

    async def pick(self, exclude=None) -> Proxy | None:
        excluded = exclude or frozenset()
        async with self._lock:
            items = [p for p in self.available if p.key not in excluded]
            if not items:
                return None
            if self.strategy == "random":
                return random.choice(items)
            if self.strategy == "sticky":
                if (
                    self._sticky is None
                    or self._sticky.key in self._banned
                    or self._sticky.key in excluded
                ):
                    self._sticky = min(items, key=lambda p: p.latency_ms or 9999)
                return self._sticky
            if self.strategy == "best":
                return min(items, key=lambda p: p.latency_ms or 9999)
            proxy = items[self._index % len(items)]
            self._index += 1
            return proxy

    def report_failure(self, proxy: Proxy) -> None:
        self._failures[proxy.key] += 1
        if self._failures[proxy.key] >= self.max_failures:
            self._banned.add(proxy.key)

    def report_success(self, proxy: Proxy) -> None:
        self._failures[proxy.key] = 0


class LocalProxyServer:
    """Асинхронный SOCKS5 + HTTP CONNECT сервер поверх пула прокси."""

    def __init__(
        self,
        pool: ProxyPool,
        socks_port: int = 1080,
        http_port: int = 8080,
        https_only: bool = True,
        doh: bool = True,
        on_event=None,
        connect_timeout: float = 10.0,
        attempts: int = 3,
    ):
        self.pool = pool
        self.socks_port = socks_port
        self.http_port = http_port
        self.https_only = https_only
        self.doh = doh
        self.on_event = on_event
        self.connect_timeout = connect_timeout
        self.attempts = attempts
        self.connections = 0
        self.active = 0
        self._servers: list[asyncio.AbstractServer] = []
        self._tasks: set[asyncio.Task] = set()
        self._running = False

    # ---------- lifecycle ----------

    @property
    def running(self) -> bool:
        return self._running

    async def start(self) -> None:
        self._servers.append(
            await asyncio.start_server(self._track(self._handle_socks), "127.0.0.1", self.socks_port)
        )
        if self.http_port:
            self._servers.append(
                await asyncio.start_server(self._track(self._handle_http), "127.0.0.1", self.http_port)
            )
        self._running = True
        ports = f"SOCKS5 127.0.0.1:{self.socks_port}"
        if self.http_port:
            ports += f" · HTTP 127.0.0.1:{self.http_port}"
        self._emit("info", f"Туннель запущен: {ports} · прокси в пуле: {len(self.pool)}")

    async def stop(self) -> None:
        self._running = False
        for server in self._servers:
            server.close()
        for server in self._servers:
            await server.wait_closed()
        self._servers.clear()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._emit("info", "Туннель остановлен")

    # ---------- helpers ----------

    def _emit(self, level: str, message: str) -> None:
        if self.on_event:
            try:
                self.on_event(level, message)
            except Exception:
                pass

    def _track(self, handler):
        async def wrapper(reader, writer):
            task = asyncio.current_task()
            if task is not None:
                self._tasks.add(task)
            self.active += 1
            try:
                await handler(reader, writer)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                self._emit("error", f"Соединение: {type(exc).__name__}: {exc}")
            finally:
                self.active -= 1
                if task is not None:
                    self._tasks.discard(task)
                try:
                    writer.close()
                except Exception:
                    pass
        return wrapper

    async def _open_upstream(self, host: str, port: int):
        """Пробует прокси из пула до первого успешного (failover)."""
        loop = asyncio.get_running_loop()
        tried: set[str] = set()
        for _ in range(max(1, self.attempts)):
            # Не пробуем один и тот же прокси несколько раз в рамках одного
            # соединения: при стратегиях best/sticky/random пул иначе вернёт
            # только что провалившийся сервер, и failover не сработает.
            proxy = await self.pool.pick(exclude=tried)
            if proxy is None:
                break
            tried.add(proxy.key)
            try:
                def _connect(p=proxy):
                    target = host
                    if p.protocol == "socks4" and self.doh and not is_ip(host):
                        try:
                            target = resolve(host, prefer_doh=True, timeout=min(5.0, self.connect_timeout))[0]
                        except Exception:
                            target = host
                    return open_tunnel(p, target, port, self.connect_timeout)

                started = loop.time()
                sock = await loop.run_in_executor(None, _connect)
                elapsed_ms = (loop.time() - started) * 1000
                if elapsed_ms >= MAX_LATENCY_MS:
                    # Долго отзывающийся сервер не используем: считаем отказом
                    # (после нескольких таких — бан в пуле) и пробуем следующий.
                    try:
                        sock.close()
                    except OSError:
                        pass
                    self.pool.report_failure(proxy)
                    self._emit(
                        "warn",
                        f"Прокси {proxy.address} слишком медленный: {elapsed_ms:.0f} мс "
                        f"(порог {MAX_LATENCY_MS} мс), пробуем следующий",
                    )
                    continue
                reader, writer = await asyncio.open_connection(sock=sock)
                proxy.latency_ms = round(elapsed_ms, 1)
                self.pool.report_success(proxy)
                self.connections += 1
                self._emit("ok", f"{host}:{port} → {proxy.protocol}://{proxy.address}")
                return reader, writer
            except Exception as exc:
                self.pool.report_failure(proxy)
                self._emit("warn", f"Прокси {proxy.address} не сработал: {exc}")
        return None

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    async def _relay(self, reader, writer, up_reader, up_writer) -> None:
        await asyncio.gather(
            self._pipe(reader, up_writer),
            self._pipe(up_reader, writer),
        )

    # ---------- SOCKS5 ----------

    async def _handle_socks(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        header = await reader.readexactly(2)
        if header[0] != 5:
            return
        methods = await reader.readexactly(header[1])
        if 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        _ver, cmd, _rsv, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        elif atyp == 3:
            length = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(length)).decode("ascii", "replace")
        else:
            return
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        host = host.strip("[]")

        if cmd != 1:  # поддерживаем только CONNECT
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        if self.https_only and port not in (443, 8443):
            writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")  # not allowed
            await writer.drain()
            self._emit(
                "warn",
                f"Заблокирован порт {port} → {host} (режим «Только HTTPS»: только 443/8443)",
            )
            return

        upstream = await self._open_upstream(host, port)
        if upstream is None:
            writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            self._emit("error", f"Нет доступных прокси для {host}:{port} (kill-switch)")
            return
        up_reader, up_writer = upstream
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await self._relay(reader, writer, up_reader, up_writer)

    # ---------- HTTP ----------

    async def _http_error(self, writer: asyncio.StreamWriter, code: int, text: str) -> None:
        body = text.encode("utf-8")
        reason = {403: "Forbidden", 502: "Bad Gateway"}.get(code, "Error")
        writer.write(
            f"HTTP/1.1 {code} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n".encode("latin-1") + body
        )
        await writer.drain()

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request_line = await reader.readline()
        if not request_line:
            return
        try:
            method, target, version = request_line.decode("latin-1").split()
        except ValueError:
            return

        headers: list[bytes] = []
        host_header = ""
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            headers.append(line)
            if line.lower().startswith(b"host:"):
                host_header = line.split(b":", 1)[1].strip().decode("latin-1")

        if method.upper() == "CONNECT":
            host, _, port_text = target.rpartition(":")
            host = host.strip("[]")
            try:
                port = int(port_text)
            except ValueError:
                await self._http_error(writer, 400, "Некорректный адрес")
                return
            if self.https_only and port not in (443, 8443):
                await self._http_error(writer, 403, "Разрешены только HTTPS-туннели (443/8443)")
                return
            upstream = await self._open_upstream(host, port)
            if upstream is None:
                await self._http_error(writer, 502, "Нет доступных прокси (kill-switch)")
                return
            up_reader, up_writer = upstream
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await self._relay(reader, writer, up_reader, up_writer)
            return

        # Обычный HTTP-запрос в absolute-form: GET http://host/path HTTP/1.1
        if "://" in target:
            scheme, rest = target.split("://", 1)
            hostport, _, path = rest.partition("/")
            path = "/" + path
        else:
            scheme, hostport, path = "http", host_header, target

        host, _, port_text = hostport.rpartition(":")
        if not host or not port_text.isdigit():
            host, port = hostport.strip("[]"), 80
        else:
            host, port = host.strip("[]"), int(port_text)

        if self.https_only and scheme != "https":
            await self._http_error(writer, 403, "Разрешён только HTTPS. Отключите «Только HTTPS» в настройках туннеля, чтобы пускать http.")
            return

        upstream = await self._open_upstream(host, port)
        if upstream is None:
            await self._http_error(writer, 502, "Нет доступных прокси (kill-switch)")
            return
        up_reader, up_writer = upstream
        up_writer.write(f"{method} {path} {version}\r\n".encode("latin-1"))
        for line in headers:
            lowered = line.lower()
            if lowered.startswith((b"proxy-connection:", b"proxy-authorization:", b"connection:", b"keep-alive:")):
                continue
            up_writer.write(line)
        up_writer.write(b"Connection: close\r\n\r\n")
        await up_writer.drain()
        await self._relay(reader, writer, up_reader, up_writer)


class ServerThread(threading.Thread):
    """Запускает asyncio-сервер в отдельном потоке (для GUI)."""

    def __init__(self, server: LocalProxyServer, on_started=None, on_stopped=None, on_error=None):
        super().__init__(daemon=True, name="proxyshield-server")
        self.server = server
        self.on_started = on_started
        self.on_stopped = on_stopped
        self.on_error = on_error
        self.loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self.error: Exception | None = None

    def run(self) -> None:
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self.server.start())
            self._ready.set()
            if self.on_started:
                self.on_started()
            loop.run_forever()
        except Exception as exc:
            self.error = exc
            self._ready.set()
            if self.on_error:
                self.on_error(exc)
        finally:
            try:
                loop.run_until_complete(self.server.stop())
            except Exception:
                pass
            loop.close()
            if self.on_stopped:
                self.on_stopped()

    def wait_ready(self, timeout: float = 10.0) -> bool:
        return self._ready.wait(timeout)

    def stop(self) -> None:
        try:
            if self.loop is not None and not self.loop.is_closed():
                self.loop.call_soon_threadsafe(self.loop.stop)
        except RuntimeError:
            pass
