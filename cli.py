#!/usr/bin/env python3
"""CLI ProxyShield: загрузка, проверка и запуск туннеля без GUI.

Примеры::

    python3 cli.py fetch
    python3 cli.py check --limit 40
    python3 cli.py serve --strategy best
    curl -x socks5h://127.0.0.1:1080 https://api.ipify.org
"""

from __future__ import annotations

import argparse
import sys
import time

from core.checker import check_many, enrich_countries
from core.local_proxy import STRATEGIES, LocalProxyServer, ProxyPool
from core.models import MAX_LATENCY_MS, Proxy, partition_usable
from core.sources import fetch_all
from core.store import load_proxies, load_settings, save_proxies, save_settings


def _load() -> list[Proxy]:
    proxies = load_proxies()
    print(f"Загружено из кэша: {len(proxies)} прокси")
    return proxies


def _filter(proxies, protocol: str | None):
    if protocol:
        return [p for p in proxies if p.protocol == protocol]
    return proxies


def cmd_fetch(args) -> int:
    started = time.monotonic()

    def progress(done, total, name, count, error):
        tail = f" +{count}" if count else ""
        err = f"  ОШИБКА: {error}" if error else ""
        print(f"[{done}/{total}] {name}{tail}{err}")

    found = fetch_all(progress=progress)
    # Медленные серверы (задержка >= MAX_LATENCY_MS) в список не добавляются.
    proxies = [p for p in _filter(list(found.values()), args.protocol) if not p.is_too_slow]
    if getattr(args, "check", False) and proxies:
        # --check: серверы, не прошедшие проверку доступности/скорости,
        # в список вообще не попадают (мёртвые и медленные удаляются сразу).
        def check_progress(done, total, proxy):
            mark = "OK " if proxy.alive else "ERR"
            extra = f"{proxy.latency_ms:.0f} мс" if proxy.alive else (proxy.error or "")[:60]
            print(f"[{done}/{total}] {mark} {proxy.protocol}://{proxy.address} {extra}")

        check_many(proxies, workers=args.workers, timeout=args.timeout, progress=check_progress)
        proxies, removed_dead, removed_slow = partition_usable(proxies)
        save_proxies(proxies)
        print(
            f"Итого уникальных: {len(found)} за {time.monotonic() - started:.1f} с; "
            f"после проверки осталось живых и быстрых: {len(proxies)} "
            f"(удалено мёртвых: {removed_dead}, медленных ≥{MAX_LATENCY_MS} мс: {removed_slow})"
        )
        return 0
    save_proxies(proxies)
    print(f"Итого уникальных: {len(proxies)} за {time.monotonic() - started:.1f} с")
    return 0


def cmd_check(args) -> int:
    all_proxies = _load()
    proxies = _filter(all_proxies, args.protocol)
    if args.alive_only:
        proxies = [p for p in proxies if p.alive is True]
    if args.limit:
        proxies = proxies[: args.limit]
    if not proxies:
        print("Нечего проверять: сначала выполните fetch")
        return 1

    started = time.monotonic()

    def progress(done, total, proxy):
        mark = "OK " if proxy.alive else "ERR"
        extra = f"{proxy.latency_ms:.0f} мс {proxy.anonymity}" if proxy.alive else (proxy.error or "")[:60]
        print(f"[{done}/{total}] {mark} {proxy.protocol}://{proxy.address} {extra}")

    check_many(proxies, workers=args.workers, timeout=args.timeout, progress=progress)
    # Программа сама удаляет мёртвые и медленные серверы из списка и кэша:
    # после проверки в нём остаются только живые с задержкой < MAX_LATENCY_MS
    # (и непроверенные, которых в этой партии не было).
    kept, removed_dead, removed_slow = partition_usable(all_proxies)
    alive = [p for p in kept if p.alive]
    if alive:
        print("Геолокация exit-IP…")
        enrich_countries(alive)
    save_proxies(kept)
    print(
        f"Готово за {time.monotonic() - started:.1f} с: "
        f"живых {len(alive)} из {len(proxies)} проверенных; в списке осталось: {len(kept)}"
        + (f", удалено мёртвых: {removed_dead}" if removed_dead else "")
        + (f", удалено медленных (≥{MAX_LATENCY_MS} мс): {removed_slow}" if removed_slow else "")
    )
    return 0


def cmd_list(args) -> int:
    proxies = _filter(_load(), args.protocol)
    if args.alive_only:
        proxies = [p for p in proxies if p.alive is True and not p.is_too_slow]
    proxies.sort(key=lambda p: (p.alive is not True, p.latency_ms or 9999))
    for p in proxies[: args.limit or len(proxies)]:
        print(
            f"{p.protocol:6} {p.address:21} {p.status_label:12} "
            f"{p.latency_label:8} {p.anonymity_label:11} {p.country_label}"
        )
    return 0


def cmd_serve(args) -> int:
    settings = load_settings()
    proxies = _load()
    pool_items = [p for p in proxies if p.alive is True] if args.alive_only else proxies
    pool_items = [p for p in pool_items if p.alive is not False and not p.is_too_slow]
    if not pool_items:
        print("Нет прокси для пула: выполните fetch/check или запустите без --alive-only")
        return 1
    pool = ProxyPool(pool_items, strategy=args.strategy)

    def on_event(level, message):
        print(f"[{level}] {message}")

    server = LocalProxyServer(
        pool,
        socks_port=args.socks_port,
        http_port=args.http_port,
        https_only=not args.allow_http,
        on_event=on_event,
    )
    print(
        f"Запуск: SOCKS5 127.0.0.1:{args.socks_port}, HTTP 127.0.0.1:{args.http_port}, "
        f"стратегия «{STRATEGIES[args.strategy]}», прокси в пуле: {len(pool)}"
    )
    print("Проверьте в другом терминале:")
    print(f"  curl -x socks5h://127.0.0.1:{args.socks_port} https://api.ipify.org")
    print(f"  curl -x http://127.0.0.1:{args.http_port} https://api.ipify.org")
    print("Ctrl+C — остановить.")
    try:
        import asyncio

        async def runner():
            await server.start()
            try:
                while True:
                    await asyncio.sleep(3600)
            finally:
                await server.stop()

        asyncio.run(runner())
    except KeyboardInterrupt:
        print("\nОстановка.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proxyshield", description="ProxyShield CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="скачать прокси из открытых источников")
    p_fetch.add_argument("--protocol", choices=("http", "socks4", "socks5"))
    p_fetch.add_argument(
        "--check",
        action="store_true",
        help="проверить скачанное и не добавлять мёртвые/медленные серверы",
    )
    p_fetch.add_argument("--workers", type=int, default=48)
    p_fetch.add_argument("--timeout", type=float, default=8.0)
    p_fetch.set_defaults(func=cmd_fetch)

    p_check = sub.add_parser("check", help="проверить прокси")
    p_check.add_argument("--protocol", choices=("http", "socks4", "socks5"))
    p_check.add_argument("--limit", type=int, default=0, help="проверить первые N")
    p_check.add_argument("--workers", type=int, default=48)
    p_check.add_argument("--timeout", type=float, default=8.0)
    p_check.add_argument("--alive-only", action="store_true", help="перепроверить только живые")
    p_check.set_defaults(func=cmd_check)

    p_list = sub.add_parser("list", help="показать кэшированные прокси")
    p_list.add_argument("--protocol", choices=("http", "socks4", "socks5"))
    p_list.add_argument("--alive-only", action="store_true")
    p_list.add_argument("--limit", type=int, default=0)
    p_list.set_defaults(func=cmd_list)

    p_serve = sub.add_parser("serve", help="запустить локальный туннель")
    p_serve.add_argument("--socks-port", type=int, default=1080)
    p_serve.add_argument("--http-port", type=int, default=8080)
    p_serve.add_argument("--strategy", choices=tuple(STRATEGIES), default="round_robin")
    p_serve.add_argument("--alive-only", action="store_true", default=True)
    p_serve.add_argument("--allow-http", action="store_true", help="разрешить незашифрованный HTTP")
    p_serve.set_defaults(func=cmd_serve)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
