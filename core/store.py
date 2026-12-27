"""Сохранение списка прокси и настроек в конфигурационный каталог пользователя."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .models import Proxy

APP_DIR_NAME = "proxyshield"

DEFAULT_SETTINGS = {
    "socks_port": 1080,
    "http_port": 8080,
    "strategy": "round_robin",
    "https_only": True,
    "doh": True,
    "check_workers": 48,
    "check_timeout": 8,
    "check_on_fetch": False,
    "sort_key": "latency",
    "filter": "all",
}


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    path = Path(base) / APP_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def proxies_path() -> Path:
    return config_dir() / "proxies.json"


def settings_path() -> Path:
    return config_dir() / "settings.json"


def _atomic_write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_proxies(proxies) -> None:
    # Мёртвые (alive is False) и медленные (задержка >= MAX_LATENCY_MS)
    # серверы в кэш не записываются: программа удаляет их сама.
    _atomic_write_json(proxies_path(), [p.to_dict() for p in proxies if not p.is_unusable])


def load_proxies() -> list[Proxy]:
    path = proxies_path()
    if not path.exists():
        return []
    try:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    proxies: list[Proxy] = []
    for item in data:
        try:
            proxy = Proxy.from_dict(item)
        except (ValueError, TypeError, AttributeError):
            continue  # битая запись кэша не должна ронять весь список
        # Отбрасываем мёртвые и медленные серверы из старого кэша:
        # так список самоочищается при следующем запуске.
        if not proxy.is_unusable:
            proxies.append(proxy)
    return proxies


def save_settings(settings: dict) -> None:
    _atomic_write_json(settings_path(), settings)


def load_settings() -> dict:
    settings = dict(DEFAULT_SETTINGS)
    path = settings_path()
    if not path.exists():
        return settings
    try:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            settings.update({k: v for k, v in data.items() if k in DEFAULT_SETTINGS})
    except (OSError, ValueError):
        pass
    return settings
