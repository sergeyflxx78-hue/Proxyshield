"""Модель прокси и связанные с ней типы."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

PROTOCOLS = ("http", "socks4", "socks5")

# Серверы с задержкой не ниже этого порога в список не добавляются.
MAX_LATENCY_MS = 1500

PROTOCOL_LABELS = {
    "http": "HTTP",
    "socks4": "SOCKS4",
    "socks5": "SOCKS5",
}

ANONYMITY_LABELS = {
    "elite": "Элитный",
    "anonymous": "Анонимный",
    "transparent": "Прозрачный",
    "unknown": "Неизвестно",
}

STATUS_LABELS = {
    True: "Работает",
    False: "Не работает",
    None: "Не проверен",
}


@dataclass
class Proxy:
    """Один прокси-сервер и результаты его последней проверки."""

    host: str
    port: int
    protocol: str = "http"
    source: str = ""

    # Результаты проверки
    alive: bool | None = None
    latency_ms: float | None = None
    exit_ip: str = ""
    country: str = ""
    city: str = ""
    anonymity: str = "unknown"
    error: str = ""
    last_checked: float = 0.0

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def key(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}"

    @property
    def status_label(self) -> str:
        return STATUS_LABELS[self.alive]

    @property
    def protocol_label(self) -> str:
        return PROTOCOL_LABELS.get(self.protocol, self.protocol)

    @property
    def anonymity_label(self) -> str:
        return ANONYMITY_LABELS.get(self.anonymity, self.anonymity)

    @property
    def latency_label(self) -> str:
        if self.latency_ms is None:
            return "—"
        return f"{self.latency_ms:.0f} мс"

    @property
    def is_too_slow(self) -> bool:
        """True, если задержка сервера известна и >= MAX_LATENCY_MS.

        Такой сервер при добавлении в список (загрузка, проверка, кэш,
        пул туннеля) отбрасывается и в список не попадает. Сервер без
        измеренной задержки (``latency_ms is None``) порогу не подпадает.
        """
        return self.latency_ms is not None and self.latency_ms >= MAX_LATENCY_MS

    def unusable_reason(self) -> str | None:
        """Причина, по которой сервер не должен попадать в список/кэш.

        ``"dead"`` — сервер проверен и не работает (``alive is False``);
        ``"slow"`` — сервер работает, но задержка >= MAX_LATENCY_MS;
        ``None`` — сервер ещё не проверен или проверку прошёл и укладывается
        в порог задержки.
        """
        if self.alive is False:
            return "dead"
        if self.is_too_slow:
            return "slow"
        return None

    @property
    def is_unusable(self) -> bool:
        """True, если сервер мёртв или слишком медлен и подлежит удалению."""
        return self.unusable_reason() is not None

    @property
    def country_label(self) -> str:
        if self.country and self.city:
            return f"{self.country} · {self.city}"
        return self.country or "—"

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "source": self.source,
            "alive": self.alive,
            "latency_ms": self.latency_ms,
            "exit_ip": self.exit_ip,
            "country": self.country,
            "city": self.city,
            "anonymity": self.anonymity,
            "error": self.error,
            "last_checked": self.last_checked,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Proxy":
        if not isinstance(data, dict):
            raise ValueError("запись прокси не является объектом")
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        values = {k: v for k, v in data.items() if k in known}

        host = str(values.get("host") or "").strip()
        port_raw = values.get("port")
        if not host or isinstance(port_raw, bool):
            raise ValueError("некорректный адрес прокси")
        try:
            port = int(port_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("некорректный порт прокси") from exc
        if not 0 < port < 65536:
            raise ValueError("порт прокси вне диапазона")
        protocol = values.get("protocol", "http")
        if protocol not in PROTOCOLS:
            raise ValueError(f"неизвестный протокол прокси: {protocol!r}")

        latency = values.get("latency_ms")
        if latency is not None:
            if isinstance(latency, bool):
                raise ValueError("некорректная задержка прокси")
            try:
                latency = float(latency)
            except (TypeError, ValueError) as exc:
                raise ValueError("некорректная задержка прокси") from exc
            if latency < 0:
                raise ValueError("задержка прокси не может быть отрицательной")
        alive = values.get("alive")
        if alive not in (True, False, None):
            raise ValueError("некорректный статус прокси")

        for field_name in ("source", "exit_ip", "country", "city", "anonymity", "error"):
            raw = values.get(field_name)
            values[field_name] = "" if raw is None else str(raw)
        if values["anonymity"] not in ANONYMITY_LABELS:
            values["anonymity"] = "unknown"
        try:
            values["last_checked"] = float(values.get("last_checked") or 0.0)
        except (TypeError, ValueError):
            values["last_checked"] = 0.0

        values.update(host=host, port=port, protocol=protocol, latency_ms=latency, alive=alive)
        return cls(**values)

    def touch(self) -> None:
        self.last_checked = time.time()


def partition_usable(proxies) -> tuple[list[Proxy], int, int]:
    """Делит список на пригодные и непригодные (мёртвые/медленные) серверы.

    Возвращает ``(kept, removed_dead, removed_slow)``. Непроверенные серверы
    (``alive is None``) и живые с задержкой ниже порога остаются в ``kept``;
    мёртвые (``alive is False``) и медленные (>= MAX_LATENCY_MS) удаляются —
    именно их программа должна выбрасывать автоматически после проверки,
    загрузки и при чтении кэша, чтобы список не забивался тысячами
    бесполезных записей.
    """
    kept: list[Proxy] = []
    removed_dead = 0
    removed_slow = 0
    for proxy in proxies:
        reason = proxy.unusable_reason()
        if reason == "dead":
            removed_dead += 1
        elif reason == "slow":
            removed_slow += 1
        else:
            kept.append(proxy)
    return kept, removed_dead, removed_slow
