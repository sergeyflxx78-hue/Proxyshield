"""GTK3-интерфейс ProxyShield."""

from __future__ import annotations

import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

from core.checker import check_many, enrich_countries  # noqa: E402
from core.local_proxy import STRATEGIES, LocalProxyServer, ProxyPool, ServerThread  # noqa: E402
from core.models import MAX_LATENCY_MS, Proxy, partition_usable  # noqa: E402
from core.sources import fetch_all  # noqa: E402
from core.store import load_proxies, load_settings, save_proxies, save_settings  # noqa: E402

# Индексы колонок ListStore
COL_PROTO, COL_ADDR, COL_COUNTRY, COL_LATENCY, COL_ANON, COL_STATUS, COL_OBJECT = range(7)

FILTERS = (
    ("all", "Все"),
    ("alive", "Работают"),
    ("dead", "Не работают"),
    ("elite", "Элитные"),
    ("unchecked", "Не проверены"),
)

_ANON_ORDER = {"elite": 0, "anonymous": 1, "unknown": 2, "transparent": 3}
_STATUS_ORDER = {True: 0, None: 1, False: 2}


def _firefox_profile_dir() -> Path:
    """Каталог отдельного профиля Firefox для запуска через туннель.

    Основной профиль пользователя не затрагивается. Для snap-Firefox
    профиль должен лежать в snap-домашнем каталоге, иначе песочница
    такой путь не увидит; для обычной сборки — в ~/.mozilla.
    """
    home = Path.home()
    parents = (
        home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
        home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        home / ".mozilla" / "firefox",
    )
    for parent in parents:
        if parent.is_dir():
            return parent / "proxyshield.default"
    return parents[-1] / "proxyshield.default"


def _firefox_user_js(socks_port: int, http_port: int) -> str:
    """user.js для выделенного профиля: весь трафик — на локальный туннель."""
    lines = [
        'user_pref("network.proxy.type", 1);',
        'user_pref("network.proxy.no_proxies_on", "localhost,127.0.0.0/8,::1");',
        # Прямой выход при ошибке прокси запрещён: это и есть kill-switch.
        'user_pref("network.proxy.failover_direct_on_errors", false);',
    ]
    if http_port:
        lines += [
            'user_pref("network.proxy.http", "127.0.0.1");',
            f'user_pref("network.proxy.http_port", {int(http_port)});',
            'user_pref("network.proxy.ssl", "127.0.0.1");',
            f'user_pref("network.proxy.ssl_port", {int(http_port)});',
            'user_pref("network.proxy.share_proxy_settings", true);',
        ]
    else:
        lines += [
            'user_pref("network.proxy.socks", "127.0.0.1");',
            f'user_pref("network.proxy.socks_port", {int(socks_port)});',
            'user_pref("network.proxy.socks_version", 5);',
            'user_pref("network.proxy.socks_remote_dns", true);',
        ]
    return "\n".join(lines) + "\n"


def _firefox_profile_running(profile: Path) -> bool:
    needle = str(profile).encode()
    for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if needle in cmdline.read_bytes():
                return True
        except OSError:
            continue
    return False


class ProxyShieldWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application):
        super().__init__(application=app, title="ProxyShield")
        self.set_default_size(1120, 720)
        self.set_size_request(860, 560)

        self.settings = load_settings()
        self.proxies: dict[str, Proxy] = {p.key: p for p in load_proxies()}
        self.filter_mode: str = self.settings.get("filter", "all")
        self.sort_key: str = self.settings.get("sort_key", "latency")
        self.sort_reverse = False
        self.search_text = ""

        self._busy = False
        self._stop_event = threading.Event()
        self._row_paths: dict[str, int] = {}
        self._columns: dict[str, Gtk.TreeViewColumn] = {}
        self._loading_widgets = True
        self._search_source = 0
        self.server_thread: ServerThread | None = None
        self._pending_firefox = False
        self._ui_queue: queue.Queue = queue.Queue()

        self._build_header()
        self._build_body()
        self._load_widgets_from_settings()
        self._loading_widgets = False
        self._load_css()
        self.populate()
        self._update_tunnel_button()

        # Обновления UI из рабочих потоков идут через очередь: idle_add
        # в GTK3 под нагрузкой может терять источники, таймеры доставляются всегда.
        GLib.timeout_add(60, self._drain_ui_queue)

        self.connect("destroy", self._on_destroy)

    # ------------------------------------------------------------------ UI

    def _load_css(self) -> None:
        from pathlib import Path

        provider = Gtk.CssProvider()
        provider.load_from_path(str(Path(__file__).with_name("style.css")))
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(
                screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

    def _build_header(self) -> None:
        header = Gtk.HeaderBar()
        header.set_show_close_button(True)
        header.set_title("ProxyShield")
        header.set_subtitle("анонимный туннель через свободные прокси")
        self.set_titlebar(header)

        self.tunnel_btn = Gtk.Button(label="Запустить туннель")
        self.tunnel_btn.get_style_context().add_class("suggested-action")
        self.tunnel_btn.connect("clicked", self._on_tunnel_button)
        header.pack_end(self.tunnel_btn)

        # Дублирует кнопку на вкладке «Туннель»: в шапке она видна сразу,
        # без переключения вкладок (по умолчанию открывается «Прокси»).
        self.firefox_header_btn = Gtk.Button(label="Firefox через туннель")
        self.firefox_header_btn.set_tooltip_text(
            "Запустить туннель (если выключен) и открыть Firefox отдельным профилем, "
            "направленным на локальный прокси. Настройки основного профиля не меняются"
        )
        self.firefox_header_btn.connect("clicked", self._on_firefox_clicked)
        header.pack_end(self.firefox_header_btn)

        self.tunnel_pill = Gtk.Label(label="Туннель выключен")
        self.tunnel_pill.get_style_context().add_class("status-pill")
        header.pack_end(self.tunnel_pill)

    def _build_body(self) -> None:
        notebook = Gtk.Notebook()
        notebook.append_page(self._build_proxies_tab(), Gtk.Label(label="Прокси"))
        notebook.append_page(self._build_tunnel_tab(), Gtk.Label(label="Туннель"))
        notebook.append_page(self._build_about_tab(), Gtk.Label(label="О программе"))
        self.add(notebook)

    def _build_proxies_tab(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.set_margin_start(10)
        box.set_margin_end(10)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.fetch_btn = Gtk.Button(label="Обновить списки")
        self.fetch_btn.set_tooltip_text("Скачать бесплатные прокси из открытых источников")
        self.fetch_btn.connect("clicked", self._on_fetch_clicked)

        self.check_all_btn = Gtk.Button(label="Проверить всё")
        self.check_all_btn.set_tooltip_text("Проверить доступность, задержку и анонимность всех прокси")
        self.check_all_btn.connect("clicked", self._on_check_all)

        self.check_sel_btn = Gtk.Button(label="Проверить выбранные")
        self.check_sel_btn.connect("clicked", self._on_check_selected)

        self.remove_dead_btn = Gtk.Button(label="Удалить мёртвые")
        self.remove_dead_btn.connect("clicked", self._on_remove_dead)

        self.stop_btn = Gtk.Button(label="Стоп")
        self.stop_btn.get_style_context().add_class("destructive-action")
        self.stop_btn.set_sensitive(False)
        self.stop_btn.connect("clicked", lambda *_: self._stop_event.set())

        self.filter_combo = Gtk.ComboBoxText()
        for key, label in FILTERS:
            self.filter_combo.append(key, label)
        self.filter_combo.connect("changed", self._on_filter_changed)

        self.search_entry = Gtk.Entry()
        self.search_entry.set_placeholder_text("Поиск: адрес, страна, протокол…")
        self.search_entry.set_width_chars(24)
        self.search_entry.connect("changed", self._on_search_changed)

        for widget in (
            self.fetch_btn,
            self.check_all_btn,
            self.check_sel_btn,
            self.remove_dead_btn,
            self.stop_btn,
        ):
            toolbar.pack_start(widget, False, False, 0)
        toolbar.pack_end(self.search_entry, False, False, 0)
        toolbar.pack_end(self.filter_combo, False, False, 0)
        box.pack_start(toolbar, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)

        self.store = Gtk.ListStore(str, str, str, str, str, str, object)
        self.tree = Gtk.TreeView(model=self.store)
        self.tree.set_enable_search(False)
        self.tree.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        self.tree.connect("row-activated", self._on_row_activated)

        self._add_column("Протокол", COL_PROTO, "protocol", width=90)
        self._add_column("Адрес", COL_ADDR, "address", width=180)
        self._add_column("Страна / город", COL_COUNTRY, "country", width=160)
        self._add_column("Задержка", COL_LATENCY, "latency", width=100)
        self._add_column("Анонимность", COL_ANON, "anonymity", width=130)
        self._add_status_column()
        # Фиксированная высота строк жизненно важна для тысяч строк:
        # иначе GTK непрерывно пересчитывает высоту всего дерева и съедает CPU.
        self.tree.set_fixed_height_mode(True)

        scroller.add(self.tree)
        box.pack_start(scroller, True, True, 0)

        bottom = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.counts_label = Gtk.Label(label="")
        self.counts_label.get_style_context().add_class("dim")
        bottom.pack_start(self.counts_label, False, False, 0)
        self.fetch_check_btn = Gtk.CheckButton(label="Проверять новые при загрузке")
        self.fetch_check_btn.set_tooltip_text(
            "Новые прокси из списков сразу проверяются: в список попадут только "
            "живые и быстрые (задержка < 1500 мс), мёртвые и медленные отбрасываются. "
            "Загрузка занимает заметно больше времени"
        )
        bottom.pack_start(self.fetch_check_btn, False, False, 0)
        self.progress = Gtk.ProgressBar()
        self.progress.set_no_show_all(True)
        bottom.pack_start(self.progress, True, True, 0)
        self.message_label = Gtk.Label(label="")
        self.message_label.get_style_context().add_class("dim")
        bottom.pack_end(self.message_label, False, False, 0)
        box.pack_start(bottom, False, False, 0)
        return box

    def _add_column(self, title: str, index: int, sort_key: str, width: int = 120) -> None:
        renderer = Gtk.CellRendererText()
        renderer.set_property("ellipsize", 3)  # Pango.EllipsizeMode.END
        column = Gtk.TreeViewColumn(title, renderer)
        column.add_attribute(renderer, "text", index)
        column.set_resizable(True)
        column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        column.set_fixed_width(width)
        column.connect("clicked", lambda _c, key=sort_key: self._on_sort_clicked(key))
        self.tree.append_column(column)
        self._columns[sort_key] = column

    def _add_status_column(self) -> None:
        renderer = Gtk.CellRendererText()
        column = Gtk.TreeViewColumn("Статус", renderer)
        column.set_cell_data_func(renderer, self._status_cell)
        column.set_resizable(True)
        column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        column.set_fixed_width(150)
        column.connect("clicked", lambda _c: self._on_sort_clicked("status"))
        self.tree.append_column(column)
        self._columns["status"] = column

    @staticmethod
    def _status_cell(_column, cell, model, tree_iter, _data) -> None:
        proxy = model.get_value(tree_iter, COL_OBJECT)
        if proxy is None:
            return
        if proxy.alive is True:
            text, color = "● Работает", "#d4ff4f"
        elif proxy.alive is False:
            text, color = "✕ Не работает", "#ff7b72"
        else:
            text, color = "… Не проверен", "#9b9b95"
        cell.set_property("text", text)
        cell.set_property("foreground", color)

    def _build_tunnel_tab(self) -> Gtk.Widget:
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        outer.set_margin_top(14)
        outer.set_margin_bottom(14)
        outer.set_margin_start(14)
        outer.set_margin_end(14)

        frame = Gtk.Frame(label="Настройки туннеля")
        grid = Gtk.Grid(column_spacing=14, row_spacing=10, margin=14)
        frame.add(grid)

        self.spin_socks = Gtk.SpinButton.new_with_range(1, 65535, 1)
        self.spin_http = Gtk.SpinButton.new_with_range(0, 65535, 1)
        self.spin_http.set_tooltip_text("0 — отключить HTTP-прокси")
        self.combo_strategy = Gtk.ComboBoxText()
        for key, label in STRATEGIES.items():
            self.combo_strategy.append(key, label)
        self.switch_https = Gtk.Switch()
        self.switch_doh = Gtk.Switch()
        self.switch_doh.set_tooltip_text("Резолвить имена локально через DNS-over-HTTPS (для SOCKS4)")

        rows = (
            ("SOCKS5 порт", self.spin_socks),
            ("HTTP порт", self.spin_http),
            ("Стратегия ротации", self.combo_strategy),
            ("Только HTTPS", self.switch_https),
            ("DNS через DoH", self.switch_doh),
        )
        for row, (label, widget) in enumerate(rows):
            caption = Gtk.Label(label=label, xalign=0)
            grid.attach(caption, 0, row, 1, 1)
            grid.attach(widget, 1, row, 1, 1)
        grid.set_column_homogeneous(False)
        grid.get_child_at(0, 0).set_hexpand(True)

        self.copy_btn = Gtk.Button(label="Скопировать настройки прокси для приложений")
        self.copy_btn.connect("clicked", self._on_copy_env)
        grid.attach(self.copy_btn, 0, len(rows), 2, 1)

        self.firefox_btn = Gtk.Button(label="Открыть Firefox через туннель")
        self.firefox_btn.set_tooltip_text(
            "Запустить туннель (если выключен) и открыть Firefox отдельным профилем, "
            "направленным на локальный прокси. Настройки основного профиля не меняются"
        )
        self.firefox_btn.connect("clicked", self._on_firefox_clicked)
        grid.attach(self.firefox_btn, 0, len(rows) + 1, 2, 1)

        outer.pack_start(frame, False, False, 0)

        log_frame = Gtk.Frame(label="Журнал туннеля")
        log_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=10)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_buffer = self.log_view.get_buffer()
        self._log_tags = {
            "info": self.log_buffer.create_tag("info", foreground="#9b9b95"),
            "ok": self.log_buffer.create_tag("ok", foreground="#d4ff4f"),
            "warn": self.log_buffer.create_tag("warn", foreground="#ffb86b"),
            "error": self.log_buffer.create_tag("error", foreground="#ff7b72"),
        }
        scroller.add(self.log_view)
        log_box.pack_start(scroller, True, True, 0)

        log_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        clear_btn = Gtk.Button(label="Очистить журнал")
        clear_btn.connect("clicked", lambda *_: self.log_buffer.set_text(""))
        log_actions.pack_end(clear_btn, False, False, 0)
        log_box.pack_start(log_actions, False, False, 0)

        log_frame.add(log_box)
        outer.pack_start(log_frame, True, True, 0)

        self._log("info", "ProxyShield готов. Загрузите и проверьте прокси, затем запустите туннель.")
        return outer

    def _build_about_tab(self) -> Gtk.Widget:
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        label = Gtk.Label(xalign=0, yalign=0)
        label.set_line_wrap(True)
        label.set_margin_top(24)
        label.set_margin_bottom(24)
        label.set_margin_start(28)
        label.set_margin_end(28)
        label.set_markup(
            "<span size='x-large' weight='bold'>ProxyShield</span>\n"
            "<span foreground='#9b9b95'>Десктопный туннель-клиент для бесплатных прокси-листов</span>\n\n"
            "<b>Что делает</b>\n"
            "• Скачивает списки HTTP / SOCKS4 / SOCKS5 прокси из открытых источников.\n"
            "• Параллельно проверяет доступность, задержку, внешний IP, анонимность и страну.\n"
            "• Поднимает локальный SOCKS5 и HTTP-прокси и гонит трафик приложений через пул "
            "с ротацией и автоматическим failover.\n"
            "• Kill-switch: если ни один прокси не доступен, соединение отклоняется — "
            "прямого выхода в интернет нет никогда.\n"
            "• «Только HTTPS»: по умолчанию через прокси пропускаются только "
            "зашифрованные соединения (443/8443).\n"
            "• DNS-over-HTTPS: имена резолвятся зашифрованно, без утечки DNS.\n\n"
            "<b>Как пользоваться</b>\n"
            "1. Вкладка «Прокси» → «Обновить списки».\n"
            "2. «Проверить всё» (или выберите строки и «Проверить выбранные»).\n"
            "3. Вкладка «Туннель» → настройте порты и стратегию → «Запустить туннель».\n"
            "4. Направьте приложение на SOCKS5 127.0.0.1:1080 (рекомендуется, "
            "с удалённым DNS) или HTTP 127.0.0.1:8080. Кнопка на вкладке «Туннель» "
            "копирует готовые переменные окружения.\n"
            "   Кнопка «Открыть Firefox через туннель» сама поднимает туннель и открывает "
            "Firefox отдельным профилем, уже направленным на локальный прокси — "
            "настройки вашего основного профиля браузера не меняются.\n\n"
            "<b>Проверка командой curl</b>\n"
            "<tt>curl -x socks5h://127.0.0.1:1080 https://api.ipify.org</tt>\n\n"
            "<b>Важно о безопасности</b>\n"
            "Бесплатные прокси не заслуживают доверия: их владельцы видят "
            "незашифрованный трафик, могут его менять и подсовывать контент. "
            "HTTPS защищает данные end-to-end, а прокси видит лишь домен. Не отключайте "
            "«Только HTTPS» для банков и госуслуг и вообще не входите через чужие прокси "
            "в чувствительные аккаунты. Приложение — инструмент для приватности "
            "и тестирования; соблюдайте законодательство своей юрисдикции."
        )
        scroller.add(label)
        return scroller

    # ------------------------------------------------------------ settings

    def _load_widgets_from_settings(self) -> None:
        s = self.settings
        self.spin_socks.set_value(int(s.get("socks_port", 1080)))
        self.spin_http.set_value(int(s.get("http_port", 8080)))
        self.combo_strategy.set_active_id(s.get("strategy", "round_robin"))
        self.switch_https.set_active(bool(s.get("https_only", True)))
        self.switch_doh.set_active(bool(s.get("doh", True)))
        self.fetch_check_btn.set_active(bool(s.get("check_on_fetch", False)))
        self.filter_combo.set_active_id(self.filter_mode if self.filter_mode in dict(FILTERS) else "all")

    def _collect_settings(self) -> dict:
        return {
            "socks_port": int(self.spin_socks.get_value()),
            "http_port": int(self.spin_http.get_value()),
            "strategy": self.combo_strategy.get_active_id() or "round_robin",
            "https_only": self.switch_https.get_active(),
            "doh": self.switch_doh.get_active(),
            "check_workers": int(self.settings.get("check_workers", 48)),
            "check_timeout": float(self.settings.get("check_timeout", 8)),
            "check_on_fetch": self.fetch_check_btn.get_active(),
            "sort_key": self.sort_key,
            "filter": self.filter_mode,
        }

    # ------------------------------------------------------------- helpers

    def _post(self, func, *args) -> None:
        """Поставить обновление UI в очередь (можно звать из любого потока)."""
        self._ui_queue.put((func, args))

    def _drain_ui_queue(self) -> bool:
        for _ in range(300):
            try:
                func, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                func(*args)
            except Exception as exc:  # не роняем главный цикл из-за одного сбоя
                print(f"UI-очередь: {func} упал: {type(exc).__name__}: {exc}")  # noqa: T201
        return True

    def _dialog(self, title: str, text: str) -> None:
        dialog = Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.OK,
            text=title,
        )
        dialog.format_secondary_text(text)
        dialog.run()
        dialog.destroy()

    def _log(self, level: str, message: str) -> None:
        buf = self.log_buffer
        tag = self._log_tags.get(level, self._log_tags["info"])
        stamp = time.strftime("%H:%M:%S")
        buf.insert_with_tags(buf.get_end_iter(), f"{stamp}  {message}\n", tag)
        if buf.get_line_count() > 2000:
            start = buf.get_start_iter()
            cut = buf.get_iter_at_line(buf.get_line_count() - 1500)
            buf.delete(start, cut)
        self.log_view.scroll_to_iter(buf.get_end_iter(), 0.0, False, 0.0, 0.0)

    def _copy(self, text: str) -> None:
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clipboard.set_text(text, -1)
        clipboard.store()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for widget in (self.fetch_btn, self.check_all_btn, self.check_sel_btn, self.remove_dead_btn):
            widget.set_sensitive(not busy)
        self.stop_btn.set_sensitive(busy)
        self.progress.set_visible(busy)
        if not busy:
            self.progress.set_fraction(0.0)

    def _sort_value(self, proxy: Proxy):
        key = self.sort_key
        if key == "protocol":
            return (proxy.protocol, proxy.host, proxy.port)
        if key == "address":
            return (proxy.host, proxy.port)
        if key == "country":
            return (proxy.country == "", proxy.country, proxy.city)
        if key == "latency":
            return (proxy.alive is not True, proxy.latency_ms if proxy.latency_ms is not None else 1e9)
        if key == "anonymity":
            return (_ANON_ORDER.get(proxy.anonymity, 2), proxy.latency_ms or 1e9)
        if key == "status":
            return (_STATUS_ORDER.get(proxy.alive, 1), proxy.latency_ms or 1e9)
        return proxy.address

    def _visible_items(self) -> list[Proxy]:
        items = list(self.proxies.values())
        mode = self.filter_mode
        if mode == "alive":
            items = [p for p in items if p.alive is True and not p.is_too_slow]
        elif mode == "dead":
            items = [p for p in items if p.alive is False]
        elif mode == "elite":
            items = [p for p in items if p.alive is True and p.anonymity == "elite" and not p.is_too_slow]
        elif mode == "unchecked":
            items = [p for p in items if p.alive is None]
        query = self.search_text.strip().lower()
        if query:
            items = [
                p
                for p in items
                if query in p.address.lower()
                or query in p.country.lower()
                or query in p.city.lower()
                or query in p.protocol
            ]
        items.sort(key=self._sort_value, reverse=self.sort_reverse)
        return items

    def populate(self) -> None:
        self.store.clear()
        self._row_paths.clear()
        for proxy in self._visible_items():
            self.store.append(
                [
                    proxy.protocol_label,
                    proxy.address,
                    proxy.country_label,
                    proxy.latency_label,
                    proxy.anonymity_label,
                    proxy.status_label,
                    proxy,
                ]
            )
            self._row_paths[proxy.key] = len(self.store) - 1
        for key, column in self._columns.items():
            active = key == self.sort_key
            column.set_sort_indicator(active)
            if active:
                column.set_sort_order(
                    Gtk.SortType.DESCENDING if self.sort_reverse else Gtk.SortType.ASCENDING
                )
        self._update_counts()

    def _update_counts(self) -> None:
        total = len(self.proxies)
        alive = sum(1 for p in self.proxies.values() if p.alive is True and not p.is_too_slow)
        shown = len(self.store)
        self.counts_label.set_text(f"Всего: {total} · живых: {alive} · в списке: {shown}")

    def _update_row(self, proxy: Proxy) -> None:
        row = self._row_paths.get(proxy.key)
        if row is None or row >= len(self.store):
            return
        path = Gtk.TreePath.new_from_indices([row])
        tree_iter = self.store.get_iter(path)
        current = self.store.get_value(tree_iter, COL_OBJECT)
        if current is not proxy:  # список пересортирован во время проверки
            return
        self.store.set(
            tree_iter,
            COL_PROTO, proxy.protocol_label,
            COL_ADDR, proxy.address,
            COL_COUNTRY, proxy.country_label,
            COL_LATENCY, proxy.latency_label,
            COL_ANON, proxy.anonymity_label,
            COL_STATUS, proxy.status_label,
            COL_OBJECT, proxy,
        )

    # ------------------------------------------------------------- actions

    def _on_sort_clicked(self, key: str) -> None:
        if self.sort_key == key:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_key = key
            self.sort_reverse = False
        self.populate()

    def _on_filter_changed(self, combo: Gtk.ComboBoxText) -> None:
        if self._loading_widgets:
            return
        self.filter_mode = combo.get_active_id() or "all"
        self.populate()

    def _on_search_changed(self, entry: Gtk.Entry) -> None:
        if self._search_source:
            GLib.source_remove(self._search_source)
        self._search_source = GLib.timeout_add(250, self._apply_search)

    def _apply_search(self) -> bool:
        self._search_source = 0
        self.search_text = self.search_entry.get_text()
        self.populate()
        return False

    def _on_row_activated(self, tree, path, column) -> None:
        model = tree.get_model()
        proxy = model.get_value(model.get_iter(path), COL_OBJECT)
        if proxy is not None:
            self._copy(f"{proxy.protocol}://{proxy.address}")
            self.message_label.set_text(f"Скопировано: {proxy.protocol}://{proxy.address}")

    def _on_fetch_clicked(self, _button) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self._stop_event.clear()
        self.progress.set_fraction(0.0)
        self.message_label.set_text("Скачиваю списки прокси…")
        # Настройки читаем в UI-потоке: виджеты нельзя трогать из рабочего потока.
        check_new = self.fetch_check_btn.get_active()
        workers = int(self.settings.get("check_workers", 48))
        timeout = float(self.settings.get("check_timeout", 8))

        def worker():
            added = 0
            skipped_slow = 0
            removed_dead = 0
            removed_slow = 0

            def progress(done, total, name, count, error):
                self._post(self._on_fetch_progress, done, total, name, count, error)

            try:
                found = fetch_all(progress=progress)
                fresh = [
                    proxy
                    for key, proxy in found.items()
                    if key not in self.proxies and not proxy.is_too_slow
                ]
                if check_new and fresh:
                    # Режим «Проверять новые при загрузке»: сервер, не прошедший
                    # проверку доступности или скорости, в список не добавляется.
                    def check_progress(done, total, proxy):
                        self._post(self._on_check_progress, done, total, proxy)

                    checked = check_many(
                        fresh,
                        workers=workers,
                        timeout=timeout,
                        progress=check_progress,
                        should_stop=self._stop_event.is_set,
                    )
                    # В список попадают только фактически проверенные и пригодные;
                    # непроверенные (проверка остановлена) не добавляем.
                    fresh, removed_dead, removed_slow = partition_usable(checked)
                for proxy in fresh:
                    self.proxies[proxy.key] = proxy
                    added += 1
                save_proxies(list(self.proxies.values()))
                self._post(self._on_fetch_done, added, len(found), skipped_slow, removed_dead, removed_slow)
            except Exception as exc:
                self._post(self._on_fetch_error, str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_fetch_progress(self, done, total, name, count, error) -> bool:
        self.progress.set_fraction(done / max(1, total))
        suffix = f" +{count}" if count else ""
        err = f" · ошибка: {error}" if error else ""
        self.message_label.set_text(f"[{done}/{total}] {name}{suffix}{err}")
        return False

    def _on_fetch_done(
        self, added: int, found: int, skipped_slow: int = 0, removed_dead: int = 0, removed_slow: int = 0
    ) -> bool:
        self._set_busy(False)
        self.populate()
        text = f"Добавлено новых: {added} (найдено уникальных: {found})"
        if skipped_slow:
            text += f" · отброшено по задержке (≥{MAX_LATENCY_MS} мс): {skipped_slow}"
        if removed_dead:
            text += f" · не прошли проверку (мёртвые): {removed_dead}"
        if removed_slow:
            text += f" · не прошли проверку (медленные ≥{MAX_LATENCY_MS} мс): {removed_slow}"
        self.message_label.set_text(text)
        return False

    def _on_fetch_error(self, error: str) -> bool:
        self._set_busy(False)
        self.message_label.set_text(f"Ошибка загрузки: {error}")
        self._dialog("Не удалось загрузить списки", error)
        return False

    def _on_check_all(self, _button) -> None:
        self._start_check(list(self.proxies.values()))

    def _on_check_selected(self, _button) -> None:
        model, paths = self.tree.get_selection().get_selected_rows()
        selected = []
        for path in paths:
            proxy = model.get_value(model.get_iter(path), COL_OBJECT)
            if proxy is not None:
                selected.append(proxy)
        if not selected:
            self._dialog("Ничего не выбрано", "Выделите строки в таблице прокси.")
            return
        self._start_check(selected)

    def _start_check(self, proxies: list[Proxy]) -> None:
        if self._busy or not proxies:
            if not proxies:
                self._dialog("Список пуст", "Сначала нажмите «Обновить списки».")
            return
        self._set_busy(True)
        self._stop_event.clear()
        self.progress.set_fraction(0.0)
        self.message_label.set_text(f"Проверяю {len(proxies)} прокси…")
        workers = int(self.settings.get("check_workers", 48))
        timeout = float(self.settings.get("check_timeout", 8))

        def worker():
            removed_dead = 0
            removed_slow = 0
            try:
                check_many(
                    proxies,
                    workers=workers,
                    timeout=timeout,
                    progress=lambda done, total, proxy: self._post(
                        self._on_check_progress, done, total, proxy
                    ),
                    should_stop=self._stop_event.is_set,
                )
                # Программа сама удаляет мёртвые и медленные серверы из списка
                # и кэша: после проверки остаются только живые с задержкой
                # < MAX_LATENCY_MS (и непроверенные вне этой партии).
                kept, removed_dead, removed_slow = partition_usable(proxies)
                kept_keys = {p.key for p in kept}
                for proxy in proxies:
                    if proxy.key not in kept_keys:
                        self.proxies.pop(proxy.key, None)
                alive = [p for p in kept if p.alive]
                if alive and not self._stop_event.is_set():
                    self._post(self._set_message, "Геолокация exit-IP…")
                    enrich_countries(alive)
                save_proxies(list(self.proxies.values()))
            finally:
                self._post(self._on_check_finished, len(proxies), removed_dead, removed_slow)

        threading.Thread(target=worker, daemon=True).start()

    def _set_message(self, text: str) -> bool:
        self.message_label.set_text(text)
        return False

    def _on_check_progress(self, done: int, total: int, proxy: Proxy) -> bool:
        self.progress.set_fraction(done / max(1, total))
        self._update_row(proxy)
        mark = "OK" if proxy.alive else "ERR"
        extra = f"{proxy.latency_label} · {proxy.anonymity_label}" if proxy.alive else (proxy.error or "")[:70]
        self.message_label.set_text(f"[{done}/{total}] {mark} {proxy.address} {extra}")
        return False

    def _on_check_finished(
        self, checked: int, removed_dead: int = 0, removed_slow: int = 0
    ) -> bool:
        self._set_busy(False)
        self.populate()
        alive = sum(1 for p in self.proxies.values() if p.alive is True and not p.is_too_slow)
        text = f"Проверено: {checked} · живых в кэше: {alive}"
        if removed_dead:
            text += f" · удалено мёртвых: {removed_dead}"
        if removed_slow:
            text += f" · удалено медленных (≥{MAX_LATENCY_MS} мс): {removed_slow}"
        self.message_label.set_text(text)
        self._update_tunnel_button()
        return False

    def _on_remove_dead(self, _button) -> None:
        dead = [p for p in self.proxies.values() if p.alive is False]
        if not dead:
            self.message_label.set_text("Мёртвых прокси нет")
            return
        dialog = Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.OK_CANCEL,
            text=f"Удалить {len(dead)} неработающих прокси?",
        )
        if dialog.run() == Gtk.ResponseType.OK:
            for proxy in dead:
                self.proxies.pop(proxy.key, None)
            save_proxies(list(self.proxies.values()))
            self.populate()
            self._update_tunnel_button()
            self.message_label.set_text(f"Удалено: {len(dead)}")
        dialog.destroy()

    # -------------------------------------------------------------- tunnel

    def _on_tunnel_button(self, _button) -> None:
        if self.server_thread is not None:
            self._stop_tunnel()
        else:
            self._start_tunnel()

    def _update_tunnel_button(self) -> None:
        if self.server_thread is not None:
            return
        alive = sum(1 for p in self.proxies.values() if p.alive is True and not p.is_too_slow)
        self.tunnel_btn.set_sensitive(alive > 0)
        self.tunnel_btn.set_tooltip_text(
            "" if alive else "Сначала загрузите и проверьте прокси на вкладке «Прокси»"
        )

    def _start_tunnel(self) -> bool:
        alive = [p for p in self.proxies.values() if p.alive is True and not p.is_too_slow]
        if not alive:
            self._dialog("Нет проверенных прокси", "Сначала загрузите и проверьте прокси.")
            return False
        settings = self._collect_settings()
        pool = ProxyPool(alive, strategy=settings["strategy"])
        server = LocalProxyServer(
            pool,
            socks_port=settings["socks_port"],
            http_port=settings["http_port"],
            https_only=settings["https_only"],
            doh=settings["doh"],
            on_event=lambda level, msg: self._post(self._log, level, msg),
        )
        self.server_thread = ServerThread(
            server,
            on_started=lambda: self._post(self._tunnel_started),
            on_stopped=lambda: self._post(self._tunnel_stopped),
            on_error=lambda exc: self._post(self._tunnel_error, str(exc)),
        )
        self.tunnel_btn.set_sensitive(False)
        self.tunnel_pill.set_text("Запуск…")
        self.server_thread.start()
        return True

    def _stop_tunnel(self) -> None:
        if self.server_thread is not None:
            self.tunnel_btn.set_sensitive(False)
            self.tunnel_pill.set_text("Остановка…")
            self.server_thread.stop()

    def _tunnel_started(self) -> bool:
        self.tunnel_btn.set_label("Остановить туннель")
        self.tunnel_btn.set_sensitive(True)
        self.tunnel_btn.get_style_context().remove_class("suggested-action")
        self.tunnel_btn.get_style_context().add_class("destructive-action")
        self.tunnel_pill.set_text("Туннель активен")
        self.tunnel_pill.get_style_context().add_class("active")
        self.tunnel_pill.get_style_context().remove_class("failed")
        if self._pending_firefox:
            self._pending_firefox = False
            self._launch_firefox()
        return False

    def _tunnel_stopped(self) -> bool:
        self._pending_firefox = False
        self.server_thread = None
        self.tunnel_btn.set_label("Запустить туннель")
        self.tunnel_pill.set_text("Туннель выключен")
        self.tunnel_pill.get_style_context().remove_class("active")
        self.tunnel_pill.get_style_context().remove_class("failed")
        self.tunnel_btn.get_style_context().remove_class("destructive-action")
        self.tunnel_btn.get_style_context().add_class("suggested-action")
        self._update_tunnel_button()
        return False

    def _tunnel_error(self, error: str) -> bool:
        self._pending_firefox = False
        self.tunnel_pill.set_text("Ошибка")
        self.tunnel_pill.get_style_context().add_class("failed")
        self._log("error", f"Не удалось запустить туннель: {error}")
        self._dialog("Не удалось запустить туннель", error)
        return False

    def _on_copy_env(self, _button) -> None:
        socks = int(self.spin_socks.get_value())
        http = int(self.spin_http.get_value())
        lines = [f'export all_proxy="socks5h://127.0.0.1:{socks}"']
        if http:
            lines = [
                f'export http_proxy="http://127.0.0.1:{http}"',
                f'export https_proxy="http://127.0.0.1:{http}"',
                *lines,
            ]
        self._copy("\n".join(lines) + "\n")
        self._log("info", "Переменные окружения скопированы в буфер обмена")

    def _on_firefox_clicked(self, _button) -> None:
        if self.server_thread is not None:
            self._launch_firefox()
            return
        # Туннель выключен: запускаем его и открываем Firefox, когда поднимется.
        self._pending_firefox = True
        if not self._start_tunnel():
            self._pending_firefox = False

    def _launch_firefox(self) -> None:
        binary = shutil.which("firefox")
        if not binary:
            self._dialog("Firefox не найден", "Исполняемый файл firefox не найден в PATH.")
            return
        if self.server_thread is not None:
            socks_port = self.server_thread.server.socks_port
            http_port = self.server_thread.server.http_port
        else:
            settings = self._collect_settings()
            socks_port = settings["socks_port"]
            http_port = settings["http_port"]
        profile = _firefox_profile_dir()
        try:
            profile.mkdir(parents=True, exist_ok=True)
            (profile / "user.js").write_text(
                _firefox_user_js(socks_port, http_port), encoding="utf-8"
            )
            if not _firefox_profile_running(profile):
                # Убираем замок от упавшего экземпляра, иначе Firefox покажет
                # диалог «профиль уже используется».
                for name in (".parentlock", "lock"):
                    try:
                        (profile / name).unlink()
                    except OSError:
                        pass
            subprocess.Popen(
                [binary, "--profile", str(profile)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            self._log("error", f"Не удалось запустить Firefox: {exc}")
            self._dialog("Не удалось запустить Firefox", str(exc))
            return
        self._log(
            "info",
            "Firefox запущен через туннель (отдельный профиль ProxyShield; "
            "настройки основного профиля не изменены)",
        )
        self.message_label.set_text("Firefox запущен через туннель")

    # -------------------------------------------------------------- window

    def _on_destroy(self, *_args) -> None:
        save_settings(self._collect_settings())
        save_proxies(list(self.proxies.values()))
        if self.server_thread is not None:
            self.server_thread.stop()


class ProxyShield(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="ru.port78.proxyshield")

    def do_activate(self) -> None:
        window = self.get_active_window()
        if window is None:
            window = ProxyShieldWindow(self)
        window.show_all()
        window.present()


def main(argv=None) -> int:
    app = ProxyShield()
    return app.run(argv)
