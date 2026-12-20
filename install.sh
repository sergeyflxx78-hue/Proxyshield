#!/usr/bin/env bash
# Установка ProxyShield на новом устройстве:
#   - проверка Python и GTK3/PyGObject (при необходимости ставит системные пакеты);
#   - ярлык в меню приложений и на рабочем столе с правильными путями.
#
# Использование: ./install.sh [--no-deps] [--no-shortcut]
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
INSTALL_DEPS=1
INSTALL_SHORTCUT=1

for arg in "$@"; do
    case "$arg" in
        --no-deps) INSTALL_DEPS=0 ;;
        --no-shortcut) INSTALL_SHORTCUT=0 ;;
        -h|--help)
            sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Неизвестный аргумент: $arg (см. --help)" >&2
            exit 2
            ;;
    esac
done

echo "==> Каталог приложения: $APP_DIR"

# ---------- Python ----------
if ! command -v "$PYTHON" >/dev/null 2>&1; then
    echo "ОШИБКА: не найден $PYTHON. Установите Python 3.10+." >&2
    exit 1
fi
"$PYTHON" - <<'EOF'
import sys
if sys.version_info < (3, 10):
    sys.exit("ОШИБКА: нужен Python 3.10+, найден %s" % sys.version.split()[0])
print("==> Python", sys.version.split()[0])
EOF

# ---------- GTK3 / PyGObject ----------
gtk_ok() {
    "$PYTHON" -c "import gi; gi.require_version('Gtk', '3.0'); from gi.repository import Gtk" >/dev/null 2>&1
}

if gtk_ok; then
    echo "==> GTK3 и PyGObject уже установлены"
elif [ "$INSTALL_DEPS" -eq 0 ]; then
    echo "ОШИБКА: нет GTK3/PyGObject, а установка зависимостей отключена (--no-deps)." >&2
    exit 1
else
    echo "==> GTK3/PyGObject не найдены, устанавливаю системные пакеты…"
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update -qq && sudo apt-get install -y python3-gi gir1.2-gtk-3.0
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3-gobject gtk3
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -S --noconfirm python-gobject gtk3
    else
        echo "ОШИБКА: неизвестный пакетный менеджер. Установите GTK3 и PyGObject вручную." >&2
        exit 1
    fi
    if ! gtk_ok; then
        echo "ОШИБКА: GTK3/PyGObject всё ещё недоступны после установки." >&2
        exit 1
    fi
fi

chmod +x "$APP_DIR/run.sh" "$APP_DIR/app.py" "$APP_DIR/cli.py" 2>/dev/null || true

# ---------- Ярлыки ----------
if [ "$INSTALL_SHORTCUT" -eq 1 ]; then
    APPS_DIR="$HOME/.local/share/applications"
    mkdir -p "$APPS_DIR"

    DESKTOP_FILE="$APPS_DIR/proxyshield.desktop"
    cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=ProxyShield
Comment=Анонимный туннель через бесплатные прокси
Exec="$APP_DIR/run.sh"
Path=$APP_DIR
Icon=network-vpn
Terminal=false
Categories=Network;
Keywords=proxy;vpn;tunnel;прокси;туннель;
StartupNotify=true
EOF
    chmod +x "$DESKTOP_FILE"
    echo "==> Ярлык в меню: $DESKTOP_FILE"

    DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
    [ -n "$DESKTOP_DIR" ] || DESKTOP_DIR="$HOME/Desktop"
    if [ -d "$DESKTOP_DIR" ]; then
        cp "$DESKTOP_FILE" "$DESKTOP_DIR/ProxyShield.desktop"
        chmod +x "$DESKTOP_DIR/ProxyShield.desktop"
        echo "==> Ярлык на рабочем столе: $DESKTOP_DIR/ProxyShield.desktop"
    fi

    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
    kbuildsycoca6 >/dev/null 2>&1 || kbuildsycoca5 >/dev/null 2>&1 || true
fi

echo
echo "Готово. Запуск: ./run.sh  (или ProxyShield из меню приложений)"
