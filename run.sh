#!/usr/bin/env bash
# Запуск ProxyShield из каталога проекта.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 app.py "$@"
