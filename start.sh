#!/bin/sh
# Запускаем nginx в фоне
nginx -g 'daemon on;'

# frps на переднем плане — чтобы Render видел процесс
exec frps -c /etc/frp/frps.toml