#!/bin/sh
# Подставляем токен из переменной окружения Render
sed -i "s/__TOKEN__/$FRPS_TOKEN/" /etc/frp/frps.toml

# Запускаем nginx в фоне
nginx -g 'daemon on;'
# frps на переднем плане — чтобы Render видел процесс
exec frps -c /etc/frp/frps.toml