#!/bin/sh

child=
stop() {
    if [ -n "$child" ]; then
        kill "$child" 2>/dev/null
        wait "$child" 2>/dev/null
    fi
    exit 0
}
trap stop TERM INT

while :; do
    /usr/local/bin/sing-box sub tick &
    child=$!
    wait "$child"
    sleep 60 &
    child=$!
    wait "$child"
done
