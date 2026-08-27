#!/bin/sh
set -eu

umask 077
install -m 0400 -o nobody -g nobody /data/options.json /tmp/options.json
export OPTIONS_PATH=/tmp/options.json

exec su-exec nobody python -m app.main
