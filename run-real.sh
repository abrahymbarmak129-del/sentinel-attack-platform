#!/bin/sh
# Start the local lab page. Needs Node (the Thertix platform already uses it).
# Your gateway should be running first, on 127.0.0.1:8787.
cd "$(dirname "$0")" || exit 1
exec node runner/server.cjs "$@"
