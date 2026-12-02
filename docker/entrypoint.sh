#!/bin/sh
# Apply database migrations (idempotent) before starting the server.
set -e
python scripts/init_db.py
exec "$@"
