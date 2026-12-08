#!/bin/sh
# Keep the established lab command while the recorder uses Python for parsing.
exec python3 "$(dirname "$0")/lab-run.py" "$@"
