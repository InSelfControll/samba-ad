#!/bin/bash
# Clean end-to-end run: destroy the lab, rebuild it from nothing, run every test.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
"$HERE/lab/lab.sh" down
"$HERE/lab/lab.sh" up || exit 1
"$HERE/lab/lab.sh" ansible | tail -5 || exit 1
"$HERE/lab/lab.sh" dc2 || exit 1
"$HERE/acceptance.sh" all
