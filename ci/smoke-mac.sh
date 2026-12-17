#!/bin/bash
# Starts the app bundle, checks that it stays up, and keeps a screenshot.
# Uses a throwaway data folder.
set -euo pipefail
app=$1
out=$2
mkdir -p "$out"
export APP_DATA_DIR=$(mktemp -d) APP_KEYCHAIN=off
"$app/Contents/MacOS/vps-studio" >"$out/app.log" 2>&1 &
pid=$!
sleep 10
if ! kill -0 $pid 2>/dev/null; then
  echo "The app stopped:"; cat "$out/app.log"; exit 1
fi
screencapture -x "$out/macos.png" || true
kill $pid
echo "Started and stayed up."
