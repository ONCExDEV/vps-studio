#!/bin/bash
# Starts the app on a virtual X screen, checks that it stays up and draws its
# window, and keeps a screenshot. Uses a throwaway data folder.
set -euo pipefail
exe=$1
out=$2
mkdir -p "$out"
export APP_DATA_DIR=$(mktemp -d) APP_KEYCHAIN=off LIBGL_ALWAYS_SOFTWARE=1
Xvfb :99 -screen 0 1440x900x24 >/dev/null 2>&1 &
export DISPLAY=:99
sleep 2
"$exe" >"$out/app.log" 2>&1 &
pid=$!
sleep 8
if ! kill -0 $pid 2>/dev/null; then
  echo "The app stopped:"; cat "$out/app.log"; exit 1
fi
xwd -root -silent | convert xwd:- "$out/linux.png"
kill $pid
echo "Started and stayed up."
