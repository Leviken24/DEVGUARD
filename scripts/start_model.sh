#!/usr/bin/env bash
# Download a small open model and serve it on this machine (Linux x64, no GPU, no account).
# Everything is pinned by checksum, so a changed download stops the run.
set -euo pipefail

DIR="${DEVGUARD_MODEL_DIR:-$HOME/.cache/devguard-model}"
PORT="${DEVGUARD_PORT:-8080}"

BUILD=b13815
SERVER_SHA=db354ecef7315d0533835cd1c39cbd8ae2fece6976b3e6af6a8f0871075920ec
# Qwen3.5-4B, 4-bit, 2.7 GB, from Docker Hub's public "ai/qwen3.5" repository.
MODEL_SHA=00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4

mkdir -p "$DIR"
cd "$DIR"

if [ ! -f server.tar.gz ]; then
  curl -sSfL --retry 3 -o server.part \
    "https://github.com/ggml-org/llama.cpp/releases/download/$BUILD/llama-$BUILD-bin-ubuntu-x64.tar.gz"
  mv server.part server.tar.gz
fi
if [ ! -f model.gguf ]; then
  token=$(curl -sSf --retry 3 "https://auth.docker.io/token?service=registry.docker.io&scope=repository:ai/qwen3.5:pull" \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
  curl -sSfL --retry 3 -H "Authorization: Bearer $token" -o model.part \
    "https://registry-1.docker.io/v2/ai/qwen3.5/blobs/sha256:$MODEL_SHA"
  mv model.part model.gguf
fi
printf '%s  server.tar.gz\n%s  model.gguf\n' "$SERVER_SHA" "$MODEL_SHA" | sha256sum -c -

tar -xzf server.tar.gz
nohup "./llama-$BUILD/llama-server" -m model.gguf --host 127.0.0.1 --port "$PORT" \
  -c 8192 -np 1 --reasoning-budget 0 > server.log 2>&1 &
pid=$!
for _ in $(seq 90); do
  if curl -sf --noproxy 127.0.0.1 "http://127.0.0.1:$PORT/health" > /dev/null; then
    echo "Model is ready on port $PORT (process $pid)."
    exit 0
  fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 2
done
echo "The model did not start:" >&2
tail -n 30 server.log >&2
exit 1
