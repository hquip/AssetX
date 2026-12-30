#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077

random_hex() { od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }

if [[ ! -f config.yaml ]]; then
  cp config.yaml.example config.yaml
fi
if [[ ! -f runtime.env ]]; then
  cp runtime.env.example runtime.env
fi
if ! grep -q '^GHOST_NODE_ID=.' runtime.env; then
  if [[ -s .ghost_node_id ]]; then
    node_id=$(tr -d '\r\n' < .ghost_node_id)
  else
    node_id=$(random_hex 16)
  fi
  printf '\nGHOST_NODE_ID=%s\n' "$node_id" >> runtime.env
fi
if ! grep -q '^GHOST_AUTH_TOKEN=.' runtime.env; then
  printf '\nGHOST_AUTH_TOKEN=%s\n' "$(random_hex 32)" >> runtime.env
fi
chmod 600 runtime.env config.yaml
set -a
source ./runtime.env
set +a
printf '%s\n' "$GHOST_NODE_ID" > .ghost_node_id
chmod 600 .ghost_node_id
if [[ -z ${GOMEMLIMIT:-} ]]; then
  memory_mib=$(awk '/MemTotal:/ {print int($2 / 1024 * 0.6)}' /proc/meminfo 2>/dev/null || echo 1024)
  (( memory_mib < 256 )) && memory_mib=256
  export GOMEMLIMIT="${memory_mib}MiB"
fi

if [[ ${1:-} == --prepare ]]; then exit 0; fi
if [[ $# == 0 ]]; then
  set -- server --config config.yaml --addr "${GHOST_LISTEN:-127.0.0.1:8099}"
fi
exec ./ghost "$@"
