#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TARGET="all"
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#*=}"
      shift
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

run_one() {
  local tgt="$1"
  echo ">>> Running Go wire-compatibility interop harness against: ${tgt}"
  (
    cd "${SCRIPT_DIR}"
    go run ./cmd/interop --target "${tgt}" --repo-root "${REPO_ROOT}" "${EXTRA_ARGS[@]}"
  )
}

case "${TARGET}" in
  python)
    run_one python
    ;;
  node)
    run_one node
    ;;
  all)
    run_one python
    run_one node
    ;;
  *)
    echo "Usage: $0 --target <python|node|all> [extra go interop flags...]" >&2
    exit 2
    ;;
esac
