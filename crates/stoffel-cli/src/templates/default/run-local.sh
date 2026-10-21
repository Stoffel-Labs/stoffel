#!/usr/bin/env sh
set -eu

# Single-host development launcher: build the shared contract, start the coordinator
# and MPC nodes as separate processes, then wait for protocol readiness. The
# participant client remains separate; see README.md for the integration sequence.
# The `stoffel` CLI compiles the program and, as `stoffel run-node`, runs each
# development MPC node. Set STOFFEL_BIN to use one that is not on your PATH.
stoffel_bin=${STOFFEL_BIN:-stoffel}
if ! stoffel_path=$(command -v "$stoffel_bin"); then
  printf '%s\n' \
    "Missing the stoffel CLI, which runs the development MPC node processes: $stoffel_bin" \
    "Install it once:" \
    "  cargo install stoffel-cli --version 0.2.0 --locked" \
    "Then rerun this script. You can also set STOFFEL_BIN to an existing stoffel binary." >&2
  exit 1
fi
export STOFFEL_RUN_BIN="${STOFFEL_RUN_BIN:-$stoffel_path}"
if [ ! -x "$STOFFEL_RUN_BIN" ]; then
  printf '%s\n' "STOFFEL_RUN_BIN is not executable: $STOFFEL_RUN_BIN" >&2
  exit 1
fi

# Keep source, bytecode, generated Rust types, and service binaries in sync.
"$stoffel_bin" check
"$stoffel_bin" build --output artifacts/program.stflb
cargo build --bins
export STOFFEL_AUTO_ADDRESSES=1
target_dir=${CARGO_TARGET_DIR:-target}

"$target_dir/debug/stoffel-coordinator" prepare
# Endpoint selection is complete. Every long-lived process reads the same file.
unset STOFFEL_AUTO_ADDRESSES
"$target_dir/debug/stoffel-coordinator" serve &
pids=$!
trap 'kill $pids 2>/dev/null || true' EXIT INT TERM

parties=$(sed -n 's/^[[:space:]]*parties[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' Stoffel.toml)
party=0
while [ "$party" -lt "$parties" ]; do
  "$target_dir/debug/stoffel-server" "$party" &
  pids="$pids $!"
  party=$((party + 1))
done

printf '%s\n' "Waiting for MPC preprocessing to finish..."
# Process health is not enough: clients submit only after input masks are ready.
"$target_dir/debug/stoffel-coordinator" wait-ready
printf '%s\n' "Development Stoffel deployment is ready for participant input."
printf '%s\n' "In another terminal run: cargo run -- 42"
wait
