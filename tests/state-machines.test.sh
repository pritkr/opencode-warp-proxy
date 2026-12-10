#!/usr/bin/env bash
# State-machine regression tests for opencode-proxy.
# Run from the repository root: bash tests/state-machines.test.sh
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROXY="$ROOT/bin/opencode-proxy"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ocf-state-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf 'PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }

extract() {
    awk -v name="$1" '
        index($0, name "() {") == 1 { inside = 1 }
        inside { print }
        inside && $0 == "}" { exit }
    ' "$PROXY"
}

LOCK_DIR="$TMP/lock.d"
PROBING_FLAG="$TMP/probing.flag"
LOCK_MAX_AGE_SECONDS=600
LOCK_ORPHAN_AGE_SECONDS=5
LOCK_HEARTBEAT_PID=""
for fn in lock_age_seconds pid_alive lock_is_stale acquire_lock release_lock; do
    eval "$(extract "$fn")"
done

reset_lock() {
    rm -rf "$LOCK_DIR" "$PROBING_FLAG"
    LOCK_HEARTBEAT_PID=""
}

# 1. A lock whose pid is dead is reclaimed immediately.
reset_lock
mkdir -p "$LOCK_DIR"; echo 999999 >"$LOCK_DIR/pid"
if acquire_lock 2 && [[ "$(cat "$LOCK_DIR/pid")" == "$$" ]]; then ok 'dead holder is reclaimed'; else bad 'dead holder is reclaimed'; fi
release_lock
[[ ! -d "$LOCK_DIR" ]] && ok 'release removes own lock' || bad 'release removes own lock'

# 2. A live holder with a fresh lease is respected and the waiter times out.
reset_lock
mkdir -p "$LOCK_DIR"; echo $$ >"$LOCK_DIR/pid"
if acquire_lock 1; then bad 'fresh live holder blocks takeover'; else ok 'fresh live holder blocks takeover'; fi
[[ -d "$LOCK_DIR" ]] && ok 'timed-out waiter leaves the holder lock intact' || bad 'timed-out waiter leaves the holder lock intact'
reset_lock

# 3. A live holder past the stale ceiling is evicted.
reset_lock
mkdir -p "$LOCK_DIR"; echo $$ >"$LOCK_DIR/pid"; touch -t 202001010000 "$LOCK_DIR/pid"
LOCK_MAX_AGE_SECONDS=60
if acquire_lock 2; then ok 'stale live holder is evicted'; else bad 'stale live holder is evicted'; fi
release_lock
LOCK_MAX_AGE_SECONDS=600
reset_lock

# 4. A fresh orphan (crash between mkdir and pid write) is respected briefly.
reset_lock
mkdir -p "$LOCK_DIR"
if acquire_lock 1; then bad 'fresh orphan is respected'; else ok 'fresh orphan is respected'; fi
reset_lock

# 5. An old orphan is reclaimed.
reset_lock
mkdir -p "$LOCK_DIR"; touch -t 202001010000 "$LOCK_DIR"
if acquire_lock 2; then ok 'stale orphan is reclaimed'; else bad 'stale orphan is reclaimed'; fi
release_lock
reset_lock

# 6. release_lock never deletes a lock taken over by someone else.
reset_lock
if acquire_lock 2; then
    echo 999999 >"$LOCK_DIR/pid"
    release_lock
    if [[ -d "$LOCK_DIR" ]]; then ok 'release leaves a foreign lock alone'; else bad 'release leaves a foreign lock alone'; fi
    echo $$ >"$LOCK_DIR/pid"
    release_lock
    [[ ! -d "$LOCK_DIR" ]] && ok 'release removes the lock once ownership returns' || bad 'release removes the lock once ownership returns'
else
    bad 'release ownership setup'
fi
reset_lock

# 7. WARP status parsing must never treat Disconnected as Connected.
WARP_CLI="$TMP/warp-stub"
cat >"$WARP_CLI" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "${WARP_STUB_OUTPUT:-}"
exit "${WARP_STUB_EXIT:-0}"
STUB
chmod +x "$WARP_CLI"
WARP_PORT=40000
for fn in warp_available warp_connected warp_proxy_mode; do
    eval "$(extract "$fn")"
done

check_warp() {
    local label="$1" output="$2" want="$3"
    if WARP_STUB_OUTPUT="$output" warp_connected; then
        [[ "$want" == yes ]] && ok "warp_connected: $label" || bad "warp_connected: $label"
    else
        [[ "$want" == no ]] && ok "warp_connected: $label" || bad "warp_connected: $label"
    fi
}
check_warp 'standalone Connected' 'Connected' yes
check_warp 'Status update prefix' 'Status update: Connected' yes
check_warp 'Disconnected' 'Disconnected' no
check_warp 'Status update Disconnected' 'Status update: Disconnected' no
check_warp 'Connecting' 'Connecting' no

check_mode() {
    local label="$1" output="$2" want="$3"
    if WARP_STUB_OUTPUT="$output" warp_proxy_mode; then
        [[ "$want" == yes ]] && ok "warp_proxy_mode: $label" || bad "warp_proxy_mode: $label"
    else
        [[ "$want" == no ]] && ok "warp_proxy_mode: $label" || bad "warp_proxy_mode: $label"
    fi
}
check_mode 'proxy 40000' 'Mode: WarpProxy on port 40000' yes
check_mode 'proxy on another port' 'Mode: WarpProxy on port 40001' no
check_mode 'full tunnel' 'Mode: Warp' no

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]