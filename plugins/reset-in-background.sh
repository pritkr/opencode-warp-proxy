#!/bin/sh
set -u

export PATH="$HOME/.local/bin:$HOME/.opencode/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

REASON="${1:-manual}"
SESSION="${2:-unknown}"

STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/opencode"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/opencode"
LOG_FILE="$DATA_DIR/log/privacy-shield.log"
LOCK_DIR="/tmp/opencode-reset.lock.d"
MARKER="$STATE_DIR/reset-in-progress.json"
RESULT="$STATE_DIR/reset-result.json"
PROXY_BIN="$HOME/.local/bin/opencode-proxy"
DB="$DATA_DIR/opencode.db"

mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" 2>/dev/null || true

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  # Recover a lock left behind by a dead wrapper (or an empty/corrupt lock >5m old).
  HOLDER=""
  if [ -f "$LOCK_DIR/pid" ]; then
    HOLDER=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
  fi
  if [ -n "$HOLDER" ] && ! kill -0 "$HOLDER" 2>/dev/null; then
    rm -rf "$LOCK_DIR" 2>/dev/null || true
  elif [ -z "$HOLDER" ] && [ -d "$LOCK_DIR" ] && [ -n "$(find "$LOCK_DIR" -maxdepth 0 -mmin +5 2>/dev/null)" ]; then
    rm -rf "$LOCK_DIR" 2>/dev/null || true
  fi
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '[%s] [reset-bg] lock active; skipping duplicate reset (reason=%s session=%s)\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REASON" "$SESSION" >> "$LOG_FILE"
    exit 0
  fi
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true

write_json_state() {
  _target="$1"
  _mode="$2"
  _val="$3"
  _ts="$4"
  _tmp="${_target}.tmp.$$"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$_tmp" "$_mode" "$_val" "$_ts" "$REASON" "$SESSION" 2>/dev/null <<'PY' && mv -f "$_tmp" "$_target" 2>/dev/null || rm -f "$_tmp" 2>/dev/null || true
import json, sys
out, mode, val, ts, reason, sid = sys.argv[1:7]
if mode == "marker":
    obj = {"startedAt": int(ts), "reason": reason, "sessionID": sid}
else:
    obj = {"ok": (val == "true"), "finishedAt": int(ts), "reason": reason, "sessionID": sid}
with open(out, "w", encoding="utf-8") as f:
    json.dump(obj, f)
    f.write("\n")
PY
  else
    if [ "$_mode" = "marker" ]; then
      printf '{"startedAt":%s,"reason":"%s","sessionID":"%s"}\n' "$_ts" "$_val" "$SESSION" > "$_tmp" 2>/dev/null && mv -f "$_tmp" "$_target" 2>/dev/null || rm -f "$_tmp" 2>/dev/null || true
    else
      printf '{"ok":%s,"finishedAt":%s,"reason":"%s","sessionID":"%s"}\n' "$_val" "$_ts" "$REASON" "$SESSION" > "$_tmp" 2>/dev/null && mv -f "$_tmp" "$_target" 2>/dev/null || rm -f "$_tmp" 2>/dev/null || true
    fi
  fi
}

NOW_MS=$(($(date +%s) * 1000))
write_json_state "$MARKER" "marker" "$REASON" "$NOW_MS"

STATUS=1
cleanup() {
  trap - EXIT INT TERM
  LOCK_HOLDER=""
  if [ -f "$LOCK_DIR/pid" ]; then
    LOCK_HOLDER=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
  fi
  if [ -n "$LOCK_HOLDER" ] && [ "$LOCK_HOLDER" != "$$" ]; then
    return 0
  fi
  END_MS=$(($(date +%s) * 1000))
  OK_VAL="false"
  if [ "$STATUS" -eq 0 ]; then
    OK_VAL="true"
  fi
  write_json_state "$RESULT" "result" "$OK_VAL" "$END_MS"
  rm -f "$MARKER" 2>/dev/null || true
  rm -rf "$LOCK_DIR" 2>/dev/null || true
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

# Discover the actual model(s) used by the failing session and any other
# recently quota-failed sessions so `opencode-proxy reset` verifies the right
# model bucket instead of falsely passing on an unrelated free model.
if [ -f "$DB" ] && command -v python3 >/dev/null 2>&1; then
  PROBE_MODELS_CSV=$(python3 - "$DB" "$SESSION" 2>/dev/null <<'PY' || true
import json, sqlite3, sys, time

db_path, target_sid = sys.argv[1], sys.argv[2]
cutoff = int(time.time() * 1000) - 10 * 60 * 1000
conn = sqlite3.connect(db_path, timeout=3.0)
sids = []
if target_sid and target_sid != "unknown":
    sids.append(target_sid)
for (sid,) in conn.execute(
    """
    SELECT s.id FROM session_v2 s
    WHERE s.time_archived IS NULL
      AND s.idle_outcome = 'failed'
      AND s.time_updated > ?
    ORDER BY s.time_updated DESC LIMIT 5
    """,
    (cutoff,),
):
    if sid not in sids:
        sids.append(sid)

models = []
for sid in sids:
    row = conn.execute(
        """
        SELECT json_extract(data, '$.model.providerID'), json_extract(data, '$.model.id')
        FROM session_message
        WHERE session_id = ? AND type = 'assistant'
          AND json_extract(data, '$.model.id') IS NOT NULL
        ORDER BY seq DESC LIMIT 1
        """,
        (sid,),
    ).fetchone()
    if row and row[0] == "opencode" and row[1]:
        m = f"{row[0]}/{row[1]}"
        if m not in models:
            models.append(m)

print(",".join(models))
PY
)
  if [ -n "$PROBE_MODELS_CSV" ]; then
    export OPENCODE_PROBE_MODELS="$PROBE_MODELS_CSV"
    printf '[%s] [reset-bg] targeting active model(s) for quota probe: %s\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$OPENCODE_PROBE_MODELS" >> "$LOG_FILE"
  fi
fi

printf '[%s] [reset-bg] starting opencode-proxy reset (reason=%s session=%s)\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$REASON" "$SESSION" >> "$LOG_FILE"

if "$PROXY_BIN" reset >> "$LOG_FILE" 2>&1; then
  STATUS=0
  printf '[%s] [reset-bg] opencode-proxy reset succeeded (session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SESSION" >> "$LOG_FILE"

  # The reset restarts the service, so this detached wrapper resumes all
  # recently quota-failed threads afterwards; the plugin watchdog is the fallback.
  if command -v python3 >/dev/null 2>&1; then
    SVC_INFO=""
    w=0
    while [ "$w" -lt 10 ]; do
      if [ -f "$STATE_DIR/service.json" ]; then
        SVC_INFO=$(python3 - "$STATE_DIR/service.json" 2>/dev/null <<'PY' || true
import json, sys, urllib.parse
d = json.load(open(sys.argv[1], encoding="utf-8"))
u = urllib.parse.urlparse(d.get("url", ""))
if u.port:
    print(f"{u.port}\t{d.get('password') or ''}")
PY
)
        [ -n "$SVC_INFO" ] && break
      fi
      sleep 1
      w=$((w + 1))
    done
    PORT=$(printf '%s' "$SVC_INFO" | cut -f1)
    PW=$(printf '%s' "$SVC_INFO" | cut -f2)

    if [ -n "$PORT" ]; then
      BASE="http://127.0.0.1:$PORT"
      CODE=000
      i=0
      while [ "$i" -lt 60 ]; do
        CODE=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 2 \
          -u "opencode:$PW" "$BASE/api/info" 2>/dev/null || true)
        [ -n "$CODE" ] || CODE="000"
        [ "$CODE" = "200" ] && break
        sleep 1
        i=$((i + 1))
      done

      if [ "$CODE" = "200" ]; then
        # Give OpenCode's own restart recovery a moment to settle.
        sleep 3
        python3 - "$DB" "$SESSION" "$BASE" "$PW" "$LOG_FILE" <<'PY' || true
import base64, json, os, sqlite3, sys, time, urllib.error, urllib.request

db_path, trigger_sid, base_url, pw, log_path = sys.argv[1:6]
now_ms = int(time.time() * 1000)
cutoff_10m = now_ms - 10 * 60 * 1000
cutoff_5m = now_ms - 5 * 60 * 1000
cutoff_90s = now_ms - 90 * 1000
resume_text = (
    "Continue where you left off. The previous turn did not finish — "
    "re-check the current state before re-running anything, and do not repeat work that already landed."
)

def log(msg):
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")

targets = []
if trigger_sid and trigger_sid != "unknown":
    targets.append(trigger_sid)

conn = sqlite3.connect(db_path, timeout=3.0) if os.path.exists(db_path) else None
if conn is not None:
    for (sid,) in conn.execute(
        """
        SELECT s.id FROM session_v2 s
        WHERE s.time_archived IS NULL
          AND s.idle_outcome = 'failed'
          AND COALESCE(s.time_busy, 0) <= COALESCE(s.time_idle, 0)
          AND s.time_updated > ?
          AND EXISTS (
            SELECT 1 FROM session_message e
            WHERE e.session_id = s.id
              AND e.time_created > ?
              AND (
                json_extract(e.data, '$.error.type') IN ('provider.free-limit','provider.rate-limit','provider.quota')
                OR json_extract(e.data, '$.error.message') LIKE '%Free usage limit%'
                OR json_extract(e.data, '$.error.message') LIKE '%Rate limit%'
              )
          )
          AND (SELECT COUNT(*) FROM session_message m WHERE m.session_id = s.id) >= 6
        ORDER BY s.time_updated DESC
        LIMIT 8
        """,
        (cutoff_10m, cutoff_10m),
    ):
        if sid not in targets:
            targets.append(sid)

auth = base64.b64encode(f"opencode:{pw}".encode()).decode()
for sid in targets:
    if conn is not None:
        row = conn.execute(
            "SELECT CASE WHEN COALESCE(time_busy,0) > COALESCE(time_idle,0) THEN 1 ELSE 0 END FROM session_v2 WHERE id = ?",
            (sid,),
        ).fetchone()
        busy = row[0] if row else 0
        if busy == 1:
            log(f"[reset-bg] {sid} is already running after the restart; not duplicating")
            continue

        last_err_seq = conn.execute(
            """
            SELECT COALESCE(MAX(seq), 0) FROM session_message
            WHERE session_id = ?
              AND (
                json_extract(data, '$.error.type') IS NOT NULL
                OR json_extract(data, '$.error.message') LIKE '%Free usage limit%'
                OR json_extract(data, '$.error.message') LIKE '%Rate limit%'
              )
            """,
            (sid,),
        ).fetchone()[0]
        last_resume_seq, last_resume_at = conn.execute(
            """
            SELECT COALESCE(MAX(seq), 0), COALESCE(MAX(time_created), 0)
            FROM session_message
            WHERE session_id = ?
              AND (data LIKE '%continue where you left off%' OR data LIKE '%continue from where you left off%')
            """,
            (sid,),
        ).fetchone()
        if last_resume_seq > last_err_seq:
            log(f"[reset-bg] {sid} already has a resume newer than its last error; not duplicating")
            continue
        if last_resume_at > cutoff_90s:
            log(f"[reset-bg] {sid} already has a resume within the last 90s; not duplicating")
            continue

        in_window = conn.execute(
            """
            SELECT COUNT(*) FROM session_message
            WHERE session_id = ?
              AND (data LIKE '%continue where you left off%' OR data LIKE '%continue from where you left off%')
              AND time_created > ?
            """,
            (sid, cutoff_5m),
        ).fetchone()[0]
        if in_window >= 10:
            log(f"[reset-bg] {sid} spent its 10-per-5-minute resume budget; leaving it for a human")
            continue

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"{base_url}/api/session/{sid}/prompt",
        data=json.dumps({"text": resume_text, "resume": True}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {auth}",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=15) as resp:
            log(f"[reset-bg] resumed thread {sid} after reset (http {resp.status})")
    except urllib.error.HTTPError as e:
        log(f"[reset-bg] resume POST for {sid} returned http {e.code}; watchdog will retry")
    except Exception as e:
        log(f"[reset-bg] resume POST for {sid} failed ({e}); watchdog will retry")
PY
      else
        printf '[%s] [reset-bg] service did not become healthy (last http %s); watchdog will retry resume for %s\n' \
          "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$CODE" "$SESSION" >> "$LOG_FILE"
      fi
    fi
  fi
else
  STATUS=$?
  printf '[%s] [reset-bg] opencode-proxy reset failed with status %s (session=%s)\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$STATUS" "$SESSION" >> "$LOG_FILE"
fi

exit "$STATUS"
