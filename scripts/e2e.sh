#!/usr/bin/env bash
# End-to-end checks of the C++ client (svc_cli) against the real Go server.
#
#   scripts/e2e.sh            all checks (about 1 minute)
#   scripts/e2e.sh --fast     skip the slow reconnect check
#
# Builds the server from server/ into a temporary directory, writes a
# throwaway config there (127.0.0.1 only, a known test password, enrollment
# on, 4 rooms), runs the checks and always stops the server and deletes the
# directory. Client config also lives in the temporary directory: nothing in
# your real config directory, /etc/voipd or /var/lib/voipd is touched.
#
# The client must be built first (or set BUILD_DIR):
#   cmake -S client -B client/build -DCMAKE_BUILD_TYPE=Debug && cmake --build client/build
set -u -o pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/client/build}"
CLI="$BUILD_DIR/svc_cli"
FAST=0
[[ "${1:-}" == "--fast" ]] && FAST=1

if [[ ! -x "$CLI" ]]; then
    echo "svc_cli not found at $CLI (build the client first, or set BUILD_DIR)" >&2
    exit 2
fi

TMP="$(mktemp -d -t svc-e2e.XXXXXX)"
SERVER_PID=""
cleanup() {
    if [[ -n "$SERVER_PID" ]]; then
        kill -CONT "$SERVER_PID" 2>/dev/null
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# Never let a test fall back to the real config directory.
export XDG_CONFIG_HOME="$TMP/xdg"
export APPDATA="$TMP/xdg"
# In sanitizer builds, make any undefined behaviour fail the run instead of a warning.
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"

PASSWORD="e2e-test-password-$RANDOM$RANDOM"
printf '%s\n' "$PASSWORD" > "$TMP/password"
printf '%s\n' "wrong-$PASSWORD" > "$TMP/wrong-password"

echo "== building the server"
# -buildvcs=false: a throwaway test binary needs no version stamp, and the
# stamp needs a git that trusts the checkout (not so in CI containers).
(cd "$ROOT/server" && go build -buildvcs=false -o "$TMP/voipd" ./cmd/voipd) || { echo "server build failed"; exit 2; }

# write_config PORT
write_config() {
    cat > "$TMP/server.conf" <<EOF
listen = 127.0.0.1:$1
password = $PASSWORD
enrollment = on
rooms = 4
max_clients = 32
max_bitrate = 64000
clients_file = $TMP/clients.txt
key_file = $TMP/server.key
EOF
}

# start_server: starts voipd with server.conf and waits until it listens.
# Sets SERVER_PID and PORT (port 0 in the config: the OS picks a free one).
start_server() {
    : > "$TMP/server.log"
    "$TMP/voipd" -config "$TMP/server.conf" >>"$TMP/server.log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 50); do
        if grep -q "listening on" "$TMP/server.log"; then
            PORT="$(sed -n 's/.*listening on 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$TMP/server.log" | head -1)"
            return 0
        fi
        sleep 0.1
    done
    echo "server did not start:"; cat "$TMP/server.log"; exit 2
}

stop_server() {
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
    SERVER_PID=""
}

FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; [[ -n "${2:-}" ]] && sed 's/^/      | /' "$2"; }

# cli DIR [svc_cli args...]: runs svc_cli with config dir $TMP/DIR against the test server.
cli() {
    local dir="$1"; shift
    "$CLI" --server "127.0.0.1:$PORT" --config-dir "$TMP/$dir" "$@"
}

write_config 0
start_server
write_config "$PORT"   # restarts later must reuse the port: the pin is per host:port
echo "== server on 127.0.0.1:$PORT"

# ---------------------------------------------------------------------------
echo "== enroll, login, PING/PONG, ROSTER, BYE"
cli alice --name alice --password-file "$TMP/password" enroll bye > "$TMP/out" 2>&1
if [[ $? -eq 0 ]] && grep -q "^ok enrolled id=" "$TMP/out"; then pass "alice enrolls"; else fail "alice enrolls" "$TMP/out"; fi

if [[ -s "$TMP/alice/identity" && "$(stat -c %a "$TMP/alice/identity")" == "600" ]]; then
    pass "identity file exists with mode 600"
else
    fail "identity file exists with mode 600"
fi
SERVER_KEY="$(sed -n 's/.*server public key: \([0-9a-f]*\).*/\1/p' "$TMP/server.log" | head -1)"
if grep -q "^127.0.0.1:$PORT $SERVER_KEY alice\$" "$TMP/alice/servers"; then
    pass "server key pinned after enrollment"
else
    fail "server key pinned after enrollment" "$TMP/alice/servers"
fi

cli alice login ping roster bye > "$TMP/out" 2>&1
rc=$?
if [[ $rc -eq 0 ]] && grep -q "^ok connected id=" "$TMP/out"; then pass "alice logs in (mode 0)"; else fail "alice logs in (mode 0)" "$TMP/out"; fi
if grep -q "^pong token=.* rtt_us=" "$TMP/out"; then pass "PING gets a PONG"; else fail "PING gets a PONG" "$TMP/out"; fi
if grep -q "^roster id=.* room=0 name=alice\$" "$TMP/out"; then pass "ROSTER lists alice"; else fail "ROSTER lists alice" "$TMP/out"; fi
if grep -q "^ok bye" "$TMP/out" && [[ $rc -eq 0 ]]; then pass "BYE"; else fail "BYE" "$TMP/out"; fi
sleep 0.3
if grep -q "said BYE" "$TMP/server.log"; then pass "the server saw the BYE"; else fail "the server saw the BYE" "$TMP/server.log"; fi

# ---------------------------------------------------------------------------
echo "== refusals"
cli mallory --name mallory --password-file "$TMP/wrong-password" enroll > "$TMP/out" 2>&1
if [[ $? -ne 0 ]] && grep -q "^reject bad_password" "$TMP/out"; then pass "wrong password gets bad_password"; else fail "wrong password gets bad_password" "$TMP/out"; fi
if [[ ! -e "$TMP/mallory/servers" ]]; then pass "nothing pinned after a refused enrollment"; else fail "nothing pinned after a refused enrollment"; fi

# A new identity that has the pin (copied) but was never enrolled.
mkdir -p "$TMP/stranger" && cp "$TMP/alice/servers" "$TMP/stranger/servers"
cli stranger login > "$TMP/out" 2>&1
if [[ $? -ne 0 ]] && grep -q "^reject not_enrolled" "$TMP/out"; then pass "unenrolled key gets not_enrolled"; else fail "unenrolled key gets not_enrolled" "$TMP/out"; fi

LONG_NAME="$(printf 'n%.0s' $(seq 33))"
cli longname --name "$LONG_NAME" --password-file "$TMP/password" enroll > "$TMP/out" 2>&1
if [[ $? -ne 0 ]] && grep -q "^error bad_name: .*Nothing was sent" "$TMP/out" && [[ ! -e "$TMP/longname/identity" ]]; then
    pass "a 33-byte name is refused by the client before sending"
else
    fail "a 33-byte name is refused by the client before sending" "$TMP/out"
fi
# Also 32 bytes made of 2-byte characters plus one more byte: 33 bytes, 17 characters.
cli longname --name "$(printf 'é%.0s' $(seq 16))x" --password-file "$TMP/password" enroll > "$TMP/out" 2>&1
if [[ $? -ne 0 ]] && grep -q "^error bad_name" "$TMP/out"; then pass "the limit counts bytes, not characters"; else fail "the limit counts bytes, not characters" "$TMP/out"; fi

# ---------------------------------------------------------------------------
echo "== VOICE between two clients in one room"
cli bob --name bob --password-file "$TMP/password" enroll > "$TMP/out" 2>&1 || fail "bob enrolls" "$TMP/out"
cli carol --name carol --password-file "$TMP/password" enroll > "$TMP/out" 2>&1 || fail "carol enrolls" "$TMP/out"

cli bob login room 1 listen 3 bye > "$TMP/bob.out" 2>&1 &
BOB=$!
cli carol login room 2 listen 3 bye > "$TMP/carol.out" 2>&1 &
CAROL=$!
sleep 0.8   # both are in their rooms
# Start near the top of the range so frame_seq wraps from 65535 to 0 on the way.
cli alice --seq-start 65520 login room 1 wait 0.3 talk 40 wait 0.3 bye > "$TMP/alice.out" 2>&1
wait $BOB; wait $CAROL

sed -n 's/^sent \(seq=.*\)$/\1/p' "$TMP/alice.out" > "$TMP/sent"
sed -n 's/^voice from=[0-9]* \(seq=.*\)$/\1/p' "$TMP/bob.out" > "$TMP/heard"
if [[ "$(wc -l < "$TMP/sent")" -eq 40 ]] && diff -q "$TMP/sent" "$TMP/heard" > /dev/null; then
    pass "bob receives all 40 frames with the same frame_seq, flags and payload"
else
    fail "bob receives all 40 frames with the same frame_seq, flags and payload" "$TMP/bob.out"
fi
if grep -q "^seq=0 " "$TMP/heard" && grep -q "^seq=65535 " "$TMP/heard"; then pass "frame_seq wrapped from 65535 to 0"; else fail "frame_seq wrapped from 65535 to 0"; fi
if tail -1 "$TMP/heard" | grep -q "flags=01"; then pass "the last frame carries END"; else fail "the last frame carries END" "$TMP/heard"; fi
ALICE_ID="$(sed -n 's/^ok connected id=\([0-9]*\).*/\1/p' "$TMP/alice.out")"
if grep -q "^voice from=$ALICE_ID " "$TMP/bob.out"; then pass "VOICE carries the speaker's id"; else fail "VOICE carries the speaker's id" "$TMP/bob.out"; fi
if ! grep -q "^voice" "$TMP/carol.out"; then pass "carol (room 2) hears nothing"; else fail "carol (room 2) hears nothing" "$TMP/carol.out"; fi
if ! grep -q "^voice" "$TMP/alice.out"; then pass "alice hears no echo of herself"; else fail "alice hears no echo of herself" "$TMP/alice.out"; fi

# ---------------------------------------------------------------------------
echo "== audio through the real pipeline, on the null backend (no hardware)"
# alice's "microphone" plays a 400 Hz tone for 100 frames; the voice gate,
# Opus, the relay, bob's jitter buffer and decoder do the rest.
cli bob --null-audio login room 3 listen 4.5 bye > "$TMP/bob.out" 2>&1 &
BOB=$!
sleep 0.8
cli alice --null-audio login room 3 talk 100 wait 0.3 bye > "$TMP/alice.out" 2>&1
wait $BOB
SENT="$(sed -n 's/^sent-audio frames=\([0-9]*\) ends=\([0-9]*\)/\1 \2/p' "$TMP/alice.out")"
STATS="$(grep '^audio-stats' "$TMP/bob.out")"
stat() { sed -n "s/.* $1=\([-0-9.]*\).*/\1/p" <<< "$STATS"; }
read -r SENT_FRAMES SENT_ENDS <<< "$SENT"
if [[ -n "$SENT" && "$SENT_FRAMES" -ge 100 && "$SENT_ENDS" -eq 1 ]]; then
    pass "the tone opens the voice gate: $SENT_FRAMES frames (100 + the 300 ms hold), then one END"
else
    fail "the tone opens the voice gate, then one END" "$TMP/alice.out"
fi
if [[ -n "$STATS" && "$(stat received)" -eq $((SENT_FRAMES + 1)) && "$(stat decoded)" -eq "$SENT_FRAMES" ]]; then
    pass "bob receives and decodes every frame ($(stat decoded); $(stat concealed) concealed while the buffer refilled)"
else
    fail "bob receives and decodes every frame" "$TMP/bob.out"
fi
if [[ "$(stat order_errors)" == "0" && "$(stat late)" == "0" && "$(stat decode_errors)" == "0" ]]; then
    pass "frames leave the jitter buffer in order, none late, none broken"
else
    fail "frames leave the jitter buffer in order, none late, none broken" "$TMP/bob.out"
fi
if [[ "$(stat ends)" == "1" && "$(stat lost_ends)" == "0" ]]; then pass "END flushes the talk"; else fail "END flushes the talk" "$TMP/bob.out"; fi
FREQ="$(stat freq_hz)"; RMS="$(stat rms_db)"
if awk -v f="$FREQ" -v r="$RMS" 'BEGIN { exit !(f > 380 && f < 420 && r > -17 && r < -10) }'; then
    pass "bob hears the tone: ${FREQ} Hz at ${RMS} dBFS (sent: 400 Hz at -13.5 dBFS)"
else
    fail "bob hears the tone (400 Hz, about -13.5 dBFS)" "$TMP/bob.out"
fi

# ---------------------------------------------------------------------------
if [[ $FAST -eq 0 ]]; then
    echo "== reconnect after 10 s of silence (takes about 30 s)"
    cli alice login wait 28 ping bye > "$TMP/out" 2>&1 &
    ALICE=$!
    sleep 2
    kill -STOP "$SERVER_PID"   # the server goes silent, as if the network was down
    sleep 12
    kill -CONT "$SERVER_PID"
    wait $ALICE
    rc=$?
    if grep -q "^status reconnecting" "$TMP/out"; then pass "silence is noticed: reconnecting"; else fail "silence is noticed: reconnecting" "$TMP/out"; fi
    if [[ "$(grep -c '^ok connected' "$TMP/out")" -ge 2 && $rc -eq 0 ]]; then
        pass "a full new handshake after the server is back, then PING works"
    else
        fail "a full new handshake after the server is back, then PING works" "$TMP/out"
    fi
fi

# ---------------------------------------------------------------------------
echo "== the server's identity changes (new key file, same address)"
stop_server
mv "$TMP/server.key" "$TMP/server.key.old"
start_server
cli alice login > "$TMP/out" 2>&1
if [[ $? -ne 0 ]] && grep -q "^error identity_changed:" "$TMP/out"; then
    pass "login refuses: the server's identity has changed"
else
    fail "login refuses: the server's identity has changed" "$TMP/out"
fi
if ! grep -q "^ok connected" "$TMP/out"; then pass "and does not connect"; else fail "and does not connect" "$TMP/out"; fi

cli alice forget > "$TMP/out" 2>&1
cli alice --name alice --password-file "$TMP/password" enroll bye >> "$TMP/out" 2>&1
NEW_KEY="$(sed -n 's/.*server public key: \([0-9a-f]*\).*/\1/p' "$TMP/server.log" | head -1)"
if grep -q "^ok enrolled" "$TMP/out" && grep -q " $NEW_KEY alice\$" "$TMP/alice/servers"; then
    pass "after forget, enrolling again pins the new key"
else
    fail "after forget, enrolling again pins the new key" "$TMP/out"
fi

echo
if [[ $FAILED -eq 0 ]]; then echo "all e2e checks passed"; else echo "some e2e checks FAILED"; fi
exit $FAILED
