#!/bin/sh
# Checks for a stack started with ITKJ_REQUIRE_KEY_EXCHANGE=1 (hbbs) and ITKJ_RELAY_REQUIRE_TICKET=1 (hbbr).
# Run it from the folder that holds docker-compose.yml.
#
#   ./test-strict.sh KEY_FILE
#       Test stack. Tokens are made with KEY_FILE, a test key from "itkj-probe keygen" whose public half the stack
#       has in ITKJ_TOKEN_PUBLIC_KEY, for a test device (ID 900000001) that the script runs itself.
#
#   KAJIGGER_API_KEY_FILE=FILE ./test-strict.sh --kajigger URL DEVICE
#       Real stack that takes its token key from IT-Kajigger. The token comes from IT-Kajigger itself: the script
#       starts a remote control session on DEVICE (the device's number in IT-Kajigger, as in /devices/<number>),
#       takes the token from its launch link, runs the checks against that device, and ends the session. FILE holds
#       an IT-Kajigger API key ("kjk_...") of a technician who may start remote control on the device. The key is
#       never printed or put on a command line; the session's password is never printed or used.
#       The session appears in IT-Kajigger's audit log and the device's activity like any other, with the reason
#       "test-strict.sh". The device must be ready for remote control, and a device whose policy asks the signed-in
#       user needs someone signed in (nobody is asked to accept anything: no viewer ever signs in).
set -u
FAILED=0
probe() { docker compose exec -T hbbs itkj-probe "$@"; }

# expect STATUS TEXT DESCRIPTION COMMAND...: the probe must exit with STATUS and print TEXT.
expect() {
    want=$1; text=$2; what=$3; shift 3
    out=$("$@" 2>&1 < /dev/null); got=$?
    if [ "$got" = "$want" ] && printf '%s' "$out" | grep -q "$text"; then echo "PASS  $what"
    else echo "FAIL  $what (exit status $got, expected $want and \"$text\")"; FAILED=1; fi
    printf '%s\n' "$out" | sed 's/^/        /'
}

# expect_relay_log TEXT DESCRIPTION COMMAND...: runs a relay probe and looks for TEXT in hbbr's last log line about the
# pair it asked for. A real device does not answer the probe's message through the relay, so whether the two sides
# were paired is only in hbbr's log.
expect_relay_log() {
    text=$1; what=$2; shift 2
    out=$("$@" 2>&1 < /dev/null)
    printf '%s\n' "$out" | sed 's/^/        /'
    pair=$(printf '%s' "$out" | sed -n 's/.*(pair \([0-9a-f-]*\) on .*/\1/p' | head -n 1)
    if [ -z "$pair" ]; then echo "FAIL  $what (the probe did not ask for a relay)"; FAILED=1; return; fi
    if ! printf '%s' "$out" | grep -q "the device agreed to the relay"; then
        echo "FAIL  $what (hbbs or the device did not agree to the relay)"; FAILED=1; return
    fi
    sleep 3
    line=$(docker compose logs --since 2m hbbr 2>&1 | grep -F "$pair" | tail -n 1)
    if printf '%s' "$line" | grep -qF "$text"; then echo "PASS  $what"
    else echo "FAIL  $what (hbbr's log says nothing about pair $pair with \"$text\")"; FAILED=1; fi
    printf '%s\n' "$line" | sed 's/^/        hbbr: /'
}

HBBS_KEY=$(docker compose exec -T hbbs cat /data/id_ed25519.pub < /dev/null)
docker compose logs hbbs 2>&1 | grep "ITKJ tokens on TCP" | tail -n 1 | sed 's/^/        /'
docker compose logs hbbr 2>&1 | grep "ITKJ relay pairs" | tail -n 1 | sed 's/^/        /'

if [ "${1:-}" != "--kajigger" ]; then
    # ---------------------------------------------------------------- test stack, test key
    KEY_FILE=${1:?usage: ./test-strict.sh KEY_FILE, or ./test-strict.sh --kajigger URL DEVICE}
    ID=900000001
    token() { docker compose exec -T hbbs itkj-probe token --key-file /dev/stdin "$@" < "$KEY_FILE"; }
    docker compose exec -T hbbr itkj-probe peer --server hbbs --id $ID --key "$HBBS_KEY" --relay hbbr --seconds 30 \
        > peer-strict.log 2>&1 < /dev/null &
    sleep 3
    expect 3 "does not encrypt" "a token in clear text is refused (punch)" \
        probe punch --server hbbs --key "$HBBS_KEY" --id $ID --token "$(token --id $ID --sid strict-1)"
    expect 3 "does not encrypt" "a token in clear text is refused (relay)" \
        probe relay --server hbbs --key "$HBBS_KEY" --id $ID --relay hbbr --token "$(token --id $ID --sid strict-2)"
    expect 3 "not authorized" "a request without a token in clear text is answered as before" \
        probe punch --server hbbs --key "$HBBS_KEY" --id $ID
    expect 0 "The device answered" "the same token over the key exchange is accepted" \
        probe punch --server hbbs --key "$HBBS_KEY" --id $ID --secure --token "$(token --id $ID --sid strict-3)"
    expect 0 "exchanged a message through the relay" "a relay with hbbs's ticket pairs" \
        probe relay --server hbbs --key "$HBBS_KEY" --id $ID --relay hbbr --secure --token "$(token --id $ID --sid strict-4)"
    expect 1 "nothing came back" "a relay without a ticket does not pair" \
        probe relay --server hbbs --key "$HBBS_KEY" --id $ID --relay hbbr --secure --no-ticket --token "$(token --id $ID --sid strict-5)"
    sleep 1
    echo "What the device received (peer-strict.log):"
    sed 's/^/        /' peer-strict.log
    if grep -q "strict-1\|strict-2" peer-strict.log; then echo "FAIL  a refused clear-text request reached the device"; FAILED=1
    else echo "PASS  nothing of a refused clear-text request reached the device"; fi
    wait
else
    # ---------------------------------------------------------------- real stack, token from IT-Kajigger
    URL=${2:?usage: ./test-strict.sh --kajigger URL DEVICE}
    DEVICE=${3:?usage: ./test-strict.sh --kajigger URL DEVICE}
    URL=${URL%/}
    case $DEVICE in *[!0-9]* | "") echo "DEVICE is the device's number in IT-Kajigger" >&2; exit 2 ;; esac
    case $URL in https://* | http://*) ;; *) echo "URL is IT-Kajigger's address, for example https://rmm.example.com" >&2; exit 2 ;; esac
    if [ -z "${KAJIGGER_API_KEY_FILE:-}" ] || [ ! -r "$KAJIGGER_API_KEY_FILE" ]; then
        echo "Set KAJIGGER_API_KEY_FILE to a file that holds an IT-Kajigger API key." >&2; exit 2
    fi
    API_KEY=$(tr -d ' \r\n' < "$KAJIGGER_API_KEY_FILE")
    case $API_KEY in kjk_*) ;; *) echo "$KAJIGGER_API_KEY_FILE does not hold an IT-Kajigger API key (kjk_...)." >&2; exit 2 ;; esac
    case $API_KEY in *[!A-Za-z0-9_-]*) echo "$KAJIGGER_API_KEY_FILE holds unexpected characters." >&2; exit 2 ;; esac
    BODY_FILE=$(mktemp)
    SESSION=""
    # api METHOD PATH [JSON]: sets CODE and BODY. The key reaches curl on its standard input, not its command line.
    api() {
        method=$1 path=$2 data=${3:-}
        set --
        if [ "$method" = POST ]; then
            if [ -z "$data" ]; then data='{}'; fi
            set -- --data "$data"
        fi
        CODE=$(printf 'header = "Authorization: Bearer %s"\n' "$API_KEY" |
            curl -sS -K - -o "$BODY_FILE" -w '%{http_code}' -X "$method" -H 'Content-Type: application/json' \
                "$@" "$URL/api/v1$path") || CODE=000
        BODY=$(cat "$BODY_FILE")
    }
    field() { printf '%s' "$BODY" | sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" | head -n 1; }
    finish() {
        if [ -n "$SESSION" ]; then
            api POST "/rmm/remote/sessions/$SESSION/end"
            echo "Ended IT-Kajigger session $SESSION (HTTP $CODE)."
        fi
        rm -f "$BODY_FILE"
    }
    trap finish EXIT
    trap 'exit 130' INT TERM

    api POST "/rmm/devices/$DEVICE/remote" '{"reason":"test-strict.sh: rendezvous server checks"}'
    if [ "$CODE" != 201 ]; then echo "IT-Kajigger refused the session (HTTP $CODE): $(field error)" >&2; exit 2; fi
    SESSION=$(printf '%s' "$BODY" | sed -n 's/.*[{,]"id":"\([0-9a-f-]*\)".*/\1/p' | head -n 1)
    echo "Started IT-Kajigger session $SESSION on device $DEVICE; waiting for the device to arm."
    status=""
    for _ in $(seq 1 35); do
        api GET "/rmm/remote/sessions/$SESSION"
        status=$(field status)
        [ "$status" = armed ] || [ "$status" = failed ] && break
        sleep 1
    done
    if [ "$status" != armed ]; then echo "The device did not arm (status \"$status\"): $(field error)" >&2; exit 2; fi
    api POST "/rmm/remote/sessions/$SESSION/launch"
    if [ "$CODE" != 200 ]; then echo "IT-Kajigger did not hand out the launch link (HTTP $CODE): $(field error)" >&2; exit 2; fi
    # encoding/json writes "&" as \u0026. Only the module ID and the token are taken from the link.
    LINK=$(field launch_url | sed 's/\\u0026/\&/g')
    BODY=""
    ID=$(printf '%s' "$LINK" | sed -n 's|^itkj-remote-viewer://connect/\([0-9]*\)@.*|\1|p')
    TOKEN=$(printf '%s' "$LINK" | sed -n 's/.*[?&]token=\([A-Za-z0-9_.~-]*\).*/\1/p')
    LINK=""
    if [ -z "$ID" ] || [ -z "$TOKEN" ]; then echo "The launch link has no module ID or no token." >&2; exit 2; fi
    echo "Token for module ID $ID, valid for the session's time limit."
    # A real device accepts a relay request only for the relay address hbbs offers it (hbbs -r), not the name hbbr
    # has inside this compose network.
    RELAY=$(docker inspect -f '{{join .Args " "}}' "$(docker compose ps -q hbbs)" | sed -n 's/.*-r \([^ ]*\).*/\1/p')
    if [ -z "$RELAY" ]; then echo "Could not read the relay address from hbbs's -r argument." >&2; exit 2; fi
    echo "Relay address offered to devices: $RELAY"

    expect 3 "does not encrypt" "a token in clear text is refused (punch)" \
        probe punch --server hbbs --key "$HBBS_KEY" --id "$ID" --token "$TOKEN"
    expect 3 "does not encrypt" "a token in clear text is refused (relay)" \
        probe relay --server hbbs --key "$HBBS_KEY" --id "$ID" --relay "$RELAY" --token "$TOKEN"
    expect 3 "not authorized" "a request without a token in clear text is answered as before" \
        probe punch --server hbbs --key "$HBBS_KEY" --id "$ID"
    expect 0 "The device answered" "the same token over the key exchange reaches the device, which answers" \
        probe punch --server hbbs --key "$HBBS_KEY" --id "$ID" --secure --token "$TOKEN"
    expect_relay_log "got paired with a valid pair ticket" "a relay with hbbs's ticket pairs" \
        probe relay --server hbbs --key "$HBBS_KEY" --id "$ID" --relay "$RELAY" --secure --token "$TOKEN"
    expect_relay_log "refused to pair" "a relay without a ticket does not pair" \
        probe relay --server hbbs --key "$HBBS_KEY" --id "$ID" --relay "$RELAY" --secure --no-ticket --token "$TOKEN"
    TOKEN=""
    echo "Whether the refused clear-text requests reached the device is in the module's log on the device"
    echo "(nothing about them should be there); this script cannot read it."
fi
if [ $FAILED = 0 ]; then echo "All strict checks passed."; else echo "Some strict checks FAILED."; fi
exit $FAILED
