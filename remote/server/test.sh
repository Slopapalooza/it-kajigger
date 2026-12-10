#!/bin/sh
# End-to-end check of the running stack with itkj-probe (it is inside the image).
#
#   ./test.sh                  refusal only: requests without a valid token must be refused
#   ./test.sh KEY_FILE         full run; KEY_FILE holds the private key whose public half the
#                              server verifies tokens with (a test key made with
#                              "itkj-probe keygen", never the IT-Kajigger server's own key)
#   ./test.sh KEY_FILE lockout also trips the per-address lockout (the probes' address is then
#                              refused for up to a minute)
#
# Run it from the folder that holds docker-compose.yml. A full run registers the test IDs
# 900000001 and 900000003 with the server and writes peer.log, peer-local.log, and peer-takeover.log.
# test-strict.sh checks a stack started with ITKJ_REQUIRE_KEY_EXCHANGE=1 and ITKJ_RELAY_REQUIRE_TICKET=1.
set -u
KEY_FILE=${1:-}
LOCKOUT=${2:-}
ID=900000001
LOCAL_ID=900000003
FAILED=0

probe() { docker compose exec -T hbbs itkj-probe "$@"; }
token() { docker compose exec -T hbbs itkj-probe token --key-file /dev/stdin "$@" < "$KEY_FILE"; }

# expect STATUS TEXT DESCRIPTION COMMAND...: the probe must exit with STATUS and print TEXT.
expect() {
    want=$1; text=$2; what=$3; shift 3
    out=$("$@" 2>&1 < /dev/null); got=$?
    if [ "$got" = "$want" ] && printf '%s' "$out" | grep -q "$text"; then
        echo "PASS  $what"
    else
        echo "FAIL  $what (exit status $got, expected $want and \"$text\")"; FAILED=1
    fi
    printf '%s\n' "$out" | sed 's/^/        /'
}

KEY=$(docker compose exec -T hbbs cat /data/id_ed25519.pub < /dev/null) || { echo "hbbs is not running"; exit 1; }
echo "server key: $KEY"

expect 3 "not authorized" "punch hole request without a token is refused" \
    probe punch --server hbbs --key "$KEY" --id $ID
expect 3 "not authorized" "relay request without a token is refused" \
    probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr
expect 3 "not authorized" "punch hole request with a made-up token is refused" \
    probe punch --server hbbs --key "$KEY" --id $ID --token eyJ2IjoxfQ.AAAA
expect 3 "not authorized" "punch hole request without a token is refused over the key exchange too" \
    probe punch --server hbbs --key "$KEY" --id $ID --secure
expect 1 "signature mismatch" "the key exchange does not complete against another server key" \
    probe punch --server hbbs --key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= --id $ID --secure

if [ -z "$KEY_FILE" ]; then
    echo "No key file given: the accepting half was not tested."
    exit $FAILED
fi

# The public half of the test key: the stand-in devices check the token hbbs passes on with it,
# as a module with itkj-token-key does (server patch 0018).
TOKEN_KEY=$(docker compose exec -T hbbs itkj-probe pubkey --key-file /dev/stdin < "$KEY_FILE")

# Two stand-in devices. One registers from the hbbr container, so it has another address than
# the probes, which run in the hbbs container. The other registers from the hbbs container:
# hbbs treats it and the probes as being on the same network and asks for its local address.
docker compose exec -T hbbr itkj-probe peer --server hbbs --id $ID --key "$KEY" --relay hbbr --seconds 60 \
    --token-key "$TOKEN_KEY" > peer.log 2>&1 < /dev/null &
docker compose exec -T hbbs itkj-probe peer --server hbbs --id $LOCAL_ID --key "$KEY" --relay hbbr --seconds 60 \
    --token-key "$TOKEN_KEY" > peer-local.log 2>&1 < /dev/null &
sleep 3
# A third registers the first device's ID from the same address (another port), with its uuid
# and key, as a neighbor behind the same NAT could: the live registration must stay with the
# first one (server patch 0022), so this one must receive nothing.
docker compose exec -T hbbr itkj-probe peer --server hbbs --id $ID --key "$KEY" --relay hbbr --seconds 50 \
    > peer-takeover.log 2>&1 < /dev/null &
sleep 3

GOOD=$(token --id $ID --sid test-session-1)
expect 0 "The device answered" "punch hole request with a valid token reaches the device" \
    probe punch --server hbbs --key "$KEY" --id $ID --token "$GOOD"
expect 0 "The device answered" "a token with permissions is accepted" \
    probe punch --server hbbs --key "$KEY" --id $ID \
        --token "$(token --id $ID --sid test-session-2 --perm clipboard=false,file_transfer=false,audio=true)"
expect 0 "its local address" "punch hole request with a valid token reaches a device on the same network" \
    probe punch --server hbbs --key "$KEY" --id $LOCAL_ID \
        --token "$(token --id $LOCAL_ID --sid test-session-4 --perm audio=false)"
expect 3 "has expired" "expired token is refused" \
    probe punch --server hbbs --key "$KEY" --id $ID --token "$(token --id $ID --ttl -60)"
expect 0 "The device answered" "a token 20 seconds past its expiry is within the clock skew allowance" \
    probe punch --server hbbs --key "$KEY" --id $ID --token "$(token --id $ID --ttl -20)"
expect 3 "not authorized" "token for another ID is refused" \
    probe punch --server hbbs --key "$KEY" --id $ID --token "$(token --id 900000002)"
expect 0 "ID does not exist" "valid token for an ID that is not registered passes the check" \
    probe punch --server hbbs --key "$KEY" --id 900000009 --token "$(token --id 900000009)"
expect 3 "Key mismatch" "valid token with the wrong server key is refused" \
    probe punch --server hbbs --key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= --id $ID --token "$GOOD"
expect 0 "exchanged a message through the relay" "relay request with a valid token pairs both sides on hbbr" \
    probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --token "$GOOD"
expect 0 "exchanged a message through the relay" "relay request that claims its own permissions is accepted with a valid token" \
    probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --claim-permissions \
        --token "$(token --id $ID --sid test-session-3 --perm file_transfer=false)"
expect 0 "The device answered" "punch hole request over the key exchange reaches the device" \
    probe punch --server hbbs --key "$KEY" --id $ID --secure --token "$(token --id $ID --sid test-session-5)"
expect 0 "its local address" "punch hole request over the key exchange reaches a device on the same network" \
    probe punch --server hbbs --key "$KEY" --id $LOCAL_ID --secure --token "$(token --id $LOCAL_ID --sid test-session-7)"
expect 0 "exchanged a message through the relay" "relay request over the key exchange pairs both sides on hbbr" \
    probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --secure --claim-permissions \
        --token "$(token --id $ID --sid test-session-6 --perm file_transfer=false)"
expect 0 "hbbs handed over a pair ticket" "hbbs hands the viewer a relay pair ticket" \
    probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --secure --token "$(token --id $ID --sid test-session-8)"
if docker compose logs hbbr 2>&1 | grep -q "pairs only connections that carry a valid pair ticket"; then
    expect 1 "nothing came back through the relay" "hbbr refuses a pair without a ticket (ITKJ_RELAY_REQUIRE_TICKET=1)" \
        probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --secure --no-ticket --token "$(token --id $ID --sid test-session-9)"
    expect 1 "nothing came back through the relay" "hbbr refuses a pair with a forged ticket" \
        probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --secure --ticket 1.AAAA --token "$(token --id $ID --sid test-session-10)"
else
    expect 0 "exchanged a message through the relay" "without ITKJ_RELAY_REQUIRE_TICKET hbbr still pairs a viewer without a ticket" \
        probe relay --server hbbs --key "$KEY" --id $ID --relay hbbr --secure --no-ticket --token "$(token --id $ID --sid test-session-9)"
fi
sleep 2

echo
echo "What the devices received (peer.log, peer-local.log):"
cat peer.log peer-local.log | sed 's/^/        /'
check_peer() {
    if cat peer.log peer-local.log | grep -q "$1"; then echo "PASS  $2"; else echo "FAIL  $2"; FAILED=1; fi
}
check_peer 'punch hole request from .*audit reference "test-session-1", permissions camera=disable terminal=disable tunnel=disable' \
    "the device gets the session ID as the audit reference"
check_peer 'audit reference "test-session-2", permissions clipboard=disable file=disable audio=enable' \
    "the token's permissions reach the device"
check_peer 'same network.*audit reference "test-session-4", permissions audio=disable' \
    "a same-network request is stamped the same way"
check_peer 'relay request .*audit reference "test-session-3", permissions file=disable camera=disable .*token field empty, key field empty' \
    "a relay request reaches the device with the token's permissions, not the requester's"
check_peer 'punch hole request from .*audit reference "test-session-5"' \
    "a request over the key exchange is stamped as one in clear text"
check_peer 'same network.*audit reference "test-session-7"' \
    "the device's same-network answer reaches a viewer on the key exchange"
check_peer 'relay request .*audit reference "test-session-6", permissions file=disable .*token field empty, key field empty' \
    "a relay request over the key exchange reaches the device with the token's permissions"
check_peer 'punch hole request from .*audit reference "test-session-1".*device token verifies for this ID (session "test-session-1")' \
    "the device gets the verified token and it verifies for its ID"
check_peer 'same network.*audit reference "test-session-4".*device token verifies for this ID (session "test-session-4")' \
    "a same-network request carries the token too"
check_peer 'relay request .*audit reference "test-session-3".*device token verifies for this ID (session "test-session-3")' \
    "a forwarded relay request carries the token too"
if docker compose logs hbbr 2>&1 | grep -q "got paired with a valid pair ticket"; then
    echo "PASS  hbbr paired a relay session under a valid pair ticket"
else
    echo "FAIL  hbbr paired no relay session under a valid pair ticket"; FAILED=1
fi
echo "What a neighbor registering the same ID from the same address received (peer-takeover.log):"
sed 's/^/        /' peer-takeover.log
if grep -q "forwarded" peer-takeover.log; then
    echo "FAIL  a neighbor on the same address took over the live registration"; FAILED=1
else
    echo "PASS  a neighbor on the same address does not take over a live registration"
fi
if cat peer.log peer-local.log | grep -q "forged-by-the-requester\|PRESENT\|does not verify"; then
    echo "FAIL  something the requester sent reached the device"; FAILED=1
else
    echo "PASS  nothing the requester claimed for itself reached the device"
fi

if [ "$LOCKOUT" = "lockout" ]; then
    echo
    i=0
    while [ $i -lt 12 ]; do
        probe punch --server hbbs --key "$KEY" --id $ID > /dev/null 2>&1 < /dev/null
        i=$((i + 1))
    done
    expect 3 "too many unauthorized requests" "repeated failures lock the address out" \
        probe punch --server hbbs --key "$KEY" --id $ID --token eyJ2IjoxfQ.AAAA
    # The token is checked before the lockout (server patch 0005), so a valid one still gets through. An ID that is
    # not registered shows that without depending on the stand-in devices, which may have stopped by now.
    expect 0 "ID does not exist" "a valid token is never locked out" \
        probe punch --server hbbs --key "$KEY" --id 900000009 --token "$(token --id 900000009)"
fi

wait
echo
if [ $FAILED = 0 ]; then echo "All checks passed."; else echo "Some checks FAILED."; fi
exit $FAILED
