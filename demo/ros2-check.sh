#!/bin/bash
# ROS 2 over rust-ue, end to end: start the demo from scratch, check that stock
# ROS 2 demo traffic crosses the emulated air interface both ways, stop it.
#
#   demo/ros2-check.sh            # KEEP=1 leaves the demo running afterwards
#                                 # LOGDIR=dir saves each container's log there
#
# Verdicts:
#   1 attach     the UE registers, gets a PDU session and brings up rue0
#   2 uplink     the core-side listener hears the UE-side talker
#   3 downlink   the UE-side listener hears the core-side talker
#   4 image      the core side receives the UE's camera stream at >= 80 % of its rate
#   5 air path   rue0 carried at least 80 % of the image bytes in that window,
#                so the traffic went over 5G and not over the Docker bridge
set -uo pipefail
cd "$(dirname "$0")"
DC=(docker compose -f compose.yml -f ros2.yml)
IMG_W=160 IMG_H=120 IMG_HZ=5   # ros2/run.sh's defaults
WINDOW=15 MEASURE=8            # seconds of hz run; of them, seconds of bytes counted

fails=0 passes=0
verdict() {   # n name ok detail
    if [ "$3" = 1 ]; then echo "$1 PASS $2: $4"; passes=$((passes + 1)); else echo "$1 FAIL $2: $4"; fails=$((fails + 1)); fi
}
wait_log() {  # container pattern seconds
    local t=0
    # grep reads to the end: with -q it would exit early, docker logs would take
    # SIGPIPE on a long log, and pipefail would call the found line missing.
    until docker logs "$1" 2>&1 | grep -E "$2" >/dev/null; do
        [ "$t" -ge "$3" ] && return 1
        sleep 2; t=$((t + 2))
    done
}
rue0_tx() { docker exec demo-ros-ue awk -F'[: ]+' '$2 == "rue0" { print $11 }' /proc/net/dev; }
ros() { docker exec demo-ros-core bash -c "source /opt/ros/jazzy/setup.bash; export FASTRTPS_DEFAULT_PROFILES_FILE=/tmp/fastdds.xml; $1"; }
save_logs() {
    [ -n "${LOGDIR:-}" ] || return 0
    mkdir -p "$LOGDIR" || return 0
    local c
    for c in demo-ue demo-gnb demo-5gc demo-mongo demo-ros-ue demo-ros-core; do
        docker logs --timestamps "$c" > "$LOGDIR/$c.log" 2>&1
    done
}
finish() {
    save_logs
    [ -n "${KEEP:-}" ] || "${DC[@]}" down -v >/dev/null 2>&1
    echo "== $passes of 5 PASS"
    exit $((fails > 0))
}

echo "== starting the demo (the first build compiles the gNB and takes a while)"
"${DC[@]}" down -v >/dev/null 2>&1
UP_LOG=$(mktemp)
if ! "${DC[@]}" up --build -d --quiet-pull > "$UP_LOG" 2>&1; then
    echo "0 FAIL start: docker compose up failed; its last lines:"
    tail -15 "$UP_LOG" | sed 's/^/    /'
    [ -z "${LOGDIR:-}" ] || { mkdir -p "$LOGDIR" && cp "$UP_LOG" "$LOGDIR/compose-up.log"; }
    rm -f "$UP_LOG"; save_logs; exit 1
fi
rm -f "$UP_LOG"

if wait_log demo-ue '^tun up' 180; then
    verdict 1 attach 1 "$(docker logs demo-ue 2>&1 | grep -m1 '^tun up')"
else
    verdict 1 attach 0 "no 'tun up' from demo-ue within 180 s"; fails=5; finish
fi

wait_log demo-ros-core 'I heard: \[Hello World' 90 \
    && verdict 2 uplink 1 "the core heard $(docker logs demo-ros-core 2>&1 | grep 'I heard' | head -1 | sed 's/.*I heard: //')" \
    || verdict 2 uplink 0 "the core-side listener heard nothing within 90 s"
wait_log demo-ros-ue 'I heard: \[Hello World' 90 \
    && verdict 3 downlink 1 "the UE heard $(docker logs demo-ros-ue 2>&1 | grep 'I heard' | head -1 | sed 's/.*I heard: //')" \
    || verdict 3 downlink 0 "the UE-side listener heard nothing within 90 s"

# The camera sends only while someone subscribes: count rue0's bytes over the
# steady part of the hz run (after discovery), MEASURE seconds.
HZ_OUT=$(mktemp); trap 'rm -f "$HZ_OUT"' EXIT
ros "timeout -s INT $WINDOW ros2 topic hz /image 2>/dev/null" > "$HZ_OUT" &
sleep 5; tx0=$(rue0_tx); sleep $MEASURE; tx1=$(rue0_tx)
wait
hz=$(sed -n 's/^average rate: //p' "$HZ_OUT" | tail -1)
ok=$(awk -v r="${hz:-0}" -v want="$IMG_HZ" 'BEGIN { print (r >= 0.8 * want) ? 1 : 0 }')
verdict 4 image "$ok" "${hz:-no} Hz received at the core (sent at $IMG_HZ Hz, ${IMG_W}x${IMG_H} rgb8)"

bytes=$(( ${tx1:-0} - ${tx0:-0} ))
need=$(( IMG_W * IMG_H * 3 * IMG_HZ * MEASURE * 8 / 10 ))
verdict 5 "air path" $(( bytes >= need )) "rue0 sent $bytes bytes in ${MEASURE} s (image payload alone >= $need)"

finish
