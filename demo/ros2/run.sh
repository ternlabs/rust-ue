#!/bin/bash
# Run one side of the ROS 2 demo: ROLE=ue (in the UE's network) or ROLE=core
# (in the core's network, next to the UPF). Waits until the 5G session's
# address is up, then starts the stock demo nodes.
#   ue:   talker (chatter, uplink), cam2image (image, uplink), listener (downlink)
#   core: listener (chatter), talker (downlink)
set -euo pipefail
: "${ROLE:?ROLE=ue or ROLE=core}" "${SELF:?}" "${PEER:?}"

until ip -4 -o addr show | grep -q " $SELF/"; do sleep 1; done
echo "ros2-demo: $ROLE has $SELF, peer $PEER"

sed -e "s/@SELF@/$SELF/g" -e "s/@PEER@/$PEER/g" /demo/fastdds.xml.in > /tmp/fastdds.xml
export FASTRTPS_DEFAULT_PROFILES_FILE=/tmp/fastdds.xml RMW_IMPLEMENTATION=rmw_fastrtps_cpp
set +u; source /opt/ros/jazzy/setup.bash; set -u   # setup.bash reads unset variables

case "$ROLE" in
ue)
    ros2 run demo_nodes_cpp talker &
    ros2 run image_tools cam2image --ros-args -p burger_mode:=true \
        -p width:="${IMG_W:-160}" -p height:="${IMG_H:-120}" -p frequency:="${IMG_HZ:-5.0}" &
    ros2 run demo_nodes_cpp listener --ros-args -r chatter:=downlink &
    ;;
core)
    ros2 run demo_nodes_cpp listener &
    ros2 run demo_nodes_cpp talker --ros-args -r chatter:=downlink &
    ;;
*) echo "ros2-demo: unknown ROLE $ROLE" >&2; exit 2 ;;
esac
wait -n   # one node gone: stop the container
