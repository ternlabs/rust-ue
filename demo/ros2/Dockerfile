# Stock ROS 2 demo nodes (talker/listener, image_tools), nothing of our own:
# the official ROS 2 Jazzy image plus the two demo packages from the ROS apt
# repository, and iproute2 to wait for the UE's address.
FROM ros:jazzy-ros-base
RUN apt-get update && apt-get install -y --no-install-recommends \
        ros-jazzy-demo-nodes-cpp ros-jazzy-image-tools iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY fastdds.xml.in run.sh /demo/
ENTRYPOINT ["/demo/run.sh"]
