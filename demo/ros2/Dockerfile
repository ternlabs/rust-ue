# Stock ROS 2 demo nodes (talker/listener, image_tools), nothing of our own:
# the official ROS 2 Jazzy image plus the two demo packages from the ROS apt
# repository, and iproute2 to wait for the UE's address. The base image is
# pinned by digest (the multi-arch index of ros:jazzy-ros-base) so that a
# rebuild starts from the same image; the apt packages still come from the
# repository's current release.
FROM ros:jazzy-ros-base@sha256:c7f97b40c5f31c00622bad14535a1fda6cc4d650f3c4c1b21e898cb68e68f75c
RUN apt-get update && apt-get install -y --no-install-recommends \
        ros-jazzy-demo-nodes-cpp ros-jazzy-image-tools iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY fastdds.xml.in run.sh /demo/
ENTRYPOINT ["/demo/run.sh"]
