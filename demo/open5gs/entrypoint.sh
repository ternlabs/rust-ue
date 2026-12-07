#!/bin/bash
# Configure the packaged Open5GS for the demo network, then run every 5G
# network function in this one container. The functions reach each other on
# 127.0.0.x (the package defaults); only the AMF's NGAP and the UPF's GTP-U
# face the gNB, on CORE_ADDR.
set -euo pipefail

CORE_ADDR=${CORE_ADDR:-10.53.1.2}
MCC=${MCC:-001} MNC=${MNC:-01} TAC=${TAC:-7}
DB_URI=${DB_URI:-mongodb://mongo/open5gs}
UE_SUBNET=${UE_SUBNET:-10.45.0.0/16} UE_GATEWAY=${UE_GATEWAY:-10.45.0.1}

cd /etc/open5gs
sed -i -e "s/mcc: 999/mcc: $MCC/" -e "s/mnc: 70/mnc: $MNC/" ./*.yaml
sed -i "s|^db_uri: .*|db_uri: $DB_URI|" ./*.yaml
sed -i -e "/^  ngap:/,/address:/ s/address: .*/address: $CORE_ADDR/" -e "s/tac: 1$/tac: $TAC/" amf.yaml
sed -i "/^  gtpu:/,/address:/ s/address: .*/address: $CORE_ADDR/" upf.yaml

# The UPF's side of the UE sessions (the package leaves this to systemd).
ip tuntap add name ogstun mode tun 2>/dev/null || true
ip addr replace "$UE_GATEWAY/${UE_SUBNET#*/}" dev ogstun
ip link set ogstun up

open5gs-nrfd & open5gs-scpd &
sleep 1
for nf in amf smf upf ausf udm udr pcf nssf bsf; do "open5gs-${nf}d" & done
wait -n   # one function gone: stop the container rather than run half a core
