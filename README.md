# rust-ue

**A 5G NR standalone user equipment (UE) stack in Rust, implemented from the
3GPP specifications.**

rust-ue takes a UE from cell search to IP traffic: it acquires a 5G NR cell,
registers with the 5G core, establishes a PDU session and exposes it to the
host as a TUN network interface. It runs over the ZMQ RF interface, exchanging
baseband I/Q samples with a gNB in software; no radio hardware is involved.

- Pure Rust standard library, no third-party crates
- Physical layer through NAS, including all cryptography
- Interoperates with the ocudu gNB and the Open5GS core
- Docker Compose demo: a full 5G network on one host
- ROS 2 demo: stock ROS 2 nodes communicate through the UE, with a check script

> **Status:** v0.4.0. Verified over emulated radio with one gNB, one core
> and one cell configuration. See
> [Limitations](#limitations).

![The Docker Compose demo: the UE registers with the 5G core, receives an IP
address, and both ends ping each other over the emulated air interface](demo/media/rust-ue-demo.svg)

```mermaid
flowchart LR
  subgraph UEside["UE side"]
    ROSUE["ROS 2 nodes<br/>(ROS 2 demo)"]
    TUN["rue0 (TUN)"]
    UE["rust-ue"]
  end
  GNB["ocudu gNB"]
  subgraph CoreSide["Core side"]
    CORE["Open5GS 5G core"]
    ROSCORE["ROS 2 nodes<br/>(ROS 2 demo)"]
  end
  ROSUE <--> TUN <--> UE
  UE <-- "I/Q samples over ZMQ<br/>(emulated radio)" --> GNB
  GNB <-- "NGAP, GTP-U" --> CORE
  CORE <--> ROSCORE
```

All components run on one host; no radio hardware is required.

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Running a UE](#running-a-ue)
- [Tools](#tools)
- [Building](#building)
- [Verification](#verification)
- [Limitations](#limitations)
- [Capture format](#capture-format)
- [Contributing](#contributing)
- [License](#license)

## Features

| Area | Implemented |
|---|---|
| Cell search | PSS/SSS detection, PBCH and MIB decoding, frame timing tracked on every SSB |
| System information | SIB1 over PDCCH/PDSCH, decoded by an ASN.1 unaligned-PER decoder driven by the TS 38.331 module |
| Random access | Random contention-based preamble selection, RAR with backoff, preamble counter and optional power ramping (TS 38.321 §5.1), Msg3, contention resolution with its timer |
| RRC | RRCSetup, RRCSetupComplete, RRCReconfiguration, AS security mode, SRB2 |
| NAS | Registration, 5G-AKA with MILENAGE, NAS security mode, PDU session establishment, mobility registration update with the kept 5G-GUTI, network-requested PDU session modification, QoS rules that choose the bearer of each uplink packet |
| Security | NEA2 ciphering and NIA2 integrity (AES-based, implemented in-tree) |
| User plane | Several DRBs with different QoS: PDCP, RLC AM (reordering, status reports), MAC with logical channel prioritization, BSR and scheduling requests |
| Link adaptation | CQI from CSI-RS, downlink HARQ with soft combining, UCI on PUSCH, timing advance |
| Downlink decoding | PDSCH channel estimate per precoding resource block group; LDPC offset min-sum, with a sum-product retry for small low-rate blocks |
| Robustness | Radio link monitoring; after link loss the UE rejoins with its 5G-GUTI and security context, keeping its PDU session (`--recover`), or attaches afresh (`--recover-fresh`) |
| Host integration | TUN interface, so standard tools (ping, iperf3) carry traffic through the UE |

`unsafe` code is confined to three small modules that interface with the
operating system: `zmq.rs` (libzmq C API), `signal.rs` and `tun.rs`.

## Quick start

The demo in [`demo/`](demo/) starts a complete network with Docker Compose:

| Service | Component |
|---|---|
| `5gc` | Open5GS 5G core, from the Open5GS Ubuntu packages |
| `mongo` | subscriber database, provisioned with one test subscriber |
| `gnb` | ocudu gNB with the ZMQ RF driver, built from source at a pinned commit |
| `ue` | rust-ue, built from this repository |

The UE connects directly to the gNB's ZMQ ports. The first build compiles
the gNB and takes a while.

```sh
docker compose -f demo/compose.yml up --build -d

# Wait for the UE to report its address: "tun up ... addr=10.45.0.2"
docker logs -f demo-ue | grep -E '^(nas|tun) '

# Core to UE, over the emulated air interface
docker exec demo-5gc ping -c 3 10.45.0.2

# UE to core (the UE image has no shell, so borrow its network namespace)
docker run --rm --network container:demo-ue busybox ping -c 3 10.45.0.1

docker compose -f demo/compose.yml down -v
```

### ROS 2 over the UE

[`demo/ros2.yml`](demo/ros2.yml) adds two containers running the stock ROS 2
Jazzy demo nodes, one in the UE's network and one in the core's. The UE side
publishes `chatter` and a synthetic camera stream (`image_tools cam2image`)
uplink and listens to a downlink talker. DDS is restricted to the PDU
session's addresses, so all ROS 2 traffic crosses the emulated air interface.

```sh
demo/ros2-check.sh    # builds, starts, checks, stops; KEEP=1 leaves it running
```

The script reports five verdicts: attach, uplink messages, downlink messages,
image rate at the core, and the byte count on the UE's TUN interface, which
shows that the traffic went over the UE rather than the Docker network.

![The ROS 2 check: five verdicts pass, then both listeners show messages
received across the UE](demo/media/rust-ue-ros2.svg)

## Running a UE

The UE binary is `rue-sniff`. With `--attach` it runs as a full UE:

```sh
rue-sniff --dl tcp://<gnb>:2000 --ul-bind tcp://0.0.0.0:2001 \
    --attach --msin 0000000042 --k <K hex> --op <OP hex> --dnn internet \
    --tun rue0 --tun-mtu 1400 --tun-route 10.45.0.0/16 --recover
```

- `--dl` is the gNB's ZMQ `tx_port`; the gNB's `rx_port` must point to the
  address given in `--ul-bind`.
- The subscriber identity and keys must match the core's subscriber database.
  Use test credentials only; never use the keys of a real SIM.
- The process needs `CAP_NET_ADMIN` and access to `/dev/net/tun`.
- `rue-sniff --help` lists all options.

Multiple UEs, channel models or noise require a sample broker between the gNB
and the UEs. The wire protocol is documented at the top of
[`src/rf.rs`](src/rf.rs).

## Tools

| Binary | Purpose |
|---|---|
| `rue-sniff` | The UE. With `--attach`, a full UE; without it, a passive downlink sniffer |
| `rue-cellsearch` | Cell search only, live or from a capture |
| `rue-sib1` | SIB1 acquisition and decoding, live or from a capture |
| `rue-capture` | Records downlink samples to `iq.cf32` and `manifest.txt` |
| `rue-replay` | Serves a capture over the ZMQ RF protocol, or verifies it |
| `rue-bler` | Offline block error rate of the downlink receivers over a noise channel, compared with the theoretical bound |

## Building

All builds run in Docker; no Rust toolchain is needed on the host.

```sh
make check    # rustfmt, clippy, unit and replay tests, licence and clean-room checks
make image    # runtime image rust-ue:latest
```

The default build targets x86-64 CPUs with AVX2 and FMA (Intel Haswell and
later, AMD since 2015), which doubles the vector width of the decoder's inner
loops. On older CPUs the binaries stop with an illegal instruction; build a
portable image with `make image RUE_CPU=`. The image records its CPU flags in
the `rue.cpu` label.

## Verification

All results were obtained over emulated radio against the ocudu gNB and
Open5GS.

| Capability | Result |
|---|---|
| Cell search | Acquires the cell and decodes its SSBs |
| SIB1 | Every decoded field matches Wireshark's decoding |
| Downlink decoding | Messages to a joining UE match the gNB's MAC pcap byte for byte |
| Connection setup | RRCSetupComplete is received by the gNB |
| Registration and data | Registers, establishes a PDU session, carries ping traffic |
| TUN interface | ping and iperf3 run through the UE |
| Weak signal | Throughput degrades gradually as downlink SNR falls and returns to full rate as it recovers (channel emulator, not included) |
| Recovery | Rejoins automatically after the link is cut, keeping its PDU session, its address and both data bearers (channel emulator, not included) |
| Recovery in weak signal | Rejoins at a downlink SNR of about -3 dB; one UE, light traffic, no fading (channel emulator, not included) |
| Two data bearers | A small flow on its own DRB keeps its low delay while other traffic fills the link (channel emulator, not included) |
| ROS 2 traffic | Stock ROS 2 talker, listener and image stream run uplink and downlink through the UE (`demo/ros2-check.sh`) |

Reproducible from this repository: the unit and replay tests (`make check`),
the offline error-rate tool (`rue-bler`), the single-UE attach and the ROS 2
check in [`demo/`](demo/). The weak-signal and recovery results need a
channel emulator between the UE and the gNB, which is not part of this
repository.

## Limitations

- **Emulated radio only.** Not tested with SDR hardware or over the air.
- **Interoperability.** Tested with one gNB (ocudu), one core (Open5GS) and
  one cell configuration ([`demo/gnb.yml`](demo/gnb.yml): band n3, 10 MHz,
  15 kHz SCS). Other gNBs, cores and cell settings are untested.
- **No mobility.** Single cell; no handover or cell reselection.
- **Partial features.** DRB integrity protection and Long BSR are covered by
  unit tests only. Several DRBs are tested live with two: a default one
  and one added by a PDU session modification; three at once are covered by
  a unit test only. A small flow on its own DRB keeps its
  low delay on a full uplink with equal priorities; different uplink
  priorities are not tested live. All DRBs use RLC AM; RLC UM and SDAP
  headers are not supported, and a DRB's PDCP or RLC settings cannot change
  once it is set up. Packet filters on ports do not match the later fragments
  of a fragmented packet.
- **Weak signal.** At a downlink SNR of about -5 dB and below, a UE that has
  lost its link mostly cannot decode the random access response, and stays
  off the cell until the signal improves.
- **Random access.** One SSB. The preamble counter, power ramping and the
  Random Access problem follow TS 38.321 §5.1, but the UE never stops
  sending preambles with `--recover` (the problem is only logged as
  `ra_problem`), and ramping is off unless `--prach-ramp-max-db` is given.
  After a lost contention resolution the UE starts a new RRC connection
  attempt, so T300 restarts rather than running across the retries.
- **Scheduling requests.** After sr-TransMax unanswered requests the UE goes
  to idle and attaches again (with `--recover`), instead of the random access
  on the same connection that TS 38.321 §5.4.4 describes.
- **CPU.** The default build requires AVX2 and FMA (see [Building](#building)).

## Capture format

- `iq.cf32`: interleaved little-endian float32 I/Q, 8 bytes per sample, no
  header.
- `manifest.txt`: one `key=value` per line (sample rate, start position,
  sample count, source, tool revision, counters).

## Contributing

Bug reports are welcome; code contributions are not accepted at this time.
See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

Copyright © Tern Labs.

rust-ue is licensed under the GNU Affero General Public License, version 3
only (`AGPL-3.0-only`). See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). If you
distribute rust-ue, or let others use a modified version over a network, you
must make the complete source available to them under the same license.

The binaries link the system's libzmq (MPL-2.0) dynamically; no third-party
library is compiled into them. The demo's other components keep their own
licenses. Details are in [`NOTICE`](NOTICE).

Commercial licensing on other terms is available from Tern Labs at
[ternlabs.io](https://ternlabs.io).

The ASN.1 module of 3GPP TS 38.331 (`src/rrc/nr-rrc.asn`, © 3GPP
Organizational Partners) is embedded in the build. It is not covered by the
AGPL and remains under its own terms; see [`NOTICE`](NOTICE).
