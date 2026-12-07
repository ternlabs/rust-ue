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

> **Status:** v0.1.0, the first public release. Verified over emulated radio
> with one gNB, one core and one cell configuration. See
> [Limitations](#limitations).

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
| Random access | PRACH preamble, RAR, Msg3, contention resolution |
| RRC | RRCSetup, RRCSetupComplete, RRCReconfiguration, AS security mode |
| NAS | Registration, 5G-AKA with MILENAGE, NAS security mode, PDU session establishment |
| Security | NEA2 ciphering and NIA2 integrity (AES-based, implemented in-tree) |
| User plane | DRB with PDCP, RLC AM (reordering, status reports), MAC with BSR and scheduling requests |
| Link adaptation | CQI from CSI-RS, downlink HARQ with soft combining, UCI on PUSCH, timing advance |
| Robustness | Radio link monitoring and automatic re-attach after link loss (`--recover`) |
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
| Weak signal | Throughput degrades gradually as downlink SNR falls and returns to full rate as it recovers |
| Recovery | Re-attaches automatically after the link is cut |

Reproducible from this repository: the unit and replay tests (`make check`),
the offline error-rate tool (`rue-bler`), and the single-UE attach in
[`demo/`](demo/). The multi-UE and channel test setups are not part of this
repository.

## Limitations

- **Emulated radio only.** Not tested with SDR hardware or over the air.
- **Interoperability.** Tested with one gNB (ocudu), one core (Open5GS) and
  one cell configuration ([`demo/gnb.yml`](demo/gnb.yml): band n3, 10 MHz,
  15 kHz SCS). Other gNBs, cores and cell settings are untested.
- **No mobility.** Single cell; no handover or cell reselection.
- **Partial features.** Short BSR only. DRB integrity protection and Long BSR
  are covered by unit tests only.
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

Commercial licensing on other terms is available from Tern Labs at
[ternlabs.io](https://ternlabs.io).

The ASN.1 module of 3GPP TS 38.331 (`src/rrc/nr-rrc.asn`, © 3GPP
Organizational Partners) is embedded in the build. It is not covered by the
AGPL and remains under its own terms; see [`NOTICE`](NOTICE).
