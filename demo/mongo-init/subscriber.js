// The demo's one subscriber: invented test values, equal to rust-ue's defaults
// (MSIN 0000000042 in PLMN 001/01). Never put a real SIM's keys here.
// Run once by the mongo image when its database is first created.
const gbps = { value: NumberInt(1000000000), unit: NumberInt(0) };
db.getSiblingDB("open5gs").subscribers.insertOne({
  schema_version: NumberInt(1),
  imsi: "001010000000042",
  msisdn: [], imeisv: [], mme_host: [], mm_realm: [], purge_flag: [],
  security: {
    k: "000102030405060708090a0b0c0d0e0f",
    op: "f0e0d0c0b0a090807060504030201000",
    opc: null,
    amf: "8000",
  },
  ambr: { downlink: gbps, uplink: gbps },
  slice: [{
    sst: NumberInt(1),
    default_indicator: true,
    session: [{
      name: "internet",
      type: NumberInt(3), // IPv4v6
      qos: {
        index: NumberInt(9),
        arp: { priority_level: NumberInt(8), pre_emption_capability: NumberInt(1),
               pre_emption_vulnerability: NumberInt(2) },
      },
      ambr: { downlink: gbps, uplink: gbps },
      pcc_rule: [],
    }],
  }],
  access_restriction_data: 32,
  network_access_mode: 0,
  subscriber_status: 0,
  operator_determined_barring: 0,
  subscribed_rau_tau_timer: 12,
  __v: 0,
});
