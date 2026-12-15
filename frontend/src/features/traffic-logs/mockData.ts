import type { TrafficLog } from "./types";

const initialTrafficLogs: TrafficLog[] = [
  {
    first_packet_timestamp: "2026-12-15T08:12:14.125Z",
    last_packet_timestamp: "2026-12-15T08:12:19.842Z",
    resp_port: 443,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 12,
    orig_ip_bytes: 8420,
    resp_ip_bytes: 18240,
    malicious_probability: 0.03,
    benign_probability: 0.97,
  },
  {
    first_packet_timestamp: "2026-12-15T08:15:32.210Z",
    last_packet_timestamp: "2026-12-15T08:15:34.620Z",
    resp_port: 53,
    proto: "UDP",
    conn_state: "SF",
    orig_pkts: 4,
    orig_ip_bytes: 320,
    resp_ip_bytes: 640,
    malicious_probability: 0.01,
    benign_probability: 0.99,
  },
  {
    first_packet_timestamp: "2026-12-15T08:17:45.100Z",
    last_packet_timestamp: "2026-12-15T08:18:02.500Z",
    resp_port: 22,
    proto: "TCP",
    conn_state: "S0",
    orig_pkts: 28,
    orig_ip_bytes: 12480,
    resp_ip_bytes: 920,
    malicious_probability: 0.94,
    benign_probability: 0.06,
  },
  {
    first_packet_timestamp: "2026-12-15T08:20:11.300Z",
    last_packet_timestamp: "2026-12-15T08:20:13.050Z",
    resp_port: 80,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 8,
    orig_ip_bytes: 2100,
    resp_ip_bytes: 6800,
    malicious_probability: 0.08,
    benign_probability: 0.92,
  },
  {
    first_packet_timestamp: "2026-12-15T08:24:09.700Z",
    last_packet_timestamp: "2026-12-15T08:24:10.100Z",
    resp_port: 3389,
    proto: "TCP",
    conn_state: "REJ",
    orig_pkts: 3,
    orig_ip_bytes: 180,
    resp_ip_bytes: 120,
    malicious_probability: 0.87,
    benign_probability: 0.13,
  },
  {
    first_packet_timestamp: "2026-12-15T08:29:41.020Z",
    last_packet_timestamp: "2026-12-15T08:29:48.990Z",
    resp_port: 443,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 18,
    orig_ip_bytes: 14600,
    resp_ip_bytes: 32400,
    malicious_probability: 0.12,
    benign_probability: 0.88,
  },
  {
    first_packet_timestamp: "2026-12-15T08:32:10.000Z",
    last_packet_timestamp: "2026-12-15T08:32:11.800Z",
    resp_port: 8080,
    proto: "TCP",
    conn_state: "RSTO",
    orig_pkts: 15,
    orig_ip_bytes: 7200,
    resp_ip_bytes: 560,
    malicious_probability: 0.76,
    benign_probability: 0.24,
  },
  {
    first_packet_timestamp: "2026-12-15T08:35:22.450Z",
    last_packet_timestamp: "2026-12-15T08:35:23.120Z",
    resp_port: 123,
    proto: "UDP",
    conn_state: "SF",
    orig_pkts: 2,
    orig_ip_bytes: 96,
    resp_ip_bytes: 96,
    malicious_probability: 0.02,
    benign_probability: 0.98,
  },
  {
    first_packet_timestamp: "2026-12-15T08:39:05.300Z",
    last_packet_timestamp: "2026-12-15T08:39:15.800Z",
    resp_port: 445,
    proto: "TCP",
    conn_state: "S0",
    orig_pkts: 42,
    orig_ip_bytes: 19400,
    resp_ip_bytes: 1200,
    malicious_probability: 0.98,
    benign_probability: 0.02,
  },
  {
    first_packet_timestamp: "2026-12-15T08:42:18.000Z",
    last_packet_timestamp: "2026-12-15T08:42:21.600Z",
    resp_port: 443,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 10,
    orig_ip_bytes: 5600,
    resp_ip_bytes: 14200,
    malicious_probability: 0.05,
    benign_probability: 0.95,
  },
  {
    first_packet_timestamp: "2026-12-15T08:47:30.100Z",
    last_packet_timestamp: "2026-12-15T08:47:31.400Z",
    resp_port: 53,
    proto: "UDP",
    conn_state: "S0",
    orig_pkts: 6,
    orig_ip_bytes: 420,
    resp_ip_bytes: 0,
    malicious_probability: 0.68,
    benign_probability: 0.32,
  },
  {
    first_packet_timestamp: "2026-12-15T08:51:12.000Z",
    last_packet_timestamp: "2026-12-15T08:51:19.300Z",
    resp_port: 80,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 14,
    orig_ip_bytes: 9100,
    resp_ip_bytes: 21500,
    malicious_probability: 0.09,
    benign_probability: 0.91,
  },
  {
    first_packet_timestamp: "2026-12-15T08:55:40.500Z",
    last_packet_timestamp: "2026-12-15T08:55:41.100Z",
    resp_port: 23,
    proto: "TCP",
    conn_state: "REJ",
    orig_pkts: 5,
    orig_ip_bytes: 350,
    resp_ip_bytes: 140,
    malicious_probability: 0.91,
    benign_probability: 0.09,
  },
  {
    first_packet_timestamp: "2026-12-15T09:02:06.200Z",
    last_packet_timestamp: "2026-12-15T09:02:18.700Z",
    resp_port: 443,
    proto: "TCP",
    conn_state: "SF",
    orig_pkts: 21,
    orig_ip_bytes: 16800,
    resp_ip_bytes: 41200,
    malicious_probability: 0.04,
    benign_probability: 0.96,
  },
  {
    first_packet_timestamp: "2026-12-15T09:08:55.000Z",
    last_packet_timestamp: "2026-12-15T09:08:55.900Z",
    resp_port: 8080,
    proto: "TCP",
    conn_state: "RSTO",
    orig_pkts: 31,
    orig_ip_bytes: 14200,
    resp_ip_bytes: 780,
    malicious_probability: 0.82,
    benign_probability: 0.18,
  },
];

function generateAdditionalTrafficLogs(): TrafficLog[] {
  let seed = 20261215;

  function random() {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x1_0000_0000;
  }

  // Number of groups for each hour of the day.
  const hourlyCounts = [
    1, 1, 1, 1, 1, 2, 3, 5, 7, 9, 8, 7, 8, 10, 11, 9, 8, 7, 6, 5, 4, 3, 2, 1,
  ];

  const startTime = Date.parse("2026-12-12T00:00:00.000Z");
  const hourMs = 60 * 60 * 1000;

  const logs: TrafficLog[] = [];

  for (let hourIndex = 0; hourIndex < 72; hourIndex++) {
    const day = Math.floor(hourIndex / 24);
    const hour = hourIndex % 24;

    // Simulated increase in traffic activity.
    const isTrafficSpike = day === 1 && hour >= 13 && hour <= 15;

    const count = hourlyCounts[hour] + (isTrafficSpike ? 7 : 0);

    for (let i = 0; i < count; i++) {
      const proto = random() < 0.72 ? "TCP" : "UDP";

      const ports =
        proto === "TCP"
          ? [80, 443, 22, 445, 3389, 8080, 23]
          : [53, 123, 161, 500, 1900];

      const respPort = ports[Math.floor(random() * ports.length)];

      const firstTime =
        startTime +
        hourIndex * hourMs +
        Math.floor(((i + random()) / count) * hourMs);

      const duration = (1 + random() * 240) * 1000;

      const origPkts = 1 + Math.floor(random() * 100);
      const respPkts = 1 + Math.floor(random() * 120);

      const risk = random();

      let maliciousProbability: number;

      if ((isTrafficSpike && risk < 0.45) || risk < 0.08) {
        maliciousProbability = 0.72 + random() * 0.27;
      } else if (risk < 0.3) {
        maliciousProbability = 0.3 + random() * 0.3;
      } else {
        maliciousProbability = 0.01 + random() * 0.24;
      }

      maliciousProbability = Number(maliciousProbability.toFixed(2));

      const connectionStates = ["SF", "SF", "SF", "S0", "REJ", "RSTO"];

      logs.push({
        first_packet_timestamp: new Date(firstTime).toISOString(),
        last_packet_timestamp: new Date(firstTime + duration).toISOString(),
        resp_port: respPort,
        proto,
        conn_state:
          connectionStates[Math.floor(random() * connectionStates.length)],
        orig_pkts: origPkts,
        orig_ip_bytes: origPkts * (60 + Math.floor(random() * 500)),
        resp_ip_bytes: respPkts * (60 + Math.floor(random() * 500)),
        malicious_probability: maliciousProbability,
        benign_probability: Number((1 - maliciousProbability).toFixed(2)),
      });
    }
  }

  return logs;
}

export const trafficLogs: TrafficLog[] = [
  ...initialTrafficLogs,
  ...generateAdditionalTrafficLogs(),
].sort(
  (a, b) =>
    Date.parse(a.first_packet_timestamp) - Date.parse(b.first_packet_timestamp),
);
