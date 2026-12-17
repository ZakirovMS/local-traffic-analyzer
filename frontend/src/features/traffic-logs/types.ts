export interface TrafficLog {
  id?: string;
  first_packet_timestamp: string;
  last_packet_timestamp: string;
  resp_port: number;
  proto: string;
  conn_state: string;
  orig_pkts: number;
  orig_ip_bytes: number;
  resp_ip_bytes: number;
  malicious_probability: number;
  benign_probability: number;
}

export type SortKey = Exclude<keyof TrafficLog, "id">;
export type SortDirection = "asc" | "desc";

export type ProtocolFilter = "all" | "TCP" | "UDP";

export interface TrafficFilters {
  protocol: ProtocolFilter;
  connectionState: string;
  from: string;
  to: string;
}
