CREATE DATABASE IF NOT EXISTS lta;

CREATE TABLE IF NOT EXISTS lta.logs
(
    `id` UUID DEFAULT generateUUIDv4(),
    `first_packet_timestamp` DateTime64(3, 'UTC'),
    `last_packet_timestamp` DateTime64(3, 'UTC'),
    `resp_port` UInt64,
    `proto` LowCardinality(String),
    `conn_state` LowCardinality(String),
    `orig_pkts` UInt64,
    `orig_ip_bytes` UInt64,
    `resp_ip_bytes` UInt64,
    `malicious_probability` Float32,
    `benign_probability` Float32
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(first_packet_timestamp)
ORDER BY (first_packet_timestamp, resp_port, conn_state);
