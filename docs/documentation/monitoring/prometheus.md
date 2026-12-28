By default, WG-Portal exposes Prometheus metrics on port `8787` if interface/peer statistic data collection is enabled.

## Exposed Metrics

| Metric                                     | Type  | Description                                    |
|--------------------------------------------|-------|------------------------------------------------|
| `wireguard_interface_received_bytes_total` | gauge | Bytes received through the interface.          |
| `wireguard_interface_sent_bytes_total`     | gauge | Bytes sent through the interface.              |
| `wireguard_peer_last_handshake_seconds`    | gauge | Seconds from the last handshake with the peer. |
| `wireguard_peer_received_bytes_total`      | gauge | Bytes received from the peer.                  |
| `wireguard_peer_sent_bytes_total`          | gauge | Bytes sent to the peer.                        |
| `wireguard_peer_up`                        | gauge | Peer connection state (boolean: 1/0).          |

### Health of a cluster

In a [cluster](../getting-started/high-availability.md) every node and the orchestrator export the state of **all** nodes
and links. One scrape target is therefore enough:

| Metric | Type | Description |
|---|---|---|
| `wgportal_node_up` | gauge | By `node`: 1 = its heartbeat is current. |
| `wgportal_node_probe_ok` | gauge | By `node`: 1 = the orchestrator's last test connection through it worked. |
| `wgportal_node_connected_peers` | gauge | By `node`: connected peers. |
| `wgportal_mesh_link_up` | gauge | By `node_a` and `node_b`: 1 = up, 0 = down, or neither node reports it. |

Alert rules:

```yaml
- alert: MeshLinkDown
  expr: min by (node_a, node_b) (wgportal_mesh_link_up) == 0
  for: 2m
  annotations:
    summary: "Clients on {{ $labels.node_a }} and {{ $labels.node_b }} cannot reach each other"
- alert: NodeDown
  expr: min by (node) (wgportal_node_up) == 0 or min by (node) (wgportal_node_probe_ok) == 0
  for: 2m
  annotations:
    summary: "Node {{ $labels.node }} sends no heartbeat or fails the test connection"
```

### Connection quality of managed clients

InnoAccess clients whose users share quality statistics (off by default) report through their coordinator, which exposes
aggregates labelled `jumper`, `transport`, `os` and `asn`, never a peer, a user or an address. The nodes do not have them:
scrape the coordinator too, whose compose file publishes port 8787 on 127.0.0.1 only (`METRICS_BIND`), as it has no login:

| Metric | Type | Description |
|---|---|---|
| `wgportal_client_rtt_seconds` | histogram | Round trip to the node through the tunnel. |
| `wgportal_client_control_rtt_seconds` | histogram | TCP connect to the node beside the tunnel. |
| `wgportal_client_session_seconds`, `_session_bytes` | histogram | Length and traffic of ended sessions. |
| `wgportal_client_peak_rx_bps`, `_peak_tx_bps` | histogram | Peak rates in bits per second. |
| `wgportal_client_pings_sent_total`, `_pings_lost_total` | counter | Pings while a session was up. |
| `wgportal_client_connects_total`, `_connects_failed_total` | counter | New sessions that came up, or never did. |
| `wgportal_client_control_failed_total` | counter | Failed TCP connects to the node. |
| `wgportal_client_sessions_ended_total` | counter | By `reason`: `ping` = died, `switch` = left while working. |
| `wgportal_client_auto_moves_total` | counter | The automatic transport choice moved on, `from` and `to`. |
| `wgportal_client_speedtest_bps` | histogram | Speed tests users ran: the download from the node through the tunnel, bits per second. |
| `wgportal_client_reporters` | gauge | Users (and own hosts) per `asn` in the last 24 h. |
| `wgportal_probe_connect_seconds`, `_rtt_seconds` | histogram | Test sessions of your [`own_hosts`](../configuration/overview.md#own_hosts): time to connect, and the round trip inside. |
| `wgportal_probe_download_bps` | histogram | Their download, bits per second. |
| `wgportal_probe_runs_total` | counter | By `result`: `ok`, `connect_failed` or `download_failed`. |

`asn` is `unknown` until you set [`asn_database`](../configuration/overview.md#asn_database), and `other` for networks with
fewer than 5 users.

Users' figures do not compare the transports fairly, as clients move to another one only where plain WireGuard is blocked.
For that, run InnoAccess for Linux on a machine of yours in the network in question, turn sharing on there and list its peer
in `own_hosts`: once an hour it tests every node over every transport, one after the other. The `wgportal_probe_*` metrics
have the labels `jumper`, `transport` and `asn`.

Import [`client-quality-dashboard.json`](../../assets/client-quality-dashboard.json) into Grafana to see them.

## Prometheus Config

Add the following scrape job to your Prometheus config file:

```yaml
# prometheus.yaml
scrape_configs:
  - job_name: wg-portal
    scrape_interval: 60s
    static_configs:
      - targets:
          - localhost:8787 # Change localhost to IP Address or hostname with WG-Portal
```

# Grafana Dashboard

You may import [`dashboard.json`](https://github.com/h44z/wg-portal/blob/master/deploy/helm/files/dashboard.json) into your Grafana instance.

![Dashboard](../../assets/images/dashboard.png)
