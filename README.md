# any_tcp_proxy_rs

Lightweight Rust TCP reverse proxy inspired by `frp`, using **TLS + WebSocket (`wss://`) + `yamux`** multiplexing.

- **Detailed HTML Guide**: [`html/usage-guide.html`](html/usage-guide.html)

## Features

- **Zscaler / Corporate Proxy Friendly**:
  - Wraps `yamux` streams inside `wss://` (HTTP Upgrade `101 Switching Protocols`) so SSL inspection proxies forward bidirectional traffic cleanly.
  - Client uses `tokio-native-tls` (OS certificate store) + optional `transport.tls.trustedCaFile` (PEM).
- **Step-by-Step Trace Logs**: `[step 1]` to `[step 9]` logging on both client and server for fast diagnostics.

## Quick Start

### Build

```bash
cargo build --release
```

### Server (`frps`)

```bash
./target/release/any_tcp_proxy_rs server -c frps.toml
```

### Client (`frpc`)

```bash
./target/release/any_tcp_proxy_rs client -c frpc.toml
```
