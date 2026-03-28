# TLS SNI Transparent Proxy (L4)

A high-performance, lightweight transparent L4 proxy written in Go. It routes 
traffic based on the **SNI (Server Name Indication)** of incoming TLS handshakes 
without decrypting the payload, preserving the original SSL certificates.

It is specifically designed for restricted environments where internal services 
need to reach external webhooks through a corporate **HTTP/HTTPS Proxy** using 
the `CONNECT` method.

## Features

* **Zero-Decryption**: Operates at Layer 4. The proxy never sees the plaintext data; certificates remain intact.
* **Upstream Proxy Support**: Automatically detects and uses `HTTP_PROXY` from the environment.
* **SNI Routing**: Peeks at the TLS ClientHello to determine the destination hostname.
* **Security & Isolation**:
    * **Domain Whitelisting**: Restrict access to specific domains via CLI or file.
    * **IP Whitelisting**: Limit which internal clients can use the proxy (CIDR support).
* **Observability**: Built-in **Prometheus** metrics (`/metrics`) for monitoring active connections and request status.
* **Reliability**: Integrated watchdog timers (Idle Timeouts) to prevent connection leaks.

## Installation

### Prerequisites
* Go 1.21 or higher

### Build from Source
1. Clone the repository or copy the source.
2. Download dependencies:
   ```bash
   go mod init tls-proxy
   go get [github.com/prometheus/client_golang/prometheus](https://github.com/prometheus/client_golang/prometheus)
   go get [github.com/prometheus/client_golang/prometheus/promauto](https://github.com/prometheus/client_golang/prometheus/promauto)
   go get [github.com/prometheus/client_golang/prometheus/promhttp](https://github.com/prometheus/client_golang/prometheus/promhttp)
   go mod tidy
   ```
3. Compile with versioning:
   ```bash
   go build -ldflags "-X main.version=1.0.3" -o tls-proxy main.go
   ```

## Usage

### Command Line Arguments

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-bind` | `0.0.0.0` | IP address to listen on |
| `-port` | `443` | Port to listen and proxy |
| `-domains` | `""` | Comma-separated list of allowed domains |
| `-whitelist` | `""` | Path to a file with allowed domains (one per line) |
| `-allow-from` | `0.0.0.0/0` | CIDR of allowed client IPs |
| `-metrics-addr`| `127.0.0.1:2112`| Address for Prometheus metrics |

### Example Run

Run through a corporate proxy, allowing only specific domains:

```bash
export HTTP_PROXY="http://your-proxy-addr:3128"
sudo -E ./tls-proxy -domains "api.service.org,github.com" -allow-from "10.0.0.0/8"
```

## Monitoring

If enabled via `-metrics-addr`, the proxy exposes the following metrics:

* `tlsproxy_active_connections`: Current number of open tunnels.
* `tlsproxy_requests_total`: Total requests labeled by `status` (success, rejected, error) and `target` (hostname).

You can check them manually:
```bash
curl [http://127.0.0.1:2112/metrics](http://127.0.0.1:2112/metrics)
```

## Deployment (Systemd)

For production use, it is recommended to run the proxy as a sandboxed systemd service.

1. Move binary to `/usr/local/bin/tls-proxy`.
2. Create a system user: `sudo useradd -r -s /bin/false tls-proxy`.
3. Create `/etc/systemd/system/tls-proxy.service` (refer to the provided service template).
4. Start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now tls-proxy
   ```
