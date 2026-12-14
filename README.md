# Sniferry

A Go proxy that forwards TLS by visible ClientHello SNI, HTTP/1.x by Host, and cleartext HTTP/2 by stream authority. The client negotiates TLS directly with the origin. With Encrypted ClientHello, only the outer name is visible to the proxy.

## Run

Build with Go 1.25 or later. The full example uses loopback TCP port 8080 for HTTP and h2c, 8443 for TLS and 9443 for a PROXY-aware frontend. It also accepts PROXY headers on `/run/sniferry/sniferry.sock`. Before starting, create `/run/sniferry` with write access for Sniferry and restrict access to the trusted frontend. For TCP only, remove the last two listener entries.

```sh
make
./sniferry --config config.example.yaml --check
./sniferry --config config.example.yaml
```

Run `make vendor` to generate or refresh `vendor/` from the module files. Go automatically uses it for builds and tests. `make clean` keeps vendored dependencies. Use `make clean-vendor` to remove them.

Run `sudo make install` after building to install the binary at `/usr/local/bin/sniferry`. For a user-local install, run `make install PREFIX="$HOME/.local"`. Packaging builds can set `DESTDIR` to stage the installation. Installation leaves configuration and the systemd service untouched. `make clean` removes the local binary.

Use `-c` or `--config` to select a file. The default is `config.yaml`. Use `--check` to validate it without opening sockets. The example pins selected hostnames to illustrative backend addresses. Replace those addresses to use the pinned routes. The example routes `example.org` from local port 8443 to origin port 443. Other hosts inherit the listener port unless a route specifies a port.

```sh
curl --noproxy '*' --connect-to example.org:443:127.0.0.1:8443 https://example.org/
```

Direct clients to the proxy using client-side DNS or a routing rule. The proxy's resolver should return the origin address. The dialer rejects connections that would loop directly to one of the service's known listeners. See [the example configuration](config.example.yaml).

## Forward to the SNI host

Save this example as `config.yaml` to forward TLS by SNI on loopback port 443. Git ignores this local file.

```yaml
listeners:
  - listen: "127.0.0.1:443"
    protocol: tls
    routes:
      - match: "*"
        backend: "*:443"
    access_log: true
```

Start Sniferry with permission to bind port 443.

```sh
./sniferry --config config.yaml
```

In another terminal, connect to the local listener with `example.org` as the TLS server name.

```sh
curl --noproxy '*' --resolve example.org:443:127.0.0.1 https://example.org/
```

The route `match: "*"` accepts the name, and `backend: "*:443"` expands to `example.org:443`. The proxy resolves that address and forwards the original ClientHello. The access log shows `name=example.org backend=example.org:443`.

## Listeners

Use one listener entry per policy. Set `listen` to an address or a list of addresses. This example opens TCP on ports 80 and 443.

```yaml
listeners:
  - listen: ":80"
    protocol: http
    allowed_hosts: [example.org, "*.example.org"]
  - listen: ":443"
    protocol: tls
    allowed_hosts: [example.org, "*.example.org"]
```

`protocol` accepts a single name, a YAML list or comma-separated names. It defaults to TLS. When both TLS and cleartext HTTP are enabled on one stream, the first byte selects the parser. The [full example](config.example.yaml) shares a routing table across listeners.

| `protocol` | Behavior |
| --- | --- |
| `proxy` | Requires a PROXY v1 or v2 header from a trusted peer before TLS or cleartext HTTP. Combine with one or more stream protocols. |
| `tls` (default) | Reassembles a fragmented ClientHello, selects an upstream once, and relays the original TCP stream. TCP half-closes propagate in both directions. |
| `http` | Accepts HTTP/1.x and prior-knowledge h2c. Checks each request's authority, preserves Host, and streams its body. The backend receives the same HTTP major version. |
| `http2` | Accepts prior-knowledge cleartext HTTP/2. Each stream has its own routing decision. Encrypted HTTP/2 uses the TLS listener. |

## Host rules and backends

An `allowed_hosts` entry permits dynamic forwarding to that hostname. Rules match case-insensitively and ignore a trailing dot. `"*.example.com"` includes deeper subdomains such as `a.b.example.com`. Add the apex separately. `"*"` permits every valid name.

Write internationalized hostnames directly in YAML, for example `allowed_hosts: [bücher.example, "*.bücher.example"]`. Sniferry converts names in allowlists, exact and wildcard routes, backends, and resolver `tls_server_name` to ASCII at load time. Both `bücher.example` and `xn--bcher-kva.example` match the same client hostname.

Add a port to a host pattern to match the original destination. For example, `"*.example.org:443"` permits subdomains on port 443, and `"*:80"` permits any valid host on port 80. The port comes from the PROXY header or the direct IP listener. An entry without a port applies to every port. Use unqualified patterns on direct Unix sockets.

A numeric port in `backend` overrides the original destination port. Otherwise Sniferry preserves the PROXY destination port or the direct TCP listener port. HTTP Host and HTTP/2 authority supply the hostname only.

In a route, `backend: "192.0.2.10"` (equivalently `"192.0.2.10:*"`) pins the origin IP and preserves the original port. `backend: "*:443"` takes the hostname from the client and fixes the port at 443.

Each ordered route maps a hostname pattern to one `backend`, which can be a hostname, IP or Unix stream socket. A leading `~` selects Go's RE2-compatible regex syntax. The expression matches the whole ASCII hostname. Use Punycode in regexes. Inline routes take precedence, followed by rules from a named `table`, then `allowed_hosts`. The proxy rejects unmatched hosts and TLS connections without SNI. The client and origin negotiate the TLS version.

```yaml
tables:
  services:
    - match: api.example.com
      backend: "10.40.1.10:443"
    - match: '~edge[0-9]+\.example\.com'
      backend: "*:9443"
listeners:
  - listen: "127.0.0.1:8443"
    table: services
    routes:
      - match: local.example.com
        backend: "unix:/run/origin/tls.sock"
```

Stream listeners and backends accept `unix:/absolute/path`. Direct Unix streams have no destination port, so TLS defaults to 443 and cleartext HTTP to 80.

## Address policy and resource limits

| Setting | Scope and behavior |
| --- | --- |
| `prefer_address_family` | For hostname backends, `auto` (default) prefers the original destination family from TCP or the PROXY header. Direct Unix connections use `any`. Set `ipv4` or `ipv6` to try that family first, or `any` for no preference. The other family remains available on failure. IP literals and Unix backends are unaffected. |
| `client_acl`, `backend_acl` | Per-listener IPv4/IPv6 CIDR lists under `allow` and `deny`. Deny takes precedence. The backend policy checks each resolved IP immediately before connect. IPv4 rules cover IPv4-mapped IPv6 addresses. |
| `max_connections` | At the YAML root, a process-wide cap. Inside a listener, a cap for that socket. Counts pending TCP handshakes and open streams. Excess connections close before a worker starts. |
| `client_limits` | Limits concurrent connections and new connections per second for each IP or subnet on the socket. |
| `hello_timeout`, `max_hello_bytes` | Initial TCP header deadline (default 10s) and optional initial message size cap (512–262144 bytes). TLS defaults to 256 KiB and HTTP to 64 KiB of headers. |
| `idle_timeout` | TLS activity in either direction refreshes the deadline. For HTTP this sets the server keep-alive idle timeout. Durations use Go syntax, e.g. `2m`. |
| `access_log` | Logs the peer, requested hostname, selected backend and connected upstream endpoint to stderr. For example, `backend=example.org:443 upstream=[2001:db8::1]:443`. |

Omitting a CIDR policy leaves that filter disabled. Stream limits are opt-in. The Linux service example also applies process memory limits. Raw TCP streams use Go's optimized copy path when activity tracking is disabled.

### Client quotas

```yaml
listeners:
  - listen: ":443"
    protocol: tls
    allowed_hosts: [example.org]
    max_connections: 1024
    client_limits:
      max_connections: 20
      connections_per_second: 10
      ipv4_prefix_length: 32
      ipv6_prefix_length: 64
```

The socket accepts up to 1,024 concurrent connections. Each IPv4 address and each IPv6 /64 gets up to 20 simultaneous connections and 10 new connections per second. The rate limit allows a one-second burst. Set either limit to zero or omit it to disable that limit. HTTP keep-alive requests and HTTP/2 streams on an existing connection share its slot.

The prefix lengths specify how many leading address bits must match for clients to share both limits. The defaults are IPv4 `/32` and IPv6 `/64`. With `ipv4_prefix_length: 24`, `192.0.2.10` and `192.0.2.20` share one quota while `192.0.3.10` has its own. Set `ipv6_prefix_length: 128` to count each IPv6 address separately. A prefix length of zero groups all clients of that address family together.

The client ACL checks the full address before grouping. Listeners sharing a socket share quotas. Different sockets have separate counters.

## PROXY protocol and original addresses

### Receiving PROXY headers

The shared Unix socket in [config.example.yaml](config.example.yaml) lets a local frontend pass the original client address and destination port to Sniferry.

```yaml
listeners:
  - listen: "unix:/run/sniferry/sniferry.sock"
    protocol: [proxy, http]
    unix_mode: "0660"
    allowed_hosts: ["*:80"]

  - listen: "unix:/run/sniferry/sniferry.sock"
    protocol: [proxy, tls]
    unix_mode: "0660"
    allowed_hosts: ["*:443"]
```

Create `/run/sniferry` and restrict socket access to the trusted frontend. A TCP destination of `192.0.2.1:443` with SNI `example.org` selects `example.org:443`. Plaintext HTTP on 443 and requests to unlisted ports are rejected. Port 80 accepts HTTP/1.x and h2c.

| Listener configuration | Incoming connection |
| --- | --- |
| `protocol: [tls, http]` | Accepts direct connections. The peer address and listener port come from the socket. |
| `protocol: [proxy, tls, http]` | Checks the immediate peer against `proxy_trusted_sources`, then requires a valid PROXY v1 or v2 header carrying TCP addresses. Untrusted peers and missing or invalid headers are rejected. |

Only `protocol` enables incoming PROXY headers. With `proxy` enabled, `proxy_trusted_sources` defaults to `localhost`. An explicit list replaces the default and must contain at least one source. Direct listeners ignore this setting. Likewise, TCP listeners ignore `unix_mode`, and Unix listeners ignore `tcp_fast_open` and `reuse_port`.

Set `unix_mode` to a quoted octal permission string on Unix listeners. The default `"0660"` allows the owner and group to connect on Linux. Use `"0600"` for owner-only access. Shared listeners must agree on the mode. Restart to change the mode of an existing socket.

Repeated PROXY listeners on the same socket must specify distinct ports in every `allowed_hosts` entry. The destination port selects the listener before parsing TLS or HTTP. Unlisted ports are rejected. The entries must agree on trusted proxies, socket options, initial timeout and connection and rate limits. Each can have its own routes, client and backend ACLs, resolver and explicit backend ports.

In `proxy_trusted_sources`, **`localhost`** expands to `127.0.0.1/32` and `::1/128` without DNS. IPv4-mapped addresses match their IPv4 equivalents. Unix peers count as `127.0.0.1` for filtering. To trust additional peers, use `proxy_trusted_sources: [localhost, "192.0.2.0/24"]`.

After header validation, `client_acl` and per-IP limits use the reported client IP.

### Sending client addresses to origins

`send_proxy: 1` or `2` writes a header to the origin before payload. A route can override `send_proxy` or set it to `0` to omit the header. Enable it only for an origin that understands PROXY protocol. These settings apply to stream listeners.

Linux IP listeners support `reuse_port: true`, and TCP listeners support `tcp_fast_open: true`. Changes to those two socket options require rebinding the address.

## DNS

Listeners use the system resolver unless configured otherwise. A listener can specify numeric resolver addresses and an authenticated DNS-over-TLS server name for each one. The proxy rotates the starting server and tries alternatives on connection or handshake failure. A list uses one transport security mode throughout. Cleartext resolvers use UDP with TCP available for truncated answers.

```yaml
listeners:
  - listen: "127.0.0.1:8443"
    protocol: tls
    routes:
      - match: example.org
        backend: "*:443"
    resolver:
      servers:
        - address: "9.9.9.9:853"
          tls_server_name: dns.quad9.net
        - address: "149.112.112.112:853"
          tls_server_name: dns.quad9.net
      max_queries: 128
      max_queries_per_ip: 8
      cache_ttl: 10s
```

A single resolver can use `address` and optional `tls_server_name` directly under `resolver`. `ca_file` selects a private PEM trust bundle. Custom DNS lookups use absolute names. The optional LRU cache holds up to 4,096 names per listener for the configured lifetime. Go's resolver returns addresses without record TTLs, so omit `cache_ttl` to leave TTL handling to the upstream resolver. DNSSEC validation belongs to the configured resolver.

## Reload and Linux deployment

Send `SIGHUP` to the running process after editing the YAML. New sockets are bound and validated before the new configuration is published. A failed reload keeps the previous configuration serving. Established streams keep their admission policy. Removing a TCP listener allows its streams to drain.

The [Linux service](packaging/systemd/sniferry.service) runs `/usr/local/bin/sniferry` as `sniferry:sniferry` and reads `/etc/sniferry.yaml`. Make sure the service account can read the configuration. Systemd 232 and later allocate the account dynamically unless it already exists.

On older systems without `DynamicUser=`, create the system user and group once before starting the service if they do not already exist.

```sh
sudo useradd --system --user-group --no-create-home --shell "$(command -v nologin)" sniferry
```

The explicit `User=` and `Group=` settings make startup fail if the account is unavailable. Systemd 229 and later can grant `CAP_NET_BIND_SERVICE` through `AmbientCapabilities=` for privileged ports such as 80 and 443. On earlier versions, use high ports or a Unix socket behind a frontend such as Nginx.

The unit creates `/run/sniferry` for Unix sockets. For a separate frontend, set `Group=` in the service to a group shared with the frontend. The frontend needs directory traversal and socket write access. Keep the parent directory writable only by Sniferry. The unit sets `UMask=0077` so sockets start private until Sniferry applies `unix_mode`. When running manually, use `umask 0077` before starting Sniferry.

## Development

Install [golangci-lint v2.12.2](https://github.com/golangci/golangci-lint/releases/tag/v2.12.2) to match CI. Building and running the Go tests alone require only the Go toolchain and Make.

| Target | Purpose |
| --- | --- |
| `make fmt` | Format project Go files with `gofmt`. |
| `make fmt-check` | Report unformatted files without editing them. |
| `make lint` | Run golangci-lint on project packages. |
| `make lint-fix` | Apply available automatic lint fixes. Review the diff afterward. |
| `make vet` | Run Go's static analysis. |
| `make test` / `make race` | Run the suite normally or with the race detector. |
| `make check` | Check formatting, build, vet, lint, run race tests and validate `config.example.yaml`. |

The [CI workflow](.github/workflows/test.yml) runs `make check` and fuzzes the handshake parsers on changes and daily.
