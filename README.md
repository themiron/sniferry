# Sniferry

Sniferry is a Go proxy that routes TLS and cleartext HTTP traffic by hostname. It listens on TCP or Unix sockets and connects to each backend directly or through a SOCKS5 or HTTP proxy.

For **TLS passthrough**, Sniferry reads the Server Name Indication (SNI) from the ClientHello and selects a backend once per connection. The client and origin negotiate TLS end to end. Sniferry needs no origin certificates or private keys. With Encrypted ClientHello (ECH), Sniferry can route only by the visible outer name.

For **cleartext HTTP**, Sniferry routes each HTTP/1.x request by `Host` and each HTTP/2 stream by `:authority`. Requests on the same connection can reach different backends.

[Quick start](#quick-start) · [Listeners](#listeners) · [Routing](#routing) · [Outbound tunnels](#outbound-tunnels) · [PROXY protocol](#proxy-protocol) · [Access and limits](#access-and-limits) · [DNS](#dns) · [Deployment](#deployment) · [Development](#development)

## Quick start

Build with Go 1.25 or later and Make.

```sh
make
```

Save the following as `config.yaml`. This listener accepts TLS for `example.org` on loopback port 8443 and forwards it to the requested hostname on port 443.

```yaml
listeners:
  - listen: "127.0.0.1:8443"
    protocol: tls
    routes:
      - match: example.org
        backend: "*:443"
    access_log: true
```

Validate the configuration and start Sniferry.

```sh
./sniferry --check
./sniferry
```

In another terminal, use curl to connect to the local listener. The URL still supplies the TLS server name, and curl verifies the origin certificate.

```sh
curl --noproxy '*' --connect-to example.org:443:127.0.0.1:8443 https://example.org/
```

Look for `name=example.org backend=example.org:443` in the access log. If you use DNS to direct clients to Sniferry, give the proxy a resolver that returns the origin address.

Use `-c` or `--config` to select a different file. The default is `config.yaml`, which Git ignores. The `--check` flag validates the configuration without binding sockets or contacting backends.

```sh
./sniferry --check -c config.example.yaml
```

The [full example](config.example.yaml) includes HTTP on port 8080, TLS on 8443, a PROXY protocol listener on 9443, and a shared Unix socket. Replace the sample backend and proxy addresses before deployment. For TCP only, remove the last two listener entries.

## Listeners

Set `listen` to a TCP address, an absolute Unix socket path prefixed with `unix:`, or a list of addresses that share one policy. Each listener needs at least one route, a named routing table, or an `allowed_hosts` list.

```yaml
listeners:
  - listen: ":80"
    protocol: http
    allowed_hosts: [example.org, "*.example.org"]
  - listen: ":443"
    protocol: tls
    allowed_hosts: [example.org, "*.example.org"]
```

`protocol` accepts a single name, a YAML list such as `[tls, http]`, or comma-separated names such as `tls, http`.

| Protocol | What the listener accepts |
| --- | --- |
| `tls` (default) | TLS with visible SNI, including HTTPS and encrypted HTTP/2. Sniferry reassembles fragmented ClientHello messages and relays the original bytes. |
| `http` | HTTP/1.x and cleartext HTTP/2 with prior knowledge (h2c). Sniferry preserves the request authority and HTTP major version. |
| `http2` | Cleartext HTTP/2 with prior knowledge only. The client starts with the HTTP/2 connection preface. |
| `proxy` | A required [PROXY protocol](#proxy-protocol) v1 or v2 header before the application data. Combine with at least one of the protocols above. |

When TLS and cleartext HTTP share a listener, the first application byte selects the parser. Cleartext HTTP listeners accept origin requests and reject incoming `CONNECT` requests and absolute URLs.

When the listener and origin use the same port, `curl --resolve` lets you test both protocols without changing DNS.

```sh
curl --noproxy '*' --resolve example.org:80:127.0.0.1 http://example.org/
curl --noproxy '*' --resolve example.org:443:127.0.0.1 https://example.org/
```

### Socket options

- **Linux TCP** supports `reuse_port: true` and `tcp_fast_open: true`.
- **Unix sockets** accept `unix_mode` as a quoted octal string. The default is `"0660"`. Use `"0600"` for owner-only access.

Sniferry ignores options for the other socket type. Restart the service to change these options on an existing socket.

## Routing

Sniferry checks the following rules in order and uses the first match.

1. Inline `routes` on the listener.
2. Routes from the named `table`, in declaration order.
3. `allowed_hosts` entries, which forward to the requested host on the original destination port.

Sniferry rejects unmatched hosts and TLS connections without SNI. **A matching route bypasses `allowed_hosts`.** To restrict all connections by client address, use [`client_acl`](#access-and-limits).

```yaml
tables:
  services:
    - match: api.example.com
      backend: "10.40.1.10:443"
    - match: '~edge[0-9]+\.example\.com'
      backend: "*:9443"

listeners:
  - listen: "127.0.0.1:8443"
    protocol: tls
    table: services
    routes:
      - match: local.example.com
        backend: "unix:/run/origin/tls.sock"
    allowed_hosts: ["*.example.org"]
```

### Host patterns

| Pattern | Matches |
| --- | --- |
| `example.org` | The exact name, ignoring case and a trailing dot. |
| `*.example.org` | Subdomains at any depth, including `a.b.example.org`. Add `example.org` separately to include the apex. |
| `*` | Any valid host. Restrict access before exposing a wildcard listener to untrusted clients. |
| `~edge[0-9]+\.example\.org` | A case-insensitive Go regular expression matched against the entire ASCII hostname. Available only in `routes[].match`. |

Use single quotes around regular expressions in YAML to preserve backslashes. Quote patterns beginning with `*` so YAML treats them as strings.

You can write internationalized names directly in YAML. Sniferry converts names such as `bücher.example` to `xn--bcher-kva.example` when loading host lists, exact and wildcard routes, backends, and resolver TLS names. Use Punycode in regular expressions.

In `allowed_hosts`, append a port to restrict a rule to the original destination port. For example, `"*.example.org:443"` allows subdomains on port 443. Entries without ports apply to all ports. On a direct Unix listener, omit the port.

### Backend selection

For a client connecting to `api.example.org` on port 443, Sniferry expands `backend` as follows.

| `backend` | Destination |
| --- | --- |
| `"*:*"` | `api.example.org:443` |
| `"*:8443"` | `api.example.org:8443` |
| `"192.0.2.10"` or `"192.0.2.10:*"` | `192.0.2.10:443` |
| `"origin.example.net:9443"` | `origin.example.net:9443` |
| `"unix:/run/origin/tls.sock"` | The named Unix socket |

An explicit backend port wins. Otherwise Sniferry uses the destination port from the PROXY header or the local TCP listener port. Direct Unix connections default to 443 for TLS and 80 for cleartext HTTP. A port in `Host` or `:authority` does not override the destination port.

## Outbound tunnels

Set `tunnel` on an inline route or a route in a shared table to reach the `backend` through an intermediate proxy. Omit it to connect directly. A failed tunnel never falls back to a direct connection. Unix socket backends cannot use tunnels.

```yaml
listeners:
  - listen: ":443"
    protocol: tls
    routes:
      - match: "*.example.org"
        backend: "*:*"
        tunnel: "socks5://127.0.0.1:1080"
      - match: api.example.net
        backend: "192.0.2.10:8443"
        tunnel: "https://proxy.example.net:8443"
```

| `tunnel` URL | Protocol to the proxy | Who resolves the backend name | Optional authentication |
| --- | --- | --- | --- |
| `socks5://host:port` | SOCKS5 CONNECT | Sniferry | Username and password |
| `socks5h://host:port` | SOCKS5 CONNECT | SOCKS proxy | Username and password |
| `http://host:port` | HTTP/1.1 CONNECT | Sniferry | HTTP Basic |
| `https://host:port` | HTTP/2 or HTTP/1.1 CONNECT over TLS | Sniferry | HTTP Basic |
| `h2c://host:port` | Cleartext HTTP/2 CONNECT with prior knowledge | Sniferry | HTTP Basic |

Specify the proxy port explicitly. To authenticate, insert `user:password@` before the proxy hostname. Keep the configuration private. **Only `https://` encrypts proxy credentials in transit.**

With `https://`, Sniferry verifies the proxy certificate against the system trust store and negotiates HTTP/2 or HTTP/1.1 via ALPN. HTTP/2 can carry multiple tunnels over one proxy connection. For TLS passthrough, the client and origin negotiate their own TLS session inside the tunnel.

### DNS and access control

When Sniferry resolves the backend, it checks each destination IP against `backend_acl` before opening a tunnel. The ACL does not apply to the configured intermediate proxy.

With `socks5h://`, the SOCKS proxy resolves backend names and chooses the IP family. Sniferry cannot check the resulting addresses for routing loops or enforce IP restrictions. Use a proxy you trust to restrict destinations. If the listener has a `backend_acl`, `socks5h://` requires a fixed IP backend.

## PROXY protocol

The PROXY protocol carries connection metadata between a frontend, Sniferry, and a backend. Receiving and sending headers are independent settings.

### Receive headers from a frontend

Add `proxy` to `protocol` to require a PROXY v1 or v2 header with TCP addresses. Sniferry checks the immediate peer against `proxy_trusted_sources` before accepting the reported client address and destination port. It rejects untrusted peers and missing or invalid headers.

The default `localhost` trusts `127.0.0.1/32`, `::1/128`, and Unix socket peers. An explicit list replaces the default. To include a frontend network, use `proxy_trusted_sources: [localhost, "192.0.2.0/24"]`. Direct listeners ignore this setting.

### Share a Unix socket across ports

A frontend can forward HTTP and TLS to one socket. The destination port in the PROXY header selects the listener before Sniferry reads the application data.

```yaml
listeners:
  - listen: "unix:/run/sniferry/sniferry.sock"
    protocol: [proxy, http]
    unix_mode: "0660"
    proxy_trusted_sources: localhost
    allowed_hosts: ["*:80"]

  - listen: "unix:/run/sniferry/sniferry.sock"
    protocol: [proxy, tls]
    unix_mode: "0660"
    proxy_trusted_sources: localhost
    allowed_hosts: ["*:443"]
```

Port 80 accepts HTTP/1.x and h2c. Port 443 requires TLS. Sniferry rejects other ports and cleartext HTTP sent to port 443.

For shared sockets, qualify every `allowed_hosts` entry with a port. Each destination port must belong to exactly one listener on that socket. Listeners sharing a socket must agree on trusted sources, socket options, `hello_timeout`, `max_connections`, and `client_limits`. Each can have its own routes, ACLs, and resolver.

**Restrict socket access to trusted frontends.** Sniferry treats Unix peers as `127.0.0.1`. Any process that can connect to this socket can supply a client address in the PROXY header.

### Send headers to a backend

Set `send_proxy` on the listener or override it on a route. Use `1` for v1, `2` for v2, or `0` to disable it. The listener default is `0`.

Sniferry sends the header once per backend connection, before application data. When a route uses `tunnel`, the header travels inside the established tunnel. Enable it only for backends that understand the PROXY protocol.

## Access and limits

### Address policies

Set `client_acl` to restrict incoming clients and `backend_acl` to restrict destination IPs. Each accepts `allow` and `deny` lists of IPv4 or IPv6 CIDRs. A deny rule takes precedence. If you supply an allowlist, only matching addresses pass. Omit a policy to disable that filter.

Sniferry checks the full client address before grouping clients for quotas. With PROXY protocol enabled, the client ACL and quotas use the reported client IP. IPv4 rules also cover IPv4-mapped IPv6 addresses.

Sniferry checks locally resolved destinations for loops back to its own listeners. The [full example](config.example.yaml) also shows how to exclude private and loopback networks from backend selection.

### Connection limits

```yaml
max_connections: 2048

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

This configuration allows up to 2,048 connections across the process and 1,024 on this socket. Each IPv4 address and each IPv6 /64 can have 20 simultaneous connections and open 10 connections per second, with a one-second burst. Omit a limit or set it to zero to disable it.

- Socket and process limits count accepted connections, including those still completing the handshake. HTTP keep-alive requests and HTTP/2 streams share the connection's slot.
- Client quotas apply per socket. Listeners sharing a socket share counters.
- The default prefix lengths are `/32` for IPv4 and `/64` for IPv6. Use `ipv4_prefix_length: 24` to group clients by /24 or `ipv6_prefix_length: 128` to count each IPv6 address separately. A length of zero groups the entire address family together.

### Timeouts and logging

Durations use Go syntax, such as `10s` or `2m`.

| Listener setting | Behavior |
| --- | --- |
| `hello_timeout` | Time to read initial headers or the TLS ClientHello. Defaults to `10s`. |
| `max_hello_bytes` | Limits buffered TLS records or HTTP request headers. Defaults to 256 KiB for TLS and 64 KiB for HTTP. Explicit limits range from 512 to 262,144 bytes. |
| `idle_timeout` | For TLS, traffic in either direction resets the timer. For HTTP, the timer limits idle time between requests. |
| `access_log` | Set to `true` to log the peer, requested name, selected backend, and connected endpoint to stderr. For tunneled connections, `upstream` identifies the intermediate proxy. |

## DNS

Sniferry uses the system resolver by default. To configure DNS per listener, specify each server as a numeric IP address and port. Add `tls_server_name` to enable DNS over TLS and verify the server certificate.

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

For one server, put `address` and optional `tls_server_name` directly under `resolver`. For multiple servers, use `servers` and choose the same transport for every entry. Sniferry rotates the starting server and tries another on connection or TLS handshake failure. Cleartext DNS uses UDP with TCP available for truncated answers.

| Resolver setting | Behavior |
| --- | --- |
| `ca_file` | Path to a PEM trust bundle for DNS over TLS. |
| `max_queries` | Maximum concurrent backend lookups on this listener. |
| `max_queries_per_ip` | Maximum concurrent backend lookups per client IP. |
| `cache_ttl` | Caches successful lookups for a fixed duration. The per-listener LRU cache holds up to 4,096 names. Cache hits consume no query slots. |

Go's resolver returns addresses without record TTLs. Omit `cache_ttl` to leave caching to the upstream resolver. DNSSEC validation also belongs to the resolver.

The listener setting `prefer_address_family` controls which destination addresses Sniferry tries first. The default `auto` prefers the family of the original TCP destination, including one reported in a PROXY header. Direct Unix connections have no preference. Choose `ipv4` or `ipv6` to prefer one family and allow fallback, or `any` for no preference. This setting has no effect on IP literals, Unix backends, or names resolved by a SOCKS proxy.

## Deployment

### Install the binary

After building, run `sudo make install` to install `/usr/local/bin/sniferry`. For a user-local install, run `make install PREFIX="$HOME/.local"`. Packaging builds can use `DESTDIR` to stage files. The install target leaves configuration and service files untouched.

### Run under systemd

The [systemd unit](packaging/systemd/sniferry.service) reads `/etc/sniferry.yaml` and runs as `sniferry:sniferry`. Ensure the service account can read the configuration. On systemd 232 or later, `DynamicUser=yes` allocates the account at startup if it does not already exist.

On older systems, create the account before starting the service if it does not already exist.

```sh
sudo useradd --system --user-group --no-create-home --shell "$(command -v nologin)" sniferry
```

The unit grants `CAP_NET_BIND_SERVICE` for privileged ports such as 80 and 443. On systems without `AmbientCapabilities=`, use high ports or a Unix socket behind a frontend such as Nginx.

### Unix socket permissions

The unit creates `/run/sniferry` with mode `0750`. To share the socket with a frontend, set `Group=` to a shared group and give the frontend directory traversal and socket write access. Keep the directory writable only by Sniferry.

The unit sets `UMask=0077` so sockets start private until Sniferry applies `unix_mode`. When running manually, create the parent directory and set `umask 0077` before startup.

### Reload configuration

Send `SIGHUP` to reload the YAML. Under systemd, run `sudo systemctl reload sniferry`. Sniferry validates the new configuration and binds new sockets before switching policies. If either step fails, the previous configuration stays active. Existing connections keep their original policy and can drain after listener removal.

## Development

Install [golangci-lint v2.12.2](https://github.com/golangci/golangci-lint/releases/tag/v2.12.2) to match the [CI workflow](.github/workflows/test.yml). CI runs `make check` and fuzzes the TLS handshake parsers on changes and daily.

| Target | Purpose |
| --- | --- |
| `make check` | Check formatting, build, run vet, lint and race tests, and validate `config.example.yaml`. |
| `make test` / `make race` | Run tests without or with the race detector. |
| `make fmt` / `make fmt-check` | Format Go files or report formatting differences. |
| `make lint` / `make lint-fix` | Run the linter or apply automatic fixes for review. |
| `make vet` | Run Go's static analysis. |
| `make vendor` | Generate or refresh `vendor/` from the module files. Go uses it automatically for builds and tests. |
| `make clean` / `make clean-vendor` | Remove the local binary or vendored dependencies, respectively. |
