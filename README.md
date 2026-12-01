# Monk Taefik

# WAF stack

![img.png](img.png)

# Client address behind a proxy

By default the ingress reports the address it was connected from. Behind a CDN or load balancer
that is the proxy, not the visitor.

Two variables control this. Both default to empty, and with both empty nothing changes: no middleware
is attached, no access log is written, and Traefik's defaults apply.

| Variable | Value | Effect |
|---|---|---|
| `trusted-ips` | comma-separated CIDRs of the proxies in front of the ingress, for example `203.0.113.0/24,2001:db8::/32` | resolves the real client address (below) |
| `access-log` | any non-empty value | writes a JSON access log to the ingress's output |

With `trusted-ips` set:

- Forwarding headers are believed only from those proxies. The client is the first address, reading
  `X-Forwarded-For` from the right, that is not a proxy. A request from anywhere else is attributed
  to its own address, whatever headers it sent.
- The result is written to `X-Real-Ip` for every service behind the ingress. A value a client sends in
  that header is always discarded.

With `access-log` set, each line carries the request method, host, status and timings, and the
resolved address as `request_X-Real-Ip`. The request path (which includes the query string) and every
other request header are left out. `ClientHost` is the leftmost `X-Forwarded-For` entry, which a
visitor can influence; read `request_X-Real-Ip` instead.

Both are part of Traefik's static configuration, so a change takes effect when the ingress template is
run again, not on the fly.

A service should trust `X-Real-Ip` only from the ingress, for example by accepting it from private
addresses and falling back to the socket address for anything else.

The middleware is a local Traefik plugin (`plugin/realip`), copied into the container by the template,
so nothing is downloaded at start-up. The copy in `manifest.yaml` must match `plugin/realip`; the test
script checks it. `go test ./...` in `plugin/realip` covers the plugin, and `scripts/test-realip.sh`
runs the template's configuration in a real Traefik.
