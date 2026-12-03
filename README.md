# Monk Taefik

# WAF stack

![img.png](img.png)

# Client address behind a proxy

By default the ingress reports the address it was connected from. Behind a CDN or load balancer
that is the proxy, not the visitor.

Two variables control this. Both default to empty, and with both empty no middleware is attached
and no access log is written: Traefik behaves as before.

| Variable | Value | Effect |
|---|---|---|
| `trusted-ips` | comma-separated CIDRs of the proxies in front of the ingress, for example `203.0.113.0/24,2001:db8:0:0:0:0:0:0/32` | resolves the real client address (below) |
| `access-log` | any non-empty value | writes a JSON access log to the ingress's output; empty, Traefik is not given an `accessLog` section at all |

With `trusted-ips` set:

- Forwarding headers are believed only from those proxies. The client is the first address, reading
  `X-Forwarded-For` from the right, that is not a proxy. A request from anywhere else is attributed
  to its own address, whatever headers it sent.
- The result is written to `X-Real-Ip` for every service behind the ingress. A value a client sends in
  that header is always discarded.

With `access-log` set, each line carries the request method, host, status and timings, and the
address in `request_X-Real-Ip`: the resolved client when `trusted-ips` is set, otherwise the
connecting peer, which behind a CDN is the CDN. The request path (which includes the query string), every
other request header and `ClientHost` (the leftmost `X-Forwarded-For` entry, which a visitor
controls) are left out.

A service should trust `X-Real-Ip` only from the ingress, for example by accepting it from private
addresses and falling back to the socket address for anything else.

## How it is wired

- The list goes into Traefik's static configuration as a YAML list, and Traefik fails to start on an
  entry that begins with a colon. Write IPv6 in full (`0:0:0:0:0:0:0:1/128`, not `::1/128`). The
  daemon's ingress plugin normalizes the list this way and refuses an entry that isn't an address or
  CIDR, and a catch-all such as `0.0.0.0/0`.
- Static configuration is read at start, so a change takes effect when the ingress template is run
  again.
- The entrypoint refers to a middleware named `realip`. The daemon defines it in the dynamic config
  it writes (`dynamic.yml`), from the same setting, because a file this template wrote into that
  directory would be hidden by the mount. Without the daemon's plugin, define it yourself:

  ```yaml
  http:
    middlewares:
      realip:
        plugin:
          realip:
            trustedIPs: ["203.0.113.0/24"]
  ```

  The daemon writes it on its next ingress sync, within 30 seconds, so a cluster that sets
  `trusted-ips` for the first time can fail HTTPS requests for up to that long.
- The middleware is a local Traefik plugin (`plugin/realip`). The template embeds its source with
  `<<<`, which the manifest parser expands when the template is loaded, so nothing is downloaded at
  start-up and the template carries its own copy. Each file must be on the MANIFEST's `RESOURCES`
  line; a file that isn't is written to the container as the literal `<<< ...` text. Traefik needs the
  plugin manifest named `.traefik.yml`, but the library is published without hidden files, so the repo
  keeps it as `plugin/realip/traefik-plugin.yml` and the template writes it out as `.traefik.yml`. The plugin
  registration and its files are present on every ingress, set or not. If Traefik can't load a local
  plugin it disables all plugins, the WAF's included.

## Tests

- `go test ./...` in `plugin/realip` covers the plugin.
- `scripts/check-manifest.sh` (no docker): the plugin files are embedded from `plugin/realip` and
  listed in `RESOURCES`, no file is written under the mounted config directory, and the two
  runnables configure the entrypoint, access log and local plugin the same way.
- `scripts/test-realip.sh` runs the template's configuration in a real Traefik (set `TRAEFIK_IMAGE`
  to try another version). The `traefik-waf` variant needs its WAF backend and is not run there.
