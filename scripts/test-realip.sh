#!/usr/bin/env bash
# Runs the ingress configuration from manifest.yaml in a real Traefik and checks what a backend and
# the access log see. Needs docker (or podman as docker), python3 with PyYAML, and network access
# to pull traefik and whoami. Ports 18080, 18081 and 18443 must be free.
#
# The daemon defines the realip middleware in its dynamic config (dynamic.yml), so the script
# writes the same thing next to the route it serves.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'docker rm -f rip-wh rip-tr >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
IMAGE=${TRAEFIK_IMAGE:-traefik:v3.4.3}
fail=0
check() { # description expected actual
  if [ "$2" = "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: expected '$2', got '$3'"; fail=1; fi
}

./scripts/check-manifest.sh || fail=1

render() { # runnable trusted-ips access-log(on|off) out-dir
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys, os, yaml
runnable, trusted, accesslog, out = sys.argv[1:5]
files = yaml.safe_load(open("manifest.yaml"))[runnable]["files"]
middlewares = "realip@file" if trusted else ""
import re
cond = re.compile(r'\n[ ]*\{\{- if v "access-log" \}\}(.*?)\n[ ]*\{\{- end \}\}', re.S)  # as text/template trims it
sub = lambda s: (s.replace('{{ v "trusted-ips" }}', trusted).replace('{{ v "real-ip-middlewares" }}', middlewares))
static = sub(cond.sub(lambda mt: mt.group(1) if accesslog == "on" else "", files["traefik-config"]["contents"]))
static = static.replace(':443', ':18443').replace('":80"', '":18080"').replace('/etc/traefik/dynamic', '/dyn')
os.makedirs(out + "/dyn", exist_ok=True)
open(out + "/traefik.yml", "w").write(static)
pdir = out + "/plugins/src/github.com/monk-io/monk-traefik/realip"
os.makedirs(pdir, exist_ok=True)
for key, name in (("realip-plugin", "realip.go"), ("realip-plugin-mod", "go.mod"), ("realip-plugin-manifest", ".traefik.yml")):
    contents = files[key]["contents"]
    if contents.startswith("<<< "):  # what the manifest parser does for a RESOURCES file
        contents = open(contents[4:].strip()).read()
    open(pdir + "/" + name, "w").write(contents)
dynamic = {"http": {
    "routers": {"r": {"rule": "PathPrefix(`/`)", "service": "s", "entryPoints": ["websecure"]}},
    "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:18081"}]}}},
}}
if trusted:
    dynamic["http"]["middlewares"] = {"realip": {"plugin": {"realip": {"trustedIPs": trusted.split(",")}}}}
yaml.safe_dump(dynamic, open(out + "/dyn/dynamic.yml", "w"))
PY
}

run_case() { # runnable trusted-ips [on]
  local runnable=$1 trusted=$2 accesslog=${3:-off} dir="$WORK/$1-$(printf '%s' "$2${3:-}" | md5sum | cut -c1-8)"
  render "$runnable" "$trusted" "$accesslog" "$dir"
  docker rm -f rip-tr >/dev/null 2>&1 || true
  docker run -d --name rip-tr --network host \
    -v "$dir/dyn:/dyn:Z" -v "$dir/traefik.yml:/etc/traefik/traefik.yml:Z" \
    -v "$dir/plugins:/plugins-local:Z" "$IMAGE" >/dev/null
  # wait for the entrypoint instead of sleeping, then fail on anything Traefik logs as an error
  for _ in $(seq 40); do
    [ "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:18443/ 2>/dev/null)" = 200 ] && break
    sleep 0.5
  done
  if docker logs rip-tr 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -q -E ' (ERR|FTL) |level=(error|fatal)|"level":"(error|fatal)"'; then
    echo "  FAIL traefik logged errors:"; docker logs rip-tr 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E ' (ERR|FTL) ' | head -5; fail=1
  fi
}

get() { curl -sk "$@" https://127.0.0.1:18443/; }
getp() { local path=$1; shift; curl -sk "$@" "https://127.0.0.1:18443$path"; }
# The access log line is written after the response completes, so wait for the one that carries
# a unique client address instead of reading the log right away.
log_line_for() { # needle
  for _ in $(seq 40); do
    if docker logs rip-tr 2>&1 | grep -q -F "$1"; then docker logs rip-tr 2>&1 | grep -F "$1" | tail -1; return 0; fi
    sleep 0.25
  done
  return 1
}
header() { grep -i "^$1:" | head -1 | sed -E 's/^[^:]*: *//' | tr -d '\r'; }

docker rm -f rip-wh >/dev/null 2>&1 || true
docker run -d --name rip-wh --network host traefik/whoami --port 18081 >/dev/null

# The traefik-waf variant needs the modsecurity plugin and a WAF backend, so it is not run here;
# check-manifest.sh checks that its entrypoint, access log and local plugin match this one's.
runnable=traefik

echo "no trusted proxies (the default)"
run_case "$runnable" ""
out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
check "forged X-Real-Ip is replaced by the peer" "127.0.0.1" "$(echo "$out" | header X-Real-Ip)"
check "forged X-Forwarded-For is replaced by the peer" "127.0.0.1" "$(echo "$out" | header X-Forwarded-For)"
check "no access log unless asked for" "0" "$(docker logs rip-tr 2>&1 | grep -c RequestMethod)"

echo "peer not trusted"
run_case "$runnable" "10.0.0.0/8,2400:cb00:0:0:0:0:0:0/32"
out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
check "forged headers from an untrusted peer are ignored" "127.0.0.1" "$(echo "$out" | header X-Real-Ip)"

echo "peer trusted (IPv4 range, IPv6 loopback, a host CIDR), access log on"
run_case "$runnable" "127.0.0.0/8,0:0:0:0:0:0:0:1/128,2400:cb00:0:0:0:0:0:0/32,10.1.2.3/32" on
out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
check "client comes from the chain the trusted proxy sent" "198.51.100.7" "$(echo "$out" | header X-Real-Ip)"
out=$(get -H 'X-Forwarded-For: 9.9.9.9, 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
check "a forged leftmost entry does not win" "198.51.100.7" "$(echo "$out" | header X-Real-Ip)"
out=$(get -H 'X-Forwarded-For: 2001:db8::7' -H 'X-Real-Ip: 8.8.8.8')
check "an IPv6 client is resolved" "2001:db8::7" "$(echo "$out" | header X-Real-Ip)"
out=$(get -H 'X-Real-Ip: 8.8.8.8')
check "a client-supplied X-Real-Ip never reaches the backend" "" "$(echo "$out" | header X-Real-Ip)"
get -o /dev/null -H 'X-Forwarded-For: 198.51.100.77' -H 'X-Real-Ip: 8.8.8.8'
logline=$(log_line_for '"request_X-Real-Ip":"198.51.100.77"' || true)
check "the access log records the real client" "198.51.100.77" "$(echo "$logline" | python3 -c 'import sys,json; t=sys.stdin.read(); print(json.loads(t).get("request_X-Real-Ip","") if t.strip() else "no log line")')"
check "the access log has no ClientHost, which a visitor controls" "" "$(echo "$logline" | python3 -c 'import sys,json; t=sys.stdin.read(); print(json.loads(t).get("ClientHost","") if t.strip() else "no log line")')"
getp "/reset?token=SECRET123" -o /dev/null -H 'X-Forwarded-For: 198.51.100.88'
log_line_for '"request_X-Real-Ip":"198.51.100.88"' >/dev/null || { echo "  FAIL the request was never logged"; fail=1; }
check "the access log never holds the query string" "0" "$(docker logs rip-tr 2>&1 | grep -c SECRET123)"
exit $fail
