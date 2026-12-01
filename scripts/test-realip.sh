#!/usr/bin/env bash
# Runs the ingress configuration from manifest.yaml in a real Traefik and checks what a backend and
# the access log see. Needs docker (or podman as docker), python3 with PyYAML, and network access
# to pull traefik and whoami. Ports 18080, 18081 and 18443 must be free.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
WORK=$(mktemp -d)
trap 'docker rm -f rip-wh rip-tr >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
IMAGE=${TRAEFIK_IMAGE:-traefik:v3.4.3}
fail=0
check() { # description expected actual
  if [ "$2" = "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: expected '$2', got '$3'"; fail=1; fi
}

render() { # runnable trusted-ips access-log(on|off) out-dir
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys, os, yaml
runnable, trusted, accesslog, out = sys.argv[1:5]
m = yaml.safe_load(open("manifest.yaml"))[runnable]
files = m["files"]
middlewares = "realip@file" if trusted else ""
logfile = "/dev/stdout" if accesslog == "on" else "/dev/null"
sub = lambda s: (s.replace('{{ v "trusted-ips" }}', trusted).replace('{{ v "real-ip-middlewares" }}', middlewares)
                  .replace('{{ v "access-log-file" }}', logfile))
static = sub(files["traefik-config"]["contents"])
static = static.replace(':443', ':18443').replace('":80"', '":18080"').replace('/etc/traefik/dynamic', '/dyn')
static = static.replace('insecure: true', 'insecure: false')
os.makedirs(out + "/dyn", exist_ok=True)
open(out + "/traefik.yml", "w").write(static)
open(out + "/dyn/realip.yml", "w").write(sub(files["realip-middleware"]["contents"]))
pdir = out + "/plugins/src/github.com/monk-io/monk-traefik/realip"
os.makedirs(pdir, exist_ok=True)
for key, name in (("realip-plugin", "realip.go"), ("realip-plugin-mod", "go.mod"), ("realip-plugin-manifest", ".traefik.yml")):
    shipped = files[key]["contents"]
    if shipped.rstrip("\n") != open("plugin/realip/" + name).read().rstrip("\n"):
        sys.exit(f"{runnable}: the plugin source in manifest.yaml differs from plugin/realip/{name}; copy it over")
    open(pdir + "/" + name, "w").write(shipped)
open(out + "/dyn/route.yml", "w").write("""http:
  routers:
    r: { rule: "PathPrefix(`/`)", service: s, entryPoints: [websecure] }
  services:
    s: { loadBalancer: { servers: [ { url: "http://127.0.0.1:18081" } ] } }
""")
PY
}

run_case() { # runnable trusted-ips [on]
  local runnable=$1 trusted=$2 accesslog=${3:-off} dir="$WORK/$1-$(printf '%s' "$2${3:-}" | md5sum | cut -c1-8)"
  render "$runnable" "$trusted" "$accesslog" "$dir"
  docker rm -f rip-tr >/dev/null 2>&1 || true
  docker run -d --name rip-tr --network host \
    -v "$dir/dyn:/dyn:Z" -v "$dir/traefik.yml:/etc/traefik/traefik.yml:Z" \
    -v "$dir/plugins:/plugins-local:Z" "$IMAGE" >/dev/null
  sleep 4
  if docker logs rip-tr 2>&1 | grep -q -E 'level=(error|fatal)|"level":"(error|fatal)"'; then
    echo "  FAIL traefik logged errors:"; docker logs rip-tr 2>&1 | grep -E 'error|fatal' | head -5; fail=1
  fi
}

get() { curl -sk "$@" https://127.0.0.1:18443/; }
getp() { local path=$1; shift; curl -sk "$@" "https://127.0.0.1:18443$path"; }
header() { grep -i "^$1:" | head -1 | sed -E 's/^[^:]*: *//' | tr -d '\r'; }

docker rm -f rip-wh >/dev/null 2>&1 || true
docker run -d --name rip-wh --network host traefik/whoami --port 18081 >/dev/null

for runnable in traefik traefik-waf; do
  if [ "$runnable" = traefik-waf ]; then
    # the WAF variant needs the modsecurity plugin and a WAF backend: only check that its config renders
    render traefik-waf "127.0.0.0/8" on "$WORK/waf"
    python3 -c "import yaml,sys; yaml.safe_load(open('$WORK/waf/traefik.yml'))" && echo "$runnable: static config is valid YAML"
    continue
  fi
  echo "$runnable, no trusted proxies (the default)"
  run_case "$runnable" ""
  out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
  check "forged X-Real-Ip is replaced by the peer" "127.0.0.1" "$(echo "$out" | header X-Real-Ip)"
  check "forged X-Forwarded-For is replaced by the peer" "127.0.0.1" "$(echo "$out" | header X-Forwarded-For)"
  check "no access log unless asked for" "0" "$(docker logs rip-tr 2>&1 | grep -c RequestMethod)"

  echo "$runnable, peer not trusted"
  run_case "$runnable" "10.0.0.0/8,2400:cb00::/32"
  out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
  check "forged headers from an untrusted peer are ignored" "127.0.0.1" "$(echo "$out" | header X-Real-Ip)"

  echo "$runnable, peer trusted, access log on"
  run_case "$runnable" "127.0.0.0/8,2400:cb00::/32" on
  out=$(get -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
  check "client comes from the chain the trusted proxy sent" "198.51.100.7" "$(echo "$out" | header X-Real-Ip)"
  out=$(get -H 'X-Forwarded-For: 9.9.9.9, 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8')
  check "a forged leftmost entry does not win" "198.51.100.7" "$(echo "$out" | header X-Real-Ip)"
  out=$(get -H 'X-Real-Ip: 8.8.8.8')
  check "a client-supplied X-Real-Ip never reaches the backend" "" "$(echo "$out" | header X-Real-Ip)"
  get -o /dev/null -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Real-Ip: 8.8.8.8'
  logged=$(docker logs rip-tr 2>&1 | grep RequestMethod | tail -1 | python3 -c 'import sys,json; print(json.loads(sys.stdin.read()).get("request_X-Real-Ip",""))')
  check "the access log records the real client" "198.51.100.7" "$logged"
  getp "/reset?token=SECRET123" -o /dev/null -H 'X-Forwarded-For: 198.51.100.7'
  check "the access log never holds the query string" "0" "$(docker logs rip-tr 2>&1 | grep -c SECRET123)"
done
exit $fail
