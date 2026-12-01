#!/usr/bin/env bash
# Checks on manifest.yaml that need neither docker nor network access. Needs python3 with PyYAML.
#
#  - the plugin source shipped in each runnable is identical to plugin/realip (there is one copy
#    in the manifest per runnable, so they can drift);
#  - no file of the template is written under /etc/traefik/dynamic: the daemon mounts its ingress
#    config directory there, and the mount hides anything copied into it;
#  - the two runnables configure the entrypoint, the access log and the local plugin identically,
#    so what the integration script runs for `traefik` also holds for `traefik-waf`.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import sys, yaml

m = yaml.safe_load(open("manifest.yaml"))
errors = []

for runnable in ("traefik", "traefik-waf"):
    files = m[runnable]["files"]
    for key, name in (("realip-plugin", "realip.go"), ("realip-plugin-mod", "go.mod"), ("realip-plugin-manifest", ".traefik.yml")):
        shipped = files[key]["contents"].rstrip("\n")
        if shipped != open("plugin/realip/" + name).read().rstrip("\n"):
            errors.append(f"{runnable}: {key} differs from plugin/realip/{name}; copy it over")
    for key, f in files.items():
        if f["path"].startswith("/etc/traefik/dynamic/"):
            errors.append(f"{runnable}: file {key} is written under /etc/traefik/dynamic, which is a mount the file would not survive")


def static(runnable):
    text = m[runnable]["files"]["traefik-config"]["contents"]
    text = text.replace('{{ v "trusted-ips" }}', "10.0.0.0/8").replace('{{ v "real-ip-middlewares" }}', "realip@file")
    text = text.replace('{{ v "access-log-file" }}', "/dev/stdout")
    return yaml.safe_load(text)


plain, waf = static("traefik"), static("traefik-waf")
for section in ("entryPoints", "accessLog"):
    if plain[section] != waf[section]:
        errors.append(f"{section} differs between traefik and traefik-waf")
if plain["experimental"]["localPlugins"] != waf["experimental"]["localPlugins"]:
    errors.append("localPlugins differs between traefik and traefik-waf")

if errors:
    print("\n".join("FAIL " + e for e in errors))
    sys.exit(1)
print("ok   manifest checks")
PY
