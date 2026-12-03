#!/usr/bin/env bash
# Checks on manifest.yaml that need neither docker nor network access. Needs python3 with PyYAML.
#
#  - (the plugin manifest is traefik-plugin.yml in the repo, written as .traefik.yml: hidden files are dropped when the library is published)
#  - the plugin source is embedded from plugin/realip with `<<<`, which the manifest parser expands
#    only for files the MANIFEST lists on a RESOURCES line; without that line the placeholder would
#    be written into the container as text;
#  - the embedded plugin files contain no `{{`: the daemon renders every file's contents as a Go
#    template, so one would be read as an action and fail or change the plugin;
#  - no file of the template is written under /etc/traefik/dynamic: the daemon mounts its ingress
#    config directory there, and the mount hides anything copied into it;
#  - the two runnables configure the entrypoint, the access log and the local plugin identically,
#    so what the integration script runs for `traefik` also holds for `traefik-waf`.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import re, sys, yaml

m = yaml.safe_load(open("manifest.yaml"))
errors = []
resources = set()
for line in open("MANIFEST"):
    parts = line.split()
    if parts and parts[0] == "RESOURCES":
        resources.update(parts[1:])

for runnable in ("traefik", "traefik-waf"):
    files = m[runnable]["files"]
    for key, name in (("realip-plugin", "realip.go"), ("realip-plugin-mod", "go.mod"), ("realip-plugin-manifest", "traefik-plugin.yml")):
        want = "<<< plugin/realip/" + name
        if files[key]["contents"] != want:
            errors.append(f"{runnable}: {key} contents should be `{want}`")
        if "{{" in open("plugin/realip/" + name).read():
            errors.append(f"plugin/realip/{name} contains `{{{{`, which the daemon would render as a template action")
        if "plugin/realip/" + name not in resources:
            errors.append(f"MANIFEST has no RESOURCES entry for plugin/realip/{name}")
    for key, f in files.items():
        if f["path"].startswith("/etc/traefik/dynamic/"):
            errors.append(f"{runnable}: file {key} is written under /etc/traefik/dynamic, which is a mount the file would not survive")


def static(runnable, access_log=True):
    text = m[runnable]["files"]["traefik-config"]["contents"]
    text = text.replace('{{ v "trusted-ips" }}', "10.0.0.0/8").replace('{{ v "real-ip-middlewares" }}', "realip@file")
    # {{- if v "access-log" }} ... {{- end }}: keep or drop the block the way text/template trims it
    cond = re.compile(r'\n[ ]*\{\{- if v "access-log" \}\}(.*?)\n[ ]*\{\{- end \}\}', re.S)
    text = cond.sub(lambda mt: mt.group(1) if access_log else "", text)
    if "{{" in text:
        errors.append(f"{runnable}: traefik-config still has a template action this check does not render")
    return yaml.safe_load(text)


plain, waf = static("traefik"), static("traefik-waf")
for section in ("entryPoints", "accessLog"):
    if plain[section] != waf[section]:
        errors.append(f"{section} differs between traefik and traefik-waf")
for runnable in ("traefik", "traefik-waf"):
    if "accessLog" in static(runnable, access_log=False):
        errors.append(f"{runnable}: accessLog is configured while access-log is empty")
if plain["experimental"]["localPlugins"] != waf["experimental"]["localPlugins"]:
    errors.append("localPlugins differs between traefik and traefik-waf")

if errors:
    print("\n".join("FAIL " + e for e in errors))
    sys.exit(1)
print("ok   manifest checks")
PY
