#!/usr/bin/env bash
# Drive kraftbuild for a net-stack app directory against a non-default
# Unikraft core checkout and/or a variant defconfig.
#
# The committed Kraftfiles carry the repo-convention defaults
# (core ../../.unikraft/unikraft, the vendored pin; ENA
# ../../../Unikraft-ENA).  The Kraftfile spec v0.7 deliberately
# performs NO environment-variable interpolation (kraftkit's v0.7
# loader asserts this), and `kraft build -c FILE` is LOWER precedence
# than the Kraftfile kconfig map, so overrides are materialized as a
# generated .Kraftfile.local in the app directory; kraft -K replaces
# the Kraftfile while keeping that directory as the workdir.
#
# Usage: scripts/kraft-build.sh --app DIR
#          [--core UNIKRAFT_PATH]   rewrite the unikraft source line
#          [--ena ENA_PATH]         rewrite the ena library source line
#          [--variant NAME]         merge defconfig-NAME (in the app
#                                   dir) into the kconfig map: values
#                                   replace, new symbols insert under
#                                   the unikraft kconfig block
#          [extra kraft build args, e.g. -t qemu/x86_64]
#
# After a --variant build, the app-dir .config.<app>_<target> cache
# holds the variant config: delete it before the next default build
# (kraftkit reuses the cache when its inputs look unchanged).
set -euo pipefail

usage() {
  echo "usage: $0 --app DIR [--core P] [--ena P] [--variant NAME] [kraft args...]" >&2
  exit 2
}

app=""
core=""
ena=""
variant=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)     [[ $# -ge 2 ]] || usage; app="$2";     shift 2 ;;
    --core)    [[ $# -ge 2 ]] || usage; core="$2";    shift 2 ;;
    --ena)     [[ $# -ge 2 ]] || usage; ena="$2";     shift 2 ;;
    --variant) [[ $# -ge 2 ]] || usage; variant="$2"; shift 2 ;;
    *)         args+=("$1"); shift ;;
  esac
done
[[ -n "$app" ]] || usage

cd "$app"

tmp_kraftfile=""
cleanup() {
  [[ -n "$tmp_kraftfile" ]] && rm -f "$tmp_kraftfile"
}
trap cleanup EXIT

if [[ -n "$core$ena$variant" ]]; then
  if [[ -n "$variant" ]]; then
    defconfig="defconfig-${variant}"
    [[ -f "$defconfig" ]] || { echo "$0: $app/$defconfig not found" >&2; exit 1; }
  else
    defconfig=""
  fi
  tmp_kraftfile="$(mktemp "$PWD/.Kraftfile.XXXXXX")"
  python3 - "$tmp_kraftfile" "$core" "$ena" "$defconfig" "$app" <<'EOF'
import json, re, sys

out_path, core, ena, defconfig, app = sys.argv[1:6]
lines = open('Kraftfile').read().splitlines()

def yaml_path(val):
    return val if re.fullmatch(r'[A-Za-z0-9_./+-]+', val) else json.dumps(val)

def rewrite_source(lines, default_val, new_val, label):
    pat = re.compile(r'^(\s*)source:\s*' + re.escape(default_val) + r'\s*$')
    found = False
    for i, line in enumerate(lines):
        m = pat.match(line)
        if m:
            lines[i] = f'{m.group(1)}source: {yaml_path(new_val)}'
            found = True
    if not found:
        sys.stderr.write(f'{app}/Kraftfile has no default {label} line to override\n')
        sys.exit(1)

if core:
    rewrite_source(lines, '../../.unikraft/unikraft', core, 'core')
if ena:
    rewrite_source(lines, '../../../Unikraft-ENA', ena, 'ENA')

if defconfig:
    want = {}
    for raw in open(defconfig):
        line = raw.rstrip('\r\n')
        m = re.match(r'^(CONFIG_\w+)=(.*)$', line)
        if m:
            val = m.group(2)
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            want[m.group(1)] = val
        else:
            m = re.match(r'^# (CONFIG_\w+) is not set\s*$', line)
            if m:
                want[m.group(1)] = 'n'

    entry = re.compile(r'^(\s*)(CONFIG_\w+):\s*(.*?)\s*$')
    replaced = set()
    for i, line in enumerate(lines):
        m = entry.match(line)
        if m and m.group(2) in want:
            lines[i] = f'{m.group(1)}{m.group(2)}: {json.dumps(want[m.group(2)])}'
            replaced.add(m.group(2))

    missing = {k: v for k, v in want.items() if k not in replaced}
    if missing:
        top = next(i for i, l in enumerate(lines) if re.match(r'^unikraft:\s*$', l))
        kconfig = next(i for i in range(top, len(lines)) if re.match(r'^  kconfig:\s*$', lines[i]))
        lines[kconfig + 1:kconfig + 1] = [f'    {k}: {json.dumps(v)}' for k, v in missing.items()]

with open(out_path, 'w') as fh:
    fh.write('\n'.join(lines) + '\n')
EOF
  kraftfile="$tmp_kraftfile"
else
  kraftfile="Kraftfile"
fi

KRAFTKIT_NO_PROMPT=true kraft build -K "$kraftfile" --no-update ${args[@]+"${args[@]}"}