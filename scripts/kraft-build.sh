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

app=""
core=""
ena=""
variant=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --app)     app="$2";     shift 2 ;;
    --core)    core="$2";    shift 2 ;;
    --ena)     ena="$2";     shift 2 ;;
    --variant) variant="$2"; shift 2 ;;
    *)         args+=("$1"); shift ;;
  esac
done
[[ -n "$app" ]] || { echo "usage: $0 --app DIR [--core P] [--ena P] [--variant NAME] [kraft args...]" >&2; exit 2; }

core_default='source: \.\./\.\./\.unikraft/unikraft'
ena_default='source: \.\./\.\./\.\./Unikraft-ENA'
cd "$app"

if [[ -n "$core" ]]; then
  grep -qE "^[[:space:]]*${core_default}\$" Kraftfile || {
    echo "$0: $app/Kraftfile has no default core line to override" >&2; exit 1; }
fi
if [[ -n "$ena" ]]; then
  grep -qE "^[[:space:]]*${ena_default}\$" Kraftfile || {
    echo "$0: $app/Kraftfile has no default ENA line to override" >&2; exit 1; }
fi

if [[ -n "$core$ena$variant" ]]; then
  cp Kraftfile .Kraftfile.local
  [[ -n "$core" ]] && sed -i -E "s|^([[:space:]]*)${core_default}\$|\1source: ${core}|" .Kraftfile.local
  [[ -n "$ena"  ]] && sed -i -E "s|^([[:space:]]*)${ena_default}\$|\1source: ${ena}|" .Kraftfile.local
  if [[ -n "$variant" ]]; then
    defconfig="defconfig-${variant}"
    [[ -f "$defconfig" ]] || { echo "$0: $app/$defconfig not found" >&2; exit 1; }
    python3 - "$defconfig" <<'EOF'
import re, sys

want = {}
for line in open(sys.argv[1]):
    m = re.match(r'(CONFIG_\w+)=(\S+)', line)
    if m:
        want[m.group(1)] = m.group(2)
    else:
        m = re.match(r'# (CONFIG_\w+) is not set', line)
        if m:
            want[m.group(1)] = 'n'

lines = open('.Kraftfile.local').read().splitlines()
entry = re.compile(r'^(\s*)(CONFIG_\w+):\s*(.*?)\s*$')
replaced = set()
for i, line in enumerate(lines):
    m = entry.match(line)
    if m and m.group(2) in want:
        lines[i] = f'{m.group(1)}{m.group(2)}: "{want[m.group(2)]}"'
        replaced.add(m.group(2))

missing = {k: v for k, v in want.items() if k not in replaced}
if missing:
    top = next(i for i, l in enumerate(lines) if re.match(r'^unikraft:\s*$', l))
    kconfig = next(i for i in range(top, len(lines)) if re.match(r'^  kconfig:\s*$', lines[i]))
    lines[kconfig + 1:kconfig + 1] = [f'    {k}: "{v}"' for k, v in missing.items()]

open('.Kraftfile.local', 'w').write('\n'.join(lines) + '\n')
EOF
  fi
  kraftfile=".Kraftfile.local"
else
  kraftfile="Kraftfile"
fi

KRAFTKIT_NO_PROMPT=true exec kraft build -K "$kraftfile" --no-update ${args[@]+"${args[@]}"}