#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# 1. Verify vendored JavaScript checksums.
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c webroot/js/SHA256SUMS
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 -c webroot/js/SHA256SUMS
else
  echo "check-boundaries: neither sha256sum nor shasum found" >&2
  exit 1
fi

# 2. Enforce zero cross-plugin Go imports under ./plugins/.
if [ -d plugins ] && find plugins -name '*.go' -print -quit | grep -q .; then
  module_path="$(go list -m -f '{{.Path}}')"
  violations="$(
    go list -f '{{.ImportPath}} -> {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./plugins/... |
      awk -v mod="$module_path" '
        {
          pkg = $1
          sub("^" mod "/plugins/", "", pkg)
          split(pkg, pparts, "/")
          owner = pparts[1]
          for (i = 3; i <= NF; i++) {
            imp = $i
            if (index(imp, mod "/plugins/") == 1) {
              target = imp
              sub("^" mod "/plugins/", "", target)
              split(target, tparts, "/")
              if (tparts[1] != owner) {
                printf "forbidden cross-plugin import: %s imports %s\n", $1, imp
              }
            }
          }
        }
      '
  )"
  if [ -n "$violations" ]; then
    echo "$violations" >&2
    exit 1
  fi
  echo "plugins boundary check: OK"
else
  echo "plugins boundary check: no ./plugins packages yet; OK"
fi
