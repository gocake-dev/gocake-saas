#!/usr/bin/env bash
set -euo pipefail

check_plugin_deps() {
  local module_path="$1"
  awk -F'|' -v mod="$module_path" '
    {
      pkg = $1
      prefix = mod "/plugins/"
      if (index(pkg, prefix) != 1) {
        next
      }
      rel = substr(pkg, length(prefix) + 1)
      split(rel, pparts, "/")
      owner = pparts[1]
      if (owner == "") {
        next
      }

      # Check all direct and transitive non-test package dependencies (.Deps).
      nd = split($2, deps, " ")
      for (i = 1; i <= nd; i++) {
        dep = deps[i]
        if (dep == "") {
          continue
        }
        if (dep == mod "/internal" || index(dep, mod "/internal/") == 1) {
          printf "forbidden internal import in %s: depends on %s\n", pkg, dep
        }
        if (index(dep, prefix) == 1) {
          trel = substr(dep, length(prefix) + 1)
          split(trel, tparts, "/")
          if (tparts[1] != "" && tparts[1] != owner) {
            printf "forbidden cross-plugin dependency: %s depends on %s\n", pkg, dep
          }
        }
      }

      # Check direct test imports (.TestImports and .XTestImports).
      nt = split($3, timps, " ")
      for (i = 1; i <= nt; i++) {
        imp = timps[i]
        if (imp == "") {
          continue
        }
        if (index(imp, prefix) == 1) {
          trel = substr(imp, length(prefix) + 1)
          split(trel, tparts, "/")
          if (tparts[1] != "" && tparts[1] != owner) {
            printf "forbidden cross-plugin test import: %s test imports %s\n", pkg, imp
          }
        }
      }
    }
  '
}

check_non_admin_scaffolds() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "check-boundaries: python3 not found for scaffold scope check" >&2
    exit 1
  fi
  python3 -c '
import json, sys
report = json.load(sys.stdin)
errors = []
for ctrl in report.get("controllers") or []:
    sc = ctrl.get("scaffold")
    if not sc:
        continue
    name = ctrl.get("name")
    if sc.get("allowPublicWrites"):
        errors.append(
            f"scaffold controller {name!r} enables allowPublicWrites (forbidden in gocake-saas)"
        )
    missing_opts = sc.get("missingAssociationOptions") or []
    if missing_opts:
        errors.append(
            f"scaffold controller {name!r} writes associations without AssociationOptions: {missing_opts}"
        )
    has_assoc_opts = bool(sc.get("hasAssociationOptions"))
    for assoc in sc.get("associations") or []:
        if assoc.get("writable") and not has_assoc_opts:
            alias = assoc.get("alias")
            errors.append(
                f"scaffold controller {name!r} marks association {alias!r} writable without AssociationOptions"
            )
    prefix = (ctrl.get("prefix") or "").strip().lower()
    if prefix == "admin" or prefix.startswith("admin/"):
        continue
    has_scope = bool(sc.get("hasScopeQuery"))
    has_auth = bool(sc.get("hasAuthorize"))
    if not has_scope or not has_auth:
        errors.append(
            f"unscoped non-admin scaffold controller {name!r}: "
            f"hasScopeQuery={has_scope}, hasAuthorize={has_auth}"
        )
    writes = sc.get("writes") or []
    writable_actions = sc.get("writableActions") or []
    if (writes or writable_actions) and not sc.get("hasBeforeMarshal"):
        errors.append(
            f"writable non-admin scaffold controller {name!r} is missing BeforeMarshal tenant stamping"
        )
if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)
'
}

if [ "${1:-}" = "--check-deps" ]; then
  if [ -z "${2:-}" ]; then
    echo "usage: $0 --check-deps <module_path>" >&2
    exit 2
  fi
  violations="$(check_plugin_deps "$2")"
  if [ -n "$violations" ]; then
    echo "$violations" >&2
    exit 1
  fi
  exit 0
fi

if [ "${1:-}" = "--check-scaffolds" ]; then
  check_non_admin_scaffolds
  exit 0
fi

repo_root="${GOCAKE_BOUNDARIES_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$repo_root"

# 1. Verify vendored JavaScript checksums and ensure every webroot/**/*.js file is listed.
if [ ! -f webroot/js/SHA256SUMS ]; then
  echo "check-boundaries: missing webroot/js/SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c webroot/js/SHA256SUMS
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 -c webroot/js/SHA256SUMS
else
  echo "check-boundaries: neither sha256sum nor shasum found" >&2
  exit 1
fi

unlisted_js="$(
  awk '
    NR == FNR {
      if ($0 !~ /^[[:space:]]*$/ && $0 !~ /^[[:space:]]*#/) {
        path = $2
        sub(/^\*/, "", path)
        sub(/^\.\//, "", path)
        listed[path] = 1
      }
      next
    }
    {
      file = $0
      sub(/^\.\//, "", file)
      if (!(file in listed)) {
        printf "unlisted vendored JS file (missing from webroot/js/SHA256SUMS): %s\n", file
      }
    }
  ' webroot/js/SHA256SUMS <(find webroot -type f -name '*.js' | sort)
)"
if [ -n "$unlisted_js" ]; then
  echo "$unlisted_js" >&2
  exit 1
fi

# 2. Enforce zero cross-plugin Go imports (direct, transitive, and tests) and
#    forbid any plugins/* non-test package from importing internal/...
if [ -d plugins ] && find plugins -name '*.go' -print -quit | grep -q .; then
  module_path="$(go list -m -f '{{.Path}}')"
  violations="$(
    go list -f '{{.ImportPath}}|{{join .Deps " "}}|{{join .TestImports " "}} {{join .XTestImports " "}}' ./plugins/... |
      check_plugin_deps "$module_path"
  )"
  if [ -n "$violations" ]; then
    echo "$violations" >&2
    exit 1
  fi
  echo "plugins boundary check: OK"
else
  echo "plugins boundary check: no ./plugins packages yet; OK"
fi

# 3. Verify every non-admin scaffold controller reported by `cake inspect --json`
#    configures tenant-isolation hooks (hasScopeQuery == true && hasAuthorize == true).
if [ -d cmd/cake ] && [ -f go.mod ]; then
  tmp_inspect_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_inspect_dir"' EXIT
  DATABASE_URL="sqlite:///$tmp_inspect_dir/inspect.sqlite" go run ./cmd/cake inspect --json |
    check_non_admin_scaffolds
  echo "scaffold scope check: OK"
fi
