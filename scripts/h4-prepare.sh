#!/usr/bin/env bash
# SECRET-FREE steps of the mjc-preview-h4 workflow (T-29). Called by both jobs from the checkout directory.
# usage: bash scripts/h4-prepare.sh <bun|resolve|tools|build|tests|dryrun|canary|control>
# Environment (never secrets): RUNNER_TEMP, BUN_VERSION, BUN_ZIP_SHA256, APP_COMMITS (space separated full SHAs), EXPECT_SHA256 (optional, secrets job only), GITHUB_ENV
set -euo pipefail
cmd="${1:?subcommand}"
SRC="${RUNNER_TEMP:?}/src"
IN="${RUNNER_TEMP}/in"
OUTB="${RUNNER_TEMP}/h4-bundles"
case "$cmd" in
  bun)  # pinned Bun release from github.com (hash written in the workflow, compared with the published SHASUMS256 when pinned)
    mkdir -p "$RUNNER_TEMP/bun" && cd "$RUNNER_TEMP/bun"
    curl -fsSL -o bun.zip "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION:?}/bun-linux-x64.zip"
    echo "${BUN_ZIP_SHA256:?}  bun.zip" | sha256sum -c -
    unzip -q bun.zip
    sudo install -m 0755 bun-linux-x64/bun /usr/local/bin/bun
    bun --version | grep -qx "${BUN_VERSION}"
    ;;
  resolve)  # the Preview host is read from the pinned Part 1 workflow (single source of truth); it is NOT echoed and NOT copied into any new file
    HOST="$(awk '/^  PREVIEW_HOST:/ {print $2}' "$SRC/.github/workflows/mjc-preview-part1.yml")"
    [[ "$HOST" =~ ^[a-z0-9]{20}\.supabase\.co$ ]] || { echo "resolve: host in the Part 1 workflow does not have the expected shape"; exit 1; }
    echo "MJC_PREVIEW_HOST=${HOST}" >> "$GITHUB_ENV"
    echo "preview host resolved from the pinned Part 1 workflow (not printed)"
    ;;
  tools)  # pinned tools (hash-verified by part1-prepare.sh verify) + the reviewed H4 overlay from this repository; the H4 runner copy is root-owned and read-only
    sudo install -d -m 0755 /opt/mjc
    sudo rm -rf /opt/mjc/tools /opt/mjc/h4
    sudo cp -a "$IN/tools-x/tools" /opt/mjc/tools
    for f in policy-h4.mjs gateway-h4.mjs sandbox-run-h4.sh inner-h4.sh canary-h4.mjs policy-h4.test.mjs gateway-h4.test.mjs; do sudo install -m 0644 "$SRC/h4/tools/$f" "/opt/mjc/tools/$f"; done
    sudo install -d -m 0755 /opt/mjc/h4
    for f in browser-stub.mjs h4-run.mjs h4-dryrun.mjs fake-supabase.mjs; do sudo install -m 0644 "$SRC/h4/runner/$f" "/opt/mjc/h4/$f"; done
    sudo chown -R root:root /opt/mjc
    sudo chmod -R go-w /opt/mjc
    sudo chmod 0755 /opt/mjc/tools/sandbox-run.sh /opt/mjc/tools/inner.sh /opt/mjc/tools/make-certs.sh /opt/mjc/tools/sandbox-run-h4.sh /opt/mjc/tools/inner-h4.sh
    ;;
  build)  # one bundle per commit; the LAST commit of APP_COMMITS is also installed as the sandbox bundle. EXPECT_SHA256 (secrets job) must match.
    mkdir -p "$OUTB"
    for c in ${APP_COMMITS:?}; do
      if [ -n "${EXPECT_SHA256:-}" ]; then
        node "$SRC/scripts/h4-build.mjs" --commit "$c" --out "$OUTB/$c" --entry "$SRC/h4/app-entry.ts" --expect-sha256 "$EXPECT_SHA256"
      else
        node "$SRC/scripts/h4-build.mjs" --commit "$c" --out "$OUTB/$c" --entry "$SRC/h4/app-entry.ts" | tee "$OUTB/$c.log"
        echo "BUNDLE_SHA256_$(echo "$c" | cut -c1-7)=$(grep -o '^::bundle_sha256=.*' "$OUTB/$c.log" | cut -d= -f2)" >> "${GITHUB_ENV:?}"
      fi
    done
    last="$(echo ${APP_COMMITS} | tr ' ' '\n' | tail -1)"
    sudo install -m 0644 "$OUTB/$last/cloud.bundle.mjs" /opt/mjc/h4/cloud.bundle.mjs
    sudo install -m 0644 "$OUTB/$last/manifest.json" /opt/mjc/h4/manifest.json
    ;;
  tests)  # offline: pinned scanner/policy tests, H4 policy + gateway tests, build/stub/H1 tests
    node --test /opt/mjc/tools/leak-scan.test.mjs /opt/mjc/tools/policy.test.mjs /opt/mjc/tools/policy-h4.test.mjs /opt/mjc/tools/gateway-h4.test.mjs
    (cd "$SRC" && node --test scripts/verify-app-cas.test.mjs scripts/h4-build.test.mjs h4/runner/browser-stub.test.mjs)
    ;;
  dryrun)  # scenario plumbing against the in-process fake (no network, no secrets): the commit must behave as its capabilities predict
    rc=0
    for c in ${APP_COMMITS:?}; do
      echo "== dry run on $c"
      set +e; node /opt/mjc/h4/h4-dryrun.mjs "$OUTB/$c/cloud.bundle.mjs" > "$OUTB/$c.dryrun.txt" 2>&1; r=$?; set -e
      grep -E '^(PASS|FAIL|SKIP) |^\{' "$OUTB/$c.dryrun.txt" || true
      has="$(node -e 'const m=JSON.parse(require("fs").readFileSync(process.argv[1]));console.log(m.capabilities.settlePendingWrite&&m.capabilities.accountGone?"full":"partial")' "$OUTB/$c/manifest.json")"
      if [ "$has" = full ] && [ "$r" -ne 0 ]; then echo "UNEXPECTED: full-capability commit failed the dry run"; rc=1; fi
      if [ "$has" = partial ] && [ "$r" -eq 0 ]; then echo "NOTE: commit without T-28/T-20 passed the dry run - the capability probe and the scenarios disagree"; rc=1; fi
      if [ "$has" = partial ]; then echo "negative check: H4-3/H4-4 FAIL on this commit as predicted statically (dry run only; no run with secrets)"; fi
    done
    exit "$rc"
    ;;
  canary)  # isolation of the H4 sandbox variant must hold BEFORE any secret is used; the negative control must FAIL
    MJC_NODE_BIN="$(command -v node)"
    export MJC_RUNNER_DIR=/opt/mjc/h4 MJC_NODE_BIN
    sudo --preserve-env=MJC_RUNNER_DIR,MJC_NODE_BIN,MJC_PREVIEW_HOST /opt/mjc/tools/sandbox-run-h4.sh canary | tee "${RUNNER_TEMP}/canary-h4.json"
    # shellcheck disable=SC2024
    if sudo --preserve-env=MJC_RUNNER_DIR,MJC_NODE_BIN,MJC_PREVIEW_HOST /opt/mjc/tools/sandbox-run-h4.sh control > "${RUNNER_TEMP}/canary-h4-control.json" 2>&1; then
      echo "negative control unexpectedly PASSED - canary is not trustworthy"; exit 1
    fi
    echo "negative control failed as required"
    sudo rm -rf /run/mjc
    ;;
  *) echo "unknown subcommand" >&2; exit 64 ;;
esac
