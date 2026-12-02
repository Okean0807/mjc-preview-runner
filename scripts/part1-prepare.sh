#!/usr/bin/env bash
# Common, SECRET-FREE steps of the mjc-preview-part1 workflow. Called by both jobs (checks, run) from the checkout directory.
# usage: bash scripts/part1-prepare.sh <verify|h1|install|tests|canary>
# Environment (set by the workflow, never secrets): RUNNER_TEMP, RUNNER_ZIP_NAME, RUNNER_ZIP_SHA256, TOOLS_ZIP_SHA256, LOCK_SHA256, APP_COMMIT
set -euo pipefail
cmd="${1:?subcommand}"
SRC="${RUNNER_TEMP:?}/src"
IN="${RUNNER_TEMP}/in"
case "$cmd" in
  verify)  # pinned inputs: the zips are checked against hashes written in the workflow, then their inner SHA256SUMS and the lockfile hash
    cd "$SRC"
    echo "${RUNNER_ZIP_SHA256}  ${RUNNER_ZIP_NAME}" | sha256sum -c -
    echo "${TOOLS_ZIP_SHA256}  mjc-5291-tools.zip" | sha256sum -c -
    mkdir -p "$IN/pkg" "$IN/tools-x"
    unzip -q "${RUNNER_ZIP_NAME}" -d "$IN/pkg"
    unzip -q mjc-5291-tools.zip -d "$IN/tools-x"
    (cd "$IN/pkg" && sha256sum -c SHA256SUMS)
    (cd "$IN/tools-x/tools" && sha256sum -c SHA256SUMS)
    echo "${LOCK_SHA256}  $IN/pkg/runner/package-lock.json" | sha256sum -c -
    ;;
  h1)  # T-18 / H1: the harness copy of cloud-cas.ts must equal the app file at APP_COMMIT (runs before any dependency install and before any secret)
    cd "$SRC"
    node scripts/verify-app-cas.mjs --commit "${APP_COMMIT:?}" --copy "$IN/pkg/runner/src/lib/minijob/cloud-cas.ts"
    ;;
  install)  # dependencies from the lockfile, scripts disabled; typecheck and unit tests; root-owned read-only copies under /opt/mjc
    cp -a "$IN/pkg/runner" "${RUNNER_TEMP}/runner"
    cd "${RUNNER_TEMP}/runner"
    npm ci --ignore-scripts --no-audit --no-fund
    npm run typecheck
    npm run test:unit
    sudo install -d -m 0755 /opt/mjc
    sudo rm -rf /opt/mjc/runner /opt/mjc/tools
    sudo cp -a "${RUNNER_TEMP}/runner" /opt/mjc/runner
    sudo cp -a "$IN/tools-x/tools" /opt/mjc/tools
    sudo chown -R root:root /opt/mjc
    sudo chmod -R go-w /opt/mjc
    sudo chmod 0755 /opt/mjc/tools/sandbox-run.sh /opt/mjc/tools/inner.sh /opt/mjc/tools/make-certs.sh
    ;;
  tests)  # scanner, gateway policy and the H1 script (offline)
    node --test /opt/mjc/tools/leak-scan.test.mjs /opt/mjc/tools/policy.test.mjs
    (cd "$SRC" && node --test scripts/verify-app-cas.test.mjs)
    ;;
  canary)  # isolation must hold BEFORE any secret is used; the negative control must FAIL (proves the canary can detect a missing sandbox)
    MJC_NODE_BIN="$(command -v node)"
    export MJC_RUNNER_DIR=/opt/mjc/runner MJC_NODE_BIN
    sudo --preserve-env=MJC_RUNNER_DIR,MJC_NODE_BIN /opt/mjc/tools/sandbox-run.sh canary | tee "${RUNNER_TEMP}/canary.json"
    # shellcheck disable=SC2024
    if sudo --preserve-env=MJC_RUNNER_DIR,MJC_NODE_BIN /opt/mjc/tools/sandbox-run.sh control > "${RUNNER_TEMP}/canary-control.json" 2>&1; then
      echo "negative control unexpectedly PASSED - canary is not trustworthy"; exit 1
    fi
    echo "negative control failed as required"
    sudo rm -rf /run/mjc
    ;;
  *) echo "unknown subcommand" >&2; exit 64 ;;
esac
