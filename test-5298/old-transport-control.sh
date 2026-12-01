#!/usr/bin/env bash
# NEGATIVE CONTROL ONLY: re-creates the FORMER (rejected) transport pattern of Phase 5.29.1 inner.sh: secret values as `env -i NAME=value` arguments
# behind setpriv. The observer and strace must see the values in argv here; if they do not, they are not trustworthy detectors.
set -euo pipefail
: "${MJC_A_PASSWORD:?}" "${MJC_PREVIEW_KEY:?}"
exec setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs env -i "PATH=/usr/bin:/bin" "MJC_A_PASSWORD=$MJC_A_PASSWORD" "MJC_PREVIEW_KEY=$MJC_PREVIEW_KEY" python3 -c 'import time; time.sleep(0.05)'
