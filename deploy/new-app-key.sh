#!/usr/bin/env sh
# Create one gateway key for one app from the register:
#   toolairlock govern keyspec --app support-desk > key.json
#   GATEWAY=http://localhost:4000 ./new-app-key.sh key.json
set -eu
spec="${1:?usage: new-app-key.sh key.json}"
: "${LITELLM_MASTER_KEY:?export LITELLM_MASTER_KEY first}"
curl -sS -X POST "${GATEWAY:-http://localhost:4000}/key/generate" \
  -H "Authorization: Bearer ${LITELLM_MASTER_KEY}" \
  -H "Content-Type: application/json" \
  --data @"${spec}"
echo
