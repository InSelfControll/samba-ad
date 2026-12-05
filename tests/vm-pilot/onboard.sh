#!/bin/bash
# Onboard a Linux VM through the pilot web app's SSH onboarding flow (key
# auth: adctl's key must already be in root's authorized_keys on the VM).
#   onboard.sh NAME ADDRESS [GROUP]      -> prints the join job output; exit = job status
set -uo pipefail
cd "$(dirname "$0")"
NAME=$1 ADDR=$2 GROUP=${3:-production}
# shellcheck source=/dev/null
. ./pilotapi.sh
plogin >/dev/null
papi POST /api/v1/onboard "{\"name\":\"$NAME\",\"address\":\"$ADDR\",\"port\":22,\"user\":\"root\",\"auth\":\"key\",\"groups\":[\"$GROUP\"]}" > tmp/onb.out
ID=$(python3 -c 'import json,sys; t=open(sys.argv[1]).read(); print(json.loads(t[:t.rfind("[")])["id"])' tmp/onb.out 2>/dev/null)
[[ -n $ID ]] || { echo "onboard start failed: $(cat tmp/onb.out)"; exit 1; }
echo "onboarding $ID: $(python3 -c 'import json,sys; t=open(sys.argv[1]).read(); d=json.loads(t[:t.rfind("[")]); print(d["state"], d.get("os") or "", [c["name"]+":"+("ok" if c["ok"] else "FAIL "+c["detail"]) for c in d.get("preflight",[])], d.get("remote_hostname",""), d.get("python3"))' tmp/onb.out)"
papi POST "/api/v1/onboard/$ID/confirm" > tmp/onb2.out; echo "confirm: $(python3 -c 'import json,sys; t=open(sys.argv[1]).read(); d=json.loads(t[:t.rfind("[")]); print(d["state"], d.get("error") or "", [c["name"]+":"+("ok" if c["ok"] else "FAIL "+c["detail"]) for c in d.get("preflight",[])], d.get("remote_hostname",""), d.get("python3"))' tmp/onb2.out)"
papi POST "/api/v1/onboard/$ID/join" > tmp/onb3.out
JOB=$(python3 -c 'import json,sys; t=open(sys.argv[1]).read(); d=json.loads(t[:t.rfind("[")]); print((d.get("job") or {}).get("id") or d.get("job_id") or "")' tmp/onb3.out 2>/dev/null)
[[ -n $JOB ]] || { echo "join start failed: $(cat tmp/onb3.out)"; exit 1; }
echo "join job $JOB"
st=$(pjob_wait "$JOB"); pjob_out "$JOB"; echo "job $JOB: $st"
[[ $st == succeeded ]]
