# Pilot web admin API helper (sourced). Logs in as pilotadmin with the password
# from secrets/ (never in argv); cookie jar and CSRF token in tmp/ (git-ignored).
#   . ./pilotapi.sh; plogin; papi GET /api/v1/me; papi POST /path '{"json":1}'; papi_file POST /path file.json
PB=${PB:-https://10.0.11.7:8443}
PD=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
plogin() {
  python3 -c 'import json,sys; print(json.dumps({"username":"pilotadmin","password":open(sys.argv[1]).read().strip()}))' "$PD/secrets/pilotadmin_password" \
    | curl -sk -c "$PD/tmp/pcj" -o "$PD/tmp/plogin.json" -w '%{http_code}\n' -H 'content-type: application/json' -d @- "$PB/api/v1/login"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("csrf_token",""))' "$PD/tmp/plogin.json" > "$PD/tmp/pcsrf"
}
papi() { # METHOD PATH [JSON]
  local a=(-sk -b "$PD/tmp/pcj" -X "$1" -H "X-CSRF-Token: $(cat "$PD/tmp/pcsrf")" -H 'content-type: application/json' -o "$PD/tmp/pout" -w '%{http_code}')
  [[ -n ${3:-} ]] && a+=(-d "$3")
  PCODE=$(curl "${a[@]}" "$PB$2"); cat "$PD/tmp/pout"; echo " [$PCODE]"
}
papi_file() { # METHOD PATH BODYFILE   (body from a file: for requests that carry a password)
  PCODE=$(curl -sk -b "$PD/tmp/pcj" -X "$1" -H "X-CSRF-Token: $(cat "$PD/tmp/pcsrf")" -H 'content-type: application/json' -o "$PD/tmp/pout" -w '%{http_code}' -d @"$3" "$PB$2"); cat "$PD/tmp/pout"; echo " [$PCODE]"
}
pjob_wait() { # ID -> prints status when done
  local st
  for _ in $(seq 1 600); do
    st=$(curl -sk -b "$PD/tmp/pcj" "$PB/api/v1/jobs/$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])' 2>/dev/null)
    [[ $st == running ]] || { echo "$st"; return; }
    sleep 3
  done; echo timeout
}
pjob_out() { curl -sk -b "$PD/tmp/pcj" "$PB/api/v1/jobs/$1" | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["output"]))'; }
