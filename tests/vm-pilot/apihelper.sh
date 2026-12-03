B=https://10.0.11.7:8443
CSRF='b09be2a3c53da5d1422e25f04938cf7d12ca1de24dfc169f90fa82bb1c41138d'
api(){ local m=$1 p=$2 body=${3:-}; local a=(-sk -b tmp/cj -X "$m" -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' -o tmp/out -w '%{http_code}'); [ -n "$body" ] && a+=(-d "$body"); CODE=$(curl "${a[@]}" "$B$p"); cat tmp/out; echo " [$CODE]"; }
