#!/bin/bash
# Unit test of podman/dc-backup.sh without a DC: `podman` is a shim that
# answers the few calls the script makes, gpg is real (temporary keyrings).
# Covers: no recipient -> exit 78 with a pointer to the settings page and a
# failed last-run.json; configured + empty OFFHOST_TARGET -> local-only bundle
# with an ok status; OFFHOST_TARGET as a local directory -> copied; retention.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
SCRIPT=$ROOT/podman/dc-backup.sh
T=$(mktemp -d); chmod 700 "$T"; trap 'gpgconf --homedir "$T/gnupg" --kill gpg-agent 2>/dev/null; rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok() { PASS=$((PASS+1)); echo "  ok   $*"; }
fail() { FAIL=$((FAIL+1)); echo "  FAIL $*"; }

mkdir -p "$T/bin" "$T/data" "$T/gnupg" "$T/offhost"; chmod 700 "$T/gnupg"
cat > "$T/bin/podman" <<'EOF'
#!/bin/bash
# shim: podman exec <c> hostname -s | sh -c ... | rm -rf | samba -V ; podman inspect
case "$1 $3 $4" in
  "exec "*"hostname -s") echo dcx ;;
  "exec "*"sh -c")
    case "$5" in
      *samba-tool*) exit 0 ;;
      *"cat "*) printf 'FAKE-AD-BACKUP-%s' "$(date +%s)" ;;
    esac ;;
  "exec "*"samba -V") echo "Version 4.22.11-Debian" ;;
  "exec "*"rm -rf") exit 0 ;;
  "inspect "*) echo "image=localhost/samba-ad-dc:test image_id=sha256:0" ;;
  *) echo "shim: unexpected podman $*" >&2; exit 1 ;;
esac
EOF
chmod 755 "$T/bin/podman"
export PATH=$T/bin:$PATH

ENV=$T/backup.env
cat > "$ENV" <<EOF
CONTAINER=fake
DATA_ROOT=$T/data
GPG_RECIPIENT=
GNUPGHOME=$T/gnupg
OFFHOST_TARGET=
KEEP_LOCAL=2
CONFIG_PATHS="$ENV"
EOF

echo "== 1. no recipient configured"
out=$(BACKUP_ENV=$ENV bash "$SCRIPT" 2>&1); rc=$?
[[ $rc == 78 ]] && ok "exit 78 (EX_CONFIG)" || fail "exit $rc: $out"
grep -q "Set up backups" <<<"$out" && grep -q "GPG_RECIPIENT is empty" <<<"$out" && ok "message points at the Backups settings page" || fail "message: $out"
python3 -c "import json,sys; d=json.load(open('$T/data/backup/last-run.json')); assert d['status']=='failed' and 'GPG_RECIPIENT' in d['error'], d" && ok "last-run.json records the failure" || fail "last-run.json after config error"
[[ -z $(ls "$T/data/backup"/*.tar.gpg 2>/dev/null) ]] && ok "no bundle written" || fail "bundle written without a key"

echo "== 2. recipient not in keyring"
sed -i 's/^GPG_RECIPIENT=.*/GPG_RECIPIENT=0123456789ABCDEF0123456789ABCDEF01234567/' "$ENV"
out=$(BACKUP_ENV=$ENV bash "$SCRIPT" 2>&1); rc=$?
[[ $rc == 78 ]] && grep -q "not in the keyring" <<<"$out" && ok "unknown recipient -> exit 78 with a clear message" || fail "unknown recipient: rc=$rc $out"

echo "== 3. configured, local only"
export GNUPGHOME=$T/gnupg
gpg --batch --quiet --passphrase '' --quick-gen-key "test-backup@example.invalid" ed25519 cert never 2>/dev/null
FPR=$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
gpg --batch --quiet --passphrase '' --quick-add-key "$FPR" cv25519 encr never 2>/dev/null
unset GNUPGHOME
sed -i "s/^GPG_RECIPIENT=.*/GPG_RECIPIENT=$FPR/" "$ENV"
out=$(BACKUP_ENV=$ENV bash "$SCRIPT" 2>&1); rc=$?
[[ $rc == 0 ]] && ok "exit 0 with an empty OFFHOST_TARGET" || fail "local-only run: rc=$rc $out"
grep -q "WARNING: no OFFHOST_TARGET" <<<"$out" && ok "warns that the bundle stays on the host" || fail "no local-only warning: $out"
b=$(ls "$T/data/backup"/samba-dc-dcx-*.tar.gpg 2>/dev/null | head -1)
[[ -s $b && -s $b.sha256 ]] && ok "bundle + sha256 written: $(basename "$b")" || fail "bundle missing"
(cd "$T/data/backup" && sha256sum -c "$(basename "$b").sha256" >/dev/null) && ok "checksum verifies" || fail "checksum"
GNUPGHOME=$T/gnupg gpg --batch --quiet --decrypt "$b" 2>/dev/null | tar -tf - | grep -q ad-backup.tar.bz2 && ok "bundle decrypts with the test key and contains ad-backup.tar.bz2" || fail "decrypt"
python3 -c "import json; d=json.load(open('$T/data/backup/last-run.json')); assert d['status']=='ok' and d['bundle']=='$(basename "$b")' and d['size_bytes']>0 and d['offhost'].startswith('local only'), d" && ok "last-run.json: ok, bundle, size, 'local only'" || fail "last-run.json: $(cat "$T/data/backup/last-run.json")"

echo "== 4. off-host copy to a local directory + retention"
sed -i "s|^OFFHOST_TARGET=.*|OFFHOST_TARGET=$T/offhost|" "$ENV"
sleep 1
out=$(BACKUP_ENV=$ENV bash "$SCRIPT" 2>&1); rc=$?
[[ $rc == 0 ]] && grep -q "copied off-host to $T/offhost" <<<"$out" && ok "copied to the off-host directory" || fail "offhost dir run: rc=$rc $out"
n=$(ls "$T/offhost"/*.tar.gpg | wc -l); [[ $n == 1 ]] && ok "off-host dir holds the bundle" || fail "offhost count $n"
python3 -c "import json; d=json.load(open('$T/data/backup/last-run.json')); assert d['offhost'].startswith('copied to'), d" && ok "last-run.json: copied to target" || fail "last-run.json offhost"
sleep 1; BACKUP_ENV=$ENV bash "$SCRIPT" >/dev/null 2>&1
n=$(ls "$T/data/backup"/*.tar.gpg | wc -l); [[ $n == 2 ]] && ok "KEEP_LOCAL=2 pruned the oldest local bundle" || fail "local bundles after 3 runs: $n"

echo "== 5. failure path records the step"
sed -i "s|^OFFHOST_TARGET=.*|OFFHOST_TARGET=$T/does-not-exist/x|" "$ENV"
out=$(BACKUP_ENV=$ENV bash "$SCRIPT" 2>&1); rc=$?
[[ $rc != 0 ]] && python3 -c "import json; d=json.load(open('$T/data/backup/last-run.json')); assert d['status']=='failed' and 'copy to' in d['error'] and d['bundle'], d" && ok "failed copy -> status failed with the step name, bundle still recorded" || fail "failure path: rc=$rc $(cat "$T/data/backup/last-run.json")"

echo "== result: $PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
