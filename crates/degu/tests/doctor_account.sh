#!/bin/sh
# Runs tests/doctor_account.rs in an account made for it, as root: that test takes over
# the account's state, so it must never run in an account anyone uses.
#   doctor_account.sh <test binary> <degu binary built by the same cargo test>
set -eu
test_binary=$1
degu_binary=$2
account=degu-doctor-test

# The anchor needs every directory above the home to pass as well, and a host can put
# an ACL on /home. /srv is root's, on the root filesystem, and nothing else uses it.
getent passwd "$account" >/dev/null ||
  useradd --create-home --home-dir "/srv/$account" --shell /bin/sh "$account"
home=$(getent passwd "$account" | cut -d: -f6)
# The account's anchor needs a certified filesystem all the way up, and the test has
# nothing to say on any other. Fail rather than quietly test less.
fstype=$(stat -f -c %T "$home")
case "$fstype" in
  ext2/ext3 | xfs) ;;
  *)
    echo "$home is on $fstype, which degu does not certify" >&2
    exit 1
    ;;
esac
: >"$home/.degu-disposable-account"
chown "$account" "$home/.degu-disposable-account"

work=$(mktemp -d /var/tmp/degu-doctor-test.XXXXXX)
trap 'rm -rf "$work"' EXIT
install -m 755 "$test_binary" "$work/test"
install -m 755 "$degu_binary" "$work/degu"
chmod 755 "$work"

status=0
output=$(su "$account" -s /bin/sh -c "umask 022; cd '$home' && env -i HOME='$home' PATH=/usr/bin:/bin DEGU_TEST_DISPOSABLE_HOME='$home' DEGU_TEST_BIN='$work/degu' '$work/test' --exact account_lifecycle --nocapture" 2>&1) || status=$?
printf '%s\n' "$output"
if test "$status" != 0; then
  # A refusal names only the first directory it met; `+` after the mode is an ACL.
  ls -ld / /home "$(dirname "$home")" "$home" >&2 || true
fi
test "$status" = 0
# A skip would pass as well, so the run has to say it reached the end.
printf '%s\n' "$output" | grep -q 'ran every scene'
