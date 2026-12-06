#!/bin/bash
# shellcheck disable=SC1090,SC2034
# SC1090: The installer path is provided by the test environment.
# SC2034: LOG_FILE is used by the sourced installer.
INSTALLER=${1:-/opt/openvpn-install.sh}
LOCK=/var/lib/apt/lists/lock
LOG_FILE=""
# The installer does not support set -u while it is sourced
source "$INSTALLER"
set -euo pipefail

# Hold the lock the way apt does, with an fcntl write lock
perl -MFcntl -e '
	open(my $f, ">>", $ARGV[0]) or die "open: $!";
	my $lock = pack("s s x![q] q q i x![q]", F_WRLCK, 0, 0, 0, 0);
	fcntl($f, F_SETLK, $lock) or die "lock: $!";
	sleep 3;
' "$LOCK" &
sleep 1

if ! isFileLocked "$LOCK"; then
	echo "FAIL: isFileLocked does not see the apt lock held by another process"
	exit 1
fi
echo "PASS: isFileLocked sees the apt lock held by another process"

waitForApt >/dev/null
if isFileLocked "$LOCK"; then
	echo "FAIL: waitForApt returned while the apt lock was still held"
	exit 1
fi
echo "PASS: waitForApt waits until the apt lock is released"
wait
