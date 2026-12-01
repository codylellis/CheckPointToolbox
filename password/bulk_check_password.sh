#!/bin/bash
# Check the admin (clish) and expert passwords on every gateway with bulk, without logging
# in anywhere: each gateway hashes the password with its own salt and compares the result
# with the stored hash.
#
#   ./bulk_check_password.sh -m all
#   ./bulk_check_password.sh -m 10.1.1.10 -i /home/admin/bulk/inventory.json
#   printf %s 'the password' | ./bulk_check_password.sh -m all     # no prompt
#
# All arguments go to bulk.py; -ne -nu and the -c command are added here. Set BULK to
# where bulk.py lives (default /home/admin/bulk/bulk.py).
#
# Output per gateway:  CLISH: OK|FAIL|NO_HASH   EXPERT: OK|FAIL|NO_HASH
#   admin hash:  /etc/shadow
#   expert hash: /config/active expertpwd (full Gaia), /pfrm2.0/config1/expert_pass_ (SMB)
#   full Gaia compares with python3 crypt; SMB has no python3 and uses cpopenssl passwd,
#   which cannot read a $6$rounds=... hash, so such an admin hash shows FAIL there.
#
# The password travels to the gateways base64 encoded inside the command (cprid_util rexec
# mangles double quotes and leaves $ unexpanded, so it cannot be passed any other way).
# Base64 is not encryption: the command is kept in bulk's run folder (run.log, output/), so
# mail and upload are always off, and delete the run folder afterwards if that matters.

BULK=${BULK:-/home/admin/bulk/bulk.py}

if [[ $# -eq 0 || $1 == -h || $1 == --help ]]; then
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0"
    exit 0
fi
if [[ ! -x $BULK ]]; then
    echo "bulk_check_password.sh: no bulk.py at $BULK (set BULK=/path/to/bulk.py)" >&2
    exit 1
fi

if [[ -t 0 ]]; then
    IFS= read -rsp 'Password to check: ' password; echo
else
    IFS= read -r password
fi
if [[ -z $password ]]; then
    echo 'bulk_check_password.sh: empty password' >&2
    exit 1
fi
b64=$(printf '%s' "$password" | base64 -w0)
unset password

# One line, no double quotes, no $VAR inside "..." (CPRID). It ends with echo, so the
# gateway's exit code is 0 and bulk keeps its output.
check=$(cat <<'CHECK_EOF'
[ -d /pfrm2.0 ] && . /opt/fw1/conf/.CPprofile.sh; A=$(grep ^admin: /etc/shadow | cut -d: -f2); E=$(sed -n s/^expertpwd:PWD.//p /config/active 2>/dev/null); [[ $E ]] || E=$(cat /pfrm2.0/config1/expert_pass_ 2>/dev/null); for x in CLISH:$A EXPERT:$E; do h=${x#*:}; if [[ -z $h ]]; then r=NO_HASH; elif command -v python3 >/dev/null; then base64 -d <<<$B | python3 -W ignore -c import\ crypt,sys\;h=sys.argv[1]\;exit\(crypt.crypt\(sys.stdin.read\(\),h\)!=h\) $h && r=OK || r=FAIL; else [[ $(cpopenssl base64 -d <<<$B | cpopenssl passwd -$(cut -d\$ -f2 <<<$h) -salt $(cut -d\$ -f3 <<<$h) -stdin 2>/dev/null) == $h ]] && r=OK || r=FAIL; fi; echo ${x%%:*}: $r; done
CHECK_EOF
)

exec "$BULK" "$@" -ne -nu -c "B=${b64}; ${check}"
