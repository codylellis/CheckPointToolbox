#!/bin/bash
# Check the admin (clish, SSH login) and expert passwords of this box by logging in to
# localhost over SSH, then typing clish -> expert -> password.
#
#   [Expert@mds1:0]# ./check_password.sh
#   CLISH:  OK
#   EXPERT: OK
#
# Exit code: 0 both OK, 1 admin password wrong, 2 expert password wrong, 3 not configured.
# The passwords go between single quotes; write a ' inside one as '\''.
# The script deletes itself when it finishes, because it holds the passwords.
password='CHANGE_ME'
expert_password=$password
user='admin'

if [[ $password == 'CHANGE_ME' || -z $password ]]; then
    echo 'check_password.sh: set password= in the script first' >&2
    exit 3
fi

# ssh reads the password from SSH_ASKPASS instead of the terminal; setsid drops the
# terminal and DISPLAY is set, so OpenSSH older than 8.4 (no SSH_ASKPASS_REQUIRE) never
# prompts either
askpass=$(mktemp); chmod 700 "$askpass"
printf '#!/bin/sh\nprintf "%%s\\n" "$SSHPW"\n' > "$askpass"

# type into the session: clish -> expert -> password, then a marker that only bash
# evaluates (EXPERT_42), so seeing it proves the expert shell was reached
out=$({ sleep 2; printf 'clish\n'; sleep 2; printf 'expert\n'; sleep 2; printf '%s\n' "$expert_password"
        sleep 3; printf 'echo EXPERT_$((6*7))\n'; sleep 1; printf 'exit\nexit\nexit\n'; } | \
    SSHPW="$password" SSH_ASKPASS="$askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
    setsid ssh -tt -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive \
        -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=5 "${user}@localhost" 2>&1)
sshrc=$?
rm -f "$askpass"

if [[ $sshrc -eq 255 ]] || grep -qi 'permission denied' <<<"$out"; then
    echo 'CLISH:  FAIL'
    rc=1
else
    echo 'CLISH:  OK'
    if grep -q 'EXPERT_42' <<<"$out"; then
        echo 'EXPERT: OK'
        rc=0
    else
        echo 'EXPERT: FAIL'
        rc=2
    fi
fi

# remove this script (it holds the passwords); BASH_SOURCE is empty when piped into bash
rm -f -- "${BASH_SOURCE[0]}"
exit $rc
