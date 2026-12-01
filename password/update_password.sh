#!/bin/bash -f
# Set the admin (clish) password, the expert password and, on full Gaia, the GRUB password
# to one new value. Works on full Gaia (gateways and management servers) and on Gaia
# Embedded / Spark SMB appliances.
#
# Edit the password below, then either run it on the box in expert mode or push it to every
# gateway with bulk:
#   ./bulk.py -m all -mv /home/admin/update_password.sh -rm /tmp/update_password.sh -ex -ne
#
# The password goes between single quotes; write a ' inside it as '\''.
# The script deletes itself when it finishes, because it holds the password.
password='CHANGE_ME'

log=/tmp/update_password.log

if [[ $password == 'CHANGE_ME' || -z $password ]]; then
    echo 'update_password.sh: set password= in the script first' | tee "$log" >&2
    exit 1
fi

# bulk -ex starts this in the background and throws its output away, so keep a log on
# the box (it never holds the password or a hash): cat /tmp/update_password.log
exec >"$log" 2>&1
# keep going if the CPRID session that started this ends first
trap '' HUP
echo "$(date) user=$(id -un) tty=$(tty)"

if [[ -d /pfrm2.0 ]]; then
    echo 'SMB'
    source /opt/fw1/conf/.CPprofile.sh
    # CPRID runs this as root with no login session; bashUser ("Current user cannot be
    # determined") and clish 'set administrator' ("attempt to index global 'cgilua'") need
    # to know the user
    export USER=admin LOGNAME=admin

    # make the expert shell the default for admin
    bashUser on
    echo "bashUser rc=$?"

    adminhash=$(cpopenssl passwd -6 "$password")
    echo "adminhash rc=$? length=${#adminhash}"
    clish -c "set administrator username admin password-hash '${adminhash}'"
    echo "admin password rc=$?"

    exphash=$(cryptpw -a md5 "$password")
    echo "exphash rc=$? length=${#exphash}"
    clish -c "set expert password-hash '${exphash}'"
    echo "expert password rc=$?"

else
    echo 'GAIA'
    source /etc/profile.d/CP.sh

    adminhash=$(cpopenssl passwd -6 "$password")
    echo "adminhash rc=$? length=${#adminhash}"
    grub2hash=$(printf '%s\n%s\n' "$password" "$password" | grub2-mkpasswd-pbkdf2 | awk '/grub.pbkdf2/{print $NF}')
    echo "grub2hash length=${#grub2hash}"

    clish -s -c 'lock database override'
    clish -s -c 'set user admin shell /bin/bash'
    echo "admin shell rc=$?"
    if [[ -n $grub2hash ]]; then
        clish -s -c "set grub2-password-hash ${grub2hash}"
        echo "grub2 password rc=$?"
    fi
    clish -s -c "set user admin password-hash ${adminhash}"
    echo "admin password rc=$?"
    clish -s -c "set expert-password-hash ${adminhash}"
    echo "expert password rc=$?"
fi

# remove this script (it holds the password); BASH_SOURCE is empty when piped into bash
rm -f -- "${BASH_SOURCE[0]}"
