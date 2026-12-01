# password

Rotate and check the **admin** (clish / SSH login) and **expert** passwords on Check Point
gateways and management servers. They work on full Gaia and on Gaia Embedded / Spark
SMB appliances, and can be pushed to every gateway at once with [bulk](../bulk/).

| Script | What it does | Runs on |
|---|---|---|
| [update_password.sh](update_password.sh) | Sets admin, expert and (full Gaia) GRUB passwords to one new value | each box, by hand or with `bulk -mv -ex` |
| [check_password.sh](check_password.sh) | Logs in to localhost over SSH as admin, then enters expert, and reports which password works | the box being checked |

> **update_password.sh changes passwords.** Try it on one lab gateway first, and keep a
> console or an open expert session on the box until `check_password.sh` says the new
> password works.

## Requirements

- Expert mode on the box.
- For fleet-wide use: [bulk](../bulk/) installed on the management server, and CPRID
  (TCP 18208) to the gateways.
- Developed and tested on R82.10. The SMB paths follow Gaia Embedded / Spark.

Copy the scripts in Unix format (`dos2unix -q *.sh` if they came from Windows) and
`chmod +x *.sh`.

## update_password.sh

Edit the one line at the top, between single quotes (write a `'` inside the password as
`'\''`):

```bash
password='CHANGE_ME'
```

The script refuses to run while the placeholder is still there.

| Platform | What it sets |
|---|---|
| Full Gaia | `lock database override`, admin shell `/bin/bash`, `grub2-password-hash` (skipped when `grub2-mkpasswd-pbkdf2` is missing), admin `password-hash` and `expert-password-hash`, all with `clish -s` so they are saved. Admin and expert get the same SHA-512 hash from `cpopenssl passwd -6`. |
| SMB (`/pfrm2.0` exists) | `bashUser on` (expert shell by default), admin `password-hash` from `cpopenssl passwd -6`, expert `password-hash` from `cryptpw -a md5`. `USER` / `LOGNAME` are set to `admin` because clish on SMB needs a user and CPRID has no login session. |

Only hashes are sent to clish, so the clear-text password never appears in the clish
history or in `ps`. The script deletes itself when it finishes, because it holds the
password.

**On every gateway with bulk:**

```bash
vi /home/admin/update_password.sh       # set password=
/home/admin/bulk/bulk.py -m all -mv /home/admin/update_password.sh -rm /tmp/update_password.sh -ex -ne
rm /home/admin/update_password.sh       # the local copy is not deleted for you
```

`-ex` starts the script in the background and returns nothing, so the script writes its own
log on each gateway, `/tmp/update_password.log`. The log shows the platform, each step's
return code, and the hash lengths, but never the password or a hash. The script ignores
`SIGHUP`, so it finishes even if the CPRID session ends first. Then check the result with
`check_password.sh` on the box.

**On one box, by hand:** copy the edited script over and run `./update_password.sh`, then
`cat /tmp/update_password.log`.

**Pasting into a terminal** (no file copy): wrap the edited script in a quoted heredoc, so
the shell leaves `$` and `!` in the password alone:

```bash
cat > /tmp/update_password.sh <<'UPDATE_PASSWORD_EOF'
# ... the whole edited update_password.sh ...
UPDATE_PASSWORD_EOF
bash /tmp/update_password.sh; cat /tmp/update_password.log
```

The same pattern works for `check_password.sh`.

## check_password.sh

Set `password=` (and `expert_password=` if expert has a different password) at the top, then
run it on the box:

```text
[Expert@gw1:0]# ./check_password.sh
CLISH:  OK
EXPERT: OK
```

| Exit code | Meaning |
|---|---|
| 0 | Both passwords work |
| 1 | The admin SSH login was refused |
| 2 | The admin login worked, the expert password did not |
| 3 | `password=` is still the placeholder |

The script uses `ssh -tt admin@localhost` with password authentication only. It feeds the
password through `SSH_ASKPASS`, so OpenSSH needs no `sshpass` or `expect`. It then types
`clish`, `expert` and the expert password. Seeing the output of `echo EXPERT_$((6*7))`
proves that the expert shell was reached. Each run is a real login, so it shows up in
`/var/log/secure` and counts toward any lockout policy. The script deletes itself when it
finishes.

## Tests

The tests run the real scripts with bash, with `clish`, `cpopenssl`, `ssh` and the other
Check Point commands replaced by stubs, so they run on any workstation with
Python 3.7+ and bash (Git Bash on Windows):

```bash
cd password
python -m unittest discover -s tests -v
```
