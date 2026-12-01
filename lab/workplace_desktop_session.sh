#!/bin/sh
# Exercise the assigned personal share using the live XRDP session's TGT.
set -eu
umask 077
user=$(id -un)
case "$user" in
    finance@*) share=finance-personal ;;
    support@*) share=support-personal ;;
    *) exit 1 ;;
esac
test -n "${KRB5CCNAME:-}"
file_server=$1
directory="$HOME/.ocean-workplace"
mkdir -p "$directory"
scratch=$(mktemp -d "$directory/session.XXXXXX")
trap 'rm -r -- "$scratch"' EXIT
marker="rdp-$(cat /proc/sys/kernel/random/uuid)"
klist -c "$KRB5CCNAME" >"$scratch/credentials"
grep -F "Default principal: ${user%@*}@" "$scratch/credentials" >/dev/null
head -c 4096 /dev/urandom >"$scratch/source"
smbclient "//$file_server/$share" --use-kerberos=required --client-protection=encrypt -m SMB3 -t 5 \
    -c "put $scratch/source $marker; get $marker $scratch/restored; del $marker" >"$scratch/smb.log" 2>&1
cmp "$scratch/source" "$scratch/restored"
printf '%s\t%s\t%s\n' "$user" "$share" "$(sha256sum "$scratch/source" | cut -d' ' -f1)" >"$scratch/proof.tsv"
mv "$scratch/proof.tsv" "$directory/proof.tsv"
rm -r -- "$scratch"
trap - EXIT
exec openbox-session
