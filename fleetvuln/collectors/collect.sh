#!/bin/sh
# fleetvuln inventory collector -- POSIX sh, no dependencies, read-only.
#
# Runs on old and odd systems (dash, bash 3, busybox ash; CentOS 5+, Debian 5+,
# Alpine, ...).  Root is NOT required; with root a few more facts are visible.
# It only *reads* package databases and runs '--version'-style probes on
# binaries that no package owns (source builds in /usr/local, /opt, ...).
#
# Output: line-oriented, tab-separated records parsed by the fleetvuln server.
#   M <key> <value>                           meta / facts
#   P deb <name> <version> <source> <arch> <maintainer>
#   P rpm <name> <version> <source> <arch> <epoch> <vendor>
#   P apk <name> <version> <origin> <arch>
#   B <probe> <path> <owner|-> <output>       binary probe (owner '-' = unowned)
#   C <name> <version> <path> <cpe> <detection> <class>   declared component
#   L <ecosystem> <name> <version> <path>     language package
#   W <message>                               warning (collection degraded)
#
# Usage:  sh collect.sh > inventory.txt
#         ssh host sh -s < collect.sh
#         sh collect.sh | curl -sf -H "Authorization: Bearer $TOKEN" \
#             --data-binary @- https://fleetvuln.example/api/v1/inventory
# Env:    FV_PROBES=0       skip binary probes
#         FV_ECOSYSTEMS=1   also list Python packages (dist-info/egg-info)
#         FV_EXTRA_DIRS="/srv/app/bin /u01/bin"   additional probe dirs

FV_VERSION=1
LC_ALL=C
export LC_ALL
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"
TAB=$(printf '\t')

say() { printf '%s\n' "$*"; }
meta() { printf 'M\t%s\t%s\n' "$1" "$2"; }
warn() { printf 'W\t%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
clean() { tr '\t\r\n' '   '; }

say "#fleetvuln-inventory $FV_VERSION"
meta collector.version "$FV_VERSION"
meta collected_at "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"
meta collector.user "$( (id -un || whoami) 2>/dev/null)"

# ------------------------------------------------------------------ identity
meta hostname "$( (hostname || uname -n) 2>/dev/null | head -n 1)"
meta fqdn "$(hostname -f 2>/dev/null | head -n 1)"
MID=""
for f in /etc/machine-id /var/lib/dbus/machine-id; do
    if [ -s "$f" ]; then MID=$(head -n 1 "$f"); break; fi
done
IN_CONTAINER=0
[ -f /.dockerenv ] && IN_CONTAINER=1
[ -f /run/.containerenv ] && IN_CONTAINER=1
if [ -r /proc/1/cgroup ] && grep -qsE 'docker|lxc|kubepods|containerd|libpod' /proc/1/cgroup; then IN_CONTAINER=1; fi
# containers see the host's DMI UUID: never use it as their identity
if [ -z "$MID" ] && [ "$IN_CONTAINER" = 0 ] && [ -r /sys/class/dmi/id/product_uuid ]; then
    MID="dmi-$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"
fi
meta machine_id "$MID"
ADDRS=""
if have ip; then
    ADDRS=$(ip -o addr show 2>/dev/null | awk '{split($4,a,"/"); if (a[1] !~ /^(127\.|::1$|fe80)/) printf "%s ", a[1]}')
elif have ifconfig; then
    ADDRS=$(ifconfig 2>/dev/null | awk '/inet /{for(i=1;i<=NF;i++) if($i=="inet"){v=$(i+1); sub("addr:","",v); if (v !~ /^127\./) printf "%s ", v}}')
fi
meta addresses "$ADDRS"

# ------------------------------------------------------------------ OS
osr=""
for f in /etc/os-release /usr/lib/os-release; do [ -r "$f" ] && { osr=$f; break; }; done
osval() { sed -n "s/^$1=//p" "$osr" | head -n 1 | sed 's/^"//; s/"$//; s/^'"'"'//; s/'"'"'$//'; }
if [ -n "$osr" ]; then
    meta os.id "$(osval ID)"
    meta os.version_id "$(osval VERSION_ID)"
    meta os.id_like "$(osval ID_LIKE)"
    meta os.pretty "$(osval PRETTY_NAME)"
    meta os.codename "$(osval VERSION_CODENAME)"
elif [ -r /etc/redhat-release ]; then
    rel=$(head -n 1 /etc/redhat-release)
    ver=$(printf '%s' "$rel" | sed -n 's/.*release \([0-9][0-9.]*\).*/\1/p')
    case "$rel" in
        CentOS*) id=centos ;;
        "Red Hat"*) id=rhel ;;
        Scientific*) id=scientific ;;
        Oracle*|"Enterprise Linux"*) id=ol ;;
        Fedora*) id=fedora ;;
        *) id=rhel ;;
    esac
    meta os.id "$id"; meta os.version_id "$ver"; meta os.id_like "rhel"; meta os.pretty "$rel"
elif [ -r /etc/debian_version ]; then
    meta os.id debian; meta os.version_id "$(cut -d. -f1-2 /etc/debian_version)"; meta os.pretty "Debian $(cat /etc/debian_version)"
elif [ -r /etc/alpine-release ]; then
    meta os.id alpine; meta os.version_id "$(cat /etc/alpine-release)"
elif [ -r /etc/SuSE-release ]; then
    meta os.id sles; meta os.version_id "$(sed -n 's/^VERSION = //p' /etc/SuSE-release).$(sed -n 's/^PATCHLEVEL = //p' /etc/SuSE-release)"
else
    warn "unknown OS: no os-release or legacy release file"
fi
meta arch "$(uname -m 2>/dev/null)"
meta kernel.release "$(uname -r 2>/dev/null)"
meta kernel.version "$(uname -v 2>/dev/null | clean)"
if grep -qs 'esm.ubuntu.com' /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null; then
    meta fact.ubuntu_pro 1
fi
[ -f /var/run/reboot-required ] && meta fact.reboot_required_flag 1
[ "$IN_CONTAINER" = 1 ] && meta fact.container 1
# kernel live patches loaded now (Canonical Livepatch, kpatch, ...): readable without root
if [ "$IN_CONTAINER" = 0 ] && [ -d /sys/kernel/livepatch ]; then
    LP=""
    for d in /sys/kernel/livepatch/*; do
        [ -r "$d/enabled" ] && [ "$(cat "$d/enabled" 2>/dev/null)" = 1 ] && LP="$LP ${d##*/}"
    done
    [ -n "$LP" ] && meta fact.livepatch "${LP# }"
fi

# ------------------------------------------------------------------ packages
PKG=""
if have dpkg-query; then
    PKG=dpkg
    dpkg-query -W -f='${Status}\t${Package}\t${Version}\t${Source}\t${Architecture}\t${Maintainer}\n' 2>/dev/null |
        awk -F'\t' '$1 ~ / installed$/ {printf "P\tdeb\t%s\t%s\t%s\t%s\t%s\n", $2, $3, $4, $5, $6}' ||
        warn "dpkg-query failed"
fi
if have rpm && [ -z "$PKG" -o -d /var/lib/rpm ] && rpm -q rpm >/dev/null 2>&1; then
    [ -z "$PKG" ] && PKG=rpm
    rpm -qa --qf 'P\trpm\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\t%{EPOCH}\t%{VENDOR}\n' 2>/dev/null |
        grep -v "^P${TAB}rpm${TAB}gpg-pubkey${TAB}" || warn "rpm query failed"
fi
if [ -r /lib/apk/db/installed ]; then
    [ -z "$PKG" ] && PKG=apk
    awk -F: '
        /^P:/ {p=substr($0,3)} /^V:/ {v=substr($0,3)} /^o:/ {o=substr($0,3)} /^A:/ {a=substr($0,3)}
        /^$/ { if (p!="") printf "P\tapk\t%s\t%s\t%s\t%s\n", p, v, o, a; p=v=o=a="" }
        END { if (p!="") printf "P\tapk\t%s\t%s\t%s\t%s\n", p, v, o, a }' /lib/apk/db/installed
fi
[ -z "$PKG" ] && warn "no supported package manager found (dpkg/rpm/apk): only probes and declared components"
meta pkg.manager "$PKG"

owner_of() {
    case "$PKG" in
        dpkg) dpkg -S "$1" 2>/dev/null | head -n 1 | cut -d: -f1 ;;
        rpm)  rpm -qf "$1" 2>/dev/null | grep -v 'not owned' | head -n 1 ;;
        apk)  apk info --who-owns "$1" 2>/dev/null | sed -n 's/.* is owned by //p' | head -n 1 ;;
    esac
}

# ------------------------------------------------------------------ binary probes (source builds, in-place rebuilds)
# key|binary|arguments  -- keys match fleetvuln/data/known_components.json
PROBES='openssl|openssl|version
openssh|ssh|-V
sshd|sshd|-V
nginx|nginx|-V
httpd|httpd|-v
apache2|apache2|-v
php|php|-v
python3|python3|--version
python2|python2|--version
node|node|--version
redis|redis-server|--version
postgresql|postgres|--version
mysql|mysqld|--version
mariadb|mariadbd|--version
bind|named|-v
curl|curl|--version
haproxy|haproxy|-v
squid|squid|-v
exim|exim|-bV
postfix|postconf|-d mail_version
dovecot|dovecot|--version
samba|smbd|--version
git|git|--version
sudo|sudo|-V
openvpn|openvpn|--version
bash|bash|--version
java|java|-version
tomcat|catalina.sh|version
ruby|ruby|-v
perl|perl|-v
go|go|version
lighttpd|lighttpd|-v
varnishd|varnishd|-V
memcached|memcached|-V
rsync|rsync|--version
xz|xz|--version
glibc|ldd|--version
zabbix_agentd|zabbix_agentd|-V
asterisk|asterisk|-V
kamailio|kamailio|-v'

TMO=""
have timeout && TMO="timeout 10"

probe_dirs() {
    printf '%s\n' "$PATH" | tr ':' '\n'
    for d in /usr/local/bin /usr/local/sbin /opt/*/bin /opt/*/sbin /opt/*/*/bin /opt/*/*/sbin \
             /usr/local/*/bin /usr/local/*/sbin /srv/*/bin $FV_EXTRA_DIRS; do
        [ -d "$d" ] && printf '%s\n' "$d"
    done
}

if [ "${FV_PROBES:-1}" != 0 ]; then
    DIRS=$(probe_dirs | awk '!seen[$0]++')
    SEEN=" "
    printf '%s\n' "$PROBES" | while IFS='|' read -r key bin args; do
        for d in $DIRS; do
            p="$d/$bin"
            [ -f "$p" ] && [ -x "$p" ] || continue
            real=$p
            if have readlink; then r=$(readlink -f "$p" 2>/dev/null) && [ -n "$r" ] && real=$r; fi
            case "$SEEN" in *" $key:$real "*) continue ;; esac
            SEEN="$SEEN$key:$real "
            own=$(owner_of "$real")
            [ -z "$own" ] && [ "$real" != "$p" ] && own=$(owner_of "$p")
            # packaged binaries are probed too: a binary rebuilt or replaced in place reports its real
            # version (and statically linked libraries) while the package database still shows the old one
            # shellcheck disable=SC2086
            out=$($TMO "$real" $args </dev/null 2>&1 | head -n 6 | awk 'BEGIN{ORS=" || "} {gsub(/\t|\r/," "); print substr($0, 1, 1500)}')
            printf 'B\t%s\t%s\t%s\t%s\n' "$key" "$real" "${own:--}" "$out"
        done
    done
fi

# ------------------------------------------------------------------ declared components
# /etc/fleetvuln/components.d/*.tsv:  name<TAB>version<TAB>path<TAB>cpe<TAB>detection<TAB>class
for f in /etc/fleetvuln/components.d/*.tsv; do
    [ -r "$f" ] || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r line; do
        printf 'C\t%s\n' "$line"
    done
done

# ------------------------------------------------------------------ language ecosystems (opt-in)
if [ "${FV_ECOSYSTEMS:-0}" = 1 ]; then
    for d in /usr/lib/python3*/site-packages /usr/lib/python3/dist-packages /usr/local/lib/python3*/site-packages \
             /usr/local/lib/python3*/dist-packages /opt/*/lib/python3*/site-packages /opt/*/*/lib/python3*/site-packages \
             /srv/*/lib/python3*/site-packages /usr/lib/python2*/site-packages; do
        [ -d "$d" ] || continue
        for m in "$d"/*.dist-info "$d"/*.egg-info; do
            [ -e "$m" ] || continue
            b=$(basename "$m")
            b=${b%.dist-info}; b=${b%.egg-info}
            name=$(printf '%s' "$b" | sed 's/-[0-9].*$//')
            ver=$(printf '%s' "$b" | sed -n 's/^[^-]*-\([0-9][^-]*\).*$/\1/p')
            [ -n "$ver" ] && printf 'L\tPyPI\t%s\t%s\t%s\n' "$name" "$ver" "$d"
        done
    done
fi
exit 0
