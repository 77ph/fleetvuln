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
#   F begin <kind> <path> <bytes> <scope>   a dependency lock file (scope: site, or dev for a developer or build
#                                    tree), line by line as 'X <line>'
#   F installed <names>              what is actually installed next to it (vendor/, node_modules/; '*' when
#                                    a Rust target/ directory shows it was built here)
#                                    (kind cargo-auditable: a Rust program's own dependency list, the hex of its
#                                    ELF section .dep-v0; installed '*')
#   F end
#   K begin <name> <image> <image-id> <network-mode> <published ports> <networks> <workdir> <routing hints>
#   ...  the lines of one running container (M os.*, P, L, F, W), read from its root filesystem
#   K end
#   A <service> <on|off|unknown> <executable|-> <why>   does a datastore, control API or admin interface require authentication
#   W <message>                               warning (collection degraded)
#
# Usage:  sh collect.sh > inventory.txt
#         ssh host sh -s < collect.sh
#         sh collect.sh | curl -sf -H "Authorization: Bearer $TOKEN" \
#             --data-binary @- https://fleetvuln.example/api/v1/inventory
# Env:    FV_PROBES=0       skip binary probes
#         FV_ECOSYSTEMS=1   also list Python packages (dist-info/egg-info)
#         FV_EXTRA_DIRS="/srv/app/bin /u01/bin"   additional probe dirs
#         FV_CONTAINERS=0   do not inventory running Docker/Podman containers
#         FV_LOCKFILES=0    do not send dependency lock files found under site roots
#         FV_DEVTREES=1     also send lock files from developer and CI build trees (/home, runner workspaces)
#         FV_GLOBALS=0      do not list globally installed tools (npm -g, pipx, pip --user, cargo install)
#         FV_AUDITABLE=0    do not read the dependency lists Rust programs built with cargo auditable carry
#         FV_AUTH=0         do not check whether datastores and control APIs require authentication
#         FV_WEBROOT=0      do not look for repositories, dumps and backups in what nginx serves
#         FV_FIREWALL=0     do not read the host firewall's filter table (iptables-save)

FV_VERSION=1
LC_ALL=C
export LC_ALL
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"
TAB=$(printf '\t')

say() { printf '%s\n' "$*"; }
meta() { printf 'M\t%s\t%s\n' "$1" "$2"; }
warn() { printf 'W\t%s\n' "$*"; }
# A list cut at a limit is said so, never left to read as complete (owner, 2026-12-28): a W record and
# fact collector.truncated.SCOPE = LIMIT/FOUND.
# trunc SCOPE LIMIT FOUND WHERE: for a list the caller cuts itself (and marks the facts drawn from it as not known)
trunc() {
    warn "$1 at $4: $3 found, only the first $2 read; what is drawn from it is marked incomplete"
    meta "fact.collector.truncated.$1" "$2/$3"
}
# failed SCOPE WHY: something the collector could not read, said so (W, fact collector.failed.SCOPE) instead of
# leaving an empty fact that reads as 'nothing there'
failed() {
    warn "$1: $2; what is drawn from it is marked incomplete"
    meta "fact.collector.failed.$1" "$(printf '%s' "$2" | clean | cut -c1-200)"
}
# unreadable DIR FILES...: the configuration files and directories under DIR this user cannot read, counted
unreadable() {
    _ud=$1; shift
    { for _uf in "$@"; do [ -r "$_uf" ] || printf '%s\n' "$_uf"; done
      find -L "$_ud" -type d 2>/dev/null | while IFS= read -r _ux; do [ -r "$_ux" ] && [ -x "$_ux" ] || printf '%s\n' "$_ux"; done
    } | awk 'NF' | wc -l | tr -d ' '
}
# cap N SCOPE: the first N lines of stdin, stopping its writer at line N+1 as head does. When there are more, it says
# so after the list, on the collector's own output (fd 3: its stdout, also inside $(...); stderr where fd 3 is not open)
cap() {
    awk -v n="$1" 'NR > n { exit 3 } { print }'
    [ $? -eq 3 ] || return 0
    if ( true >&3 ) 2>/dev/null; then
        printf 'W\t%s: more than %s found, only the first %s kept; what is drawn from it may be incomplete\nM\tfact.collector.truncated.%s\t%s/more\n' \
            "$2" "$1" "$1" "$2" "$1" >&3
    else
        printf 'fleetvuln collector: %s: more than %s found, only the first %s kept\n' "$2" "$1" "$1" >&2
    fi
    return 0
}
have() { command -v "$1" >/dev/null 2>&1; }
clean() { tr '\t\r\n' '   '; }

# everything below writes to stdout; fd 3 is the same stdout, kept open for cap inside $(...)
{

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
    # the pipe's status is awk's: an empty list is what tells a failed query
    dpkg-query -W -f='${Status}\t${Package}\t${Version}\t${Source}\t${Architecture}\t${Maintainer}\n' 2>/dev/null |
        awk -F'\t' '$1 ~ / installed$/ { n++; printf "P\tdeb\t%s\t%s\t%s\t%s\t%s\n", $2, $3, $4, $5, $6 }
            END { if (!n) printf "W\tpackages: dpkg-query listed no installed package; what is drawn from it is marked incomplete\nM\tfact.collector.failed.packages\tdpkg-query listed nothing\n" }'
fi
if have rpm && [ -z "$PKG" -o -d /var/lib/rpm ] && rpm -q rpm >/dev/null 2>&1; then
    [ -z "$PKG" ] && PKG=rpm
    rpm -qa --qf 'P\trpm\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\t%{EPOCH}\t%{VENDOR}\n' 2>/dev/null |
        awk -F'\t' '$3 != "gpg-pubkey" { n++; print }
            END { if (!n) printf "W\tpackages: rpm listed no installed package; what is drawn from it is marked incomplete\nM\tfact.collector.failed.packages\trpm listed nothing\n" }'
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

# ------------------------------------------------------------------ exposure (what is reachable, what runs)
# Listening sockets with the executable behind them (root sees every process; without root only the
# collector user's), the state of kernel modules that unprivileged sockets autoload, and the features a
# web server's configuration enables.  Reads only: ss/netstat output, /proc, /sys, configuration files.
#   S <tcp|udp> <address> <port> <executable|-> <process name|-> <package owning the executable|-> <user|->
#   R begin iptables <4|6> ... R end   the firewall's filter table, line by line as 'X <line>'
#   U <user> <uid> <what>   what a foothold as that user gets (fixed words; names of files are never sent)
fh_ppids() {   # "parent pid name" for every process (a function: bash before 4.3 misparses ')' inside $(...))
    for st in /proc/[0-9]*/stat; do
        l=$(cat "$st" 2>/dev/null) || continue
        c=${l#*(}; c=${c%)*}
        l=${l##*) }
        # shellcheck disable=SC2086
        set -- $l
        q=${st#/proc/}
        printf '%s %s %s\n' "$2" "${q%/stat}" "$(printf '%s' "$c" | tr ' ' '_')"
    done
}
# fs_scan DIR...: credential files an application keeps in or next to these directories, and systemd units that carry
# secrets, each as 'kind:mode:uid:gid:dirmode:diruid:dirgid' so fh_user can tell whose foothold reads them. Contents
# are matched here (a key named like a secret with a value); no name or value leaves the host.
FS_KEY='^[[:space:]]*(export[[:space:]]+)?[A-Za-z0-9_]*(PASS|PASSWD|PASSWORD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|DATABASE_URL|DSN)[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*[^[:space:]#]'
fs_stat() {  # KIND FILE: the file a link points to, and its directory (a link's own mode says nothing)
    fp=$(readlink -f -- "$2" 2>/dev/null); [ -n "$fp" ] || fp=$2
    fa=$(ls -lnd -- "$fp" 2>/dev/null | awk '{ print $1 ":" $3 ":" $4 }')
    fb=$(ls -lnd -- "$(dirname -- "$fp")" 2>/dev/null | awk '{ print $1 ":" $3 ":" $4 }')
    [ -n "$fa" ] && [ -n "$fb" ] && printf '%s:%s:%s\n' "$1" "$fa" "$fb"
}
fs_scan() {
    for d in "$@"; do
        [ -n "$d" ] && [ "$d" != / ] && [ -d "$d" ] && printf '%s\n' "$d"
    done | awk '!s[$0]++' | cap 300 secrets.dirs | while read -r d; do
        for n in wp-config.php configuration.php sites/default/settings.php app/etc/env.php config/database.yml \
                 config/master.key config/secrets.yml config/parameters.yml local_settings.py; do
            [ -f "$d/$n" ] && fs_stat app "$d/$n"
        done
        for n in .env .env.local .env.production; do
            [ -f "$d/$n" ] && grep -qsE "$FS_KEY" "$d/$n" && fs_stat app "$d/$n"
        done
        for n in appsettings.json appsettings.Production.json; do
            [ -f "$d/$n" ] && grep -qsiE '"(ConnectionStrings|[A-Za-z]*Password|[A-Za-z]*Secret|ApiKey)"' "$d/$n" && fs_stat app "$d/$n"
        done
        for n in "$d"/*/settings.py; do
            [ -f "$n" ] && grep -qsE '^[[:space:]]*(SECRET_KEY|[A-Z_]*PASSWORD)[[:space:]]*=' "$n" && fs_stat app "$n"
        done
    done
}
fs_units() {  # systemd units an administrator wrote, with secrets in Environment= or in an EnvironmentFile=
    for f in /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf; do
        [ -f "$f" ] || continue
        sed -n 's/^[[:space:]]*Environment=//p' "$f" 2>/dev/null | tr ' ' '\n' | sed 's/^"//' |
            grep -qsE "$FS_KEY" && fs_stat unit "$f"
        sed -n 's/^[[:space:]]*EnvironmentFile=-\{0,1\}//p' "$f" 2>/dev/null | while read -r e; do
            [ -f "$e" ] && grep -qsE "$FS_KEY" "$e" && fs_stat unit "$e"
        done
    done
}
# pe_scan: what root runs or trusts that a user might change, as 'kind:mode:uid:gid:dirmode:diruid:dirgid' for fh_user:
# cron (root's cron files and the programs and scripts they name), unit (enabled units that run as root and the
# programs they start), auth (passwd, shadow, sudoers), capx (an interpreter or shell escape with a capability that
# makes it root), path (a directory in root's PATH). Host-wide candidates go to PE_HOST.
PE_CAPS='cap_setuid|cap_setgid|cap_sys_admin|cap_dac_override|cap_chown|cap_fowner|cap_sys_ptrace|cap_sys_module'
pe_words() {  # absolute paths of the regular files a command line names (redirection targets left out)
    sed 's/[0-9]*>>*[[:space:]]*[^[:space:]]*//g; s/<[[:space:]]*[^[:space:]]*//g; s/[;&|(){}"'"'"'`]/ /g' |
        tr ' \t' '\n\n' | sed -n 's/^[-@:+!]*\(\/[^[:space:]]*\)$/\1/p' | while read -r w; do
            [ -f "$w" ] && printf '%s\n' "$w"
        done
}
pe_scan() {
    for f in /etc/crontab /etc/cron.d/*; do
        [ -f "$f" ] || continue
        fs_stat cron "$f"
        grep -v '^[[:space:]]*#' "$f" 2>/dev/null | awk '$1 ~ /^@/ && $2 == "root" { $1 = $2 = ""; print; next }
            6 < NF && $1 !~ /=/ && $6 == "root" { $1 = $2 = $3 = $4 = $5 = $6 = ""; print }' | pe_words |
            while read -r w; do fs_stat cron "$w"; done
    done
    for f in /var/spool/cron/crontabs/root /var/spool/cron/root; do
        [ -f "$f" ] || continue
        fs_stat cron "$f"
        grep -v '^[[:space:]]*#' "$f" 2>/dev/null | awk '$1 ~ /^@/ { $1 = ""; print; next }
            5 < NF && $1 !~ /=/ { $1 = $2 = $3 = $4 = $5 = ""; print }' | pe_words |
            while read -r w; do fs_stat cron "$w"; done
    done
    for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
        [ -f "$f" ] && fs_stat cron "$f"
    done
    for l in /etc/systemd/system/*.wants/*.service; do
        u=$(readlink -f "$l" 2>/dev/null); [ -f "$u" ] || continue
        us=$(sed -n 's/^[[:space:]]*User=[[:space:]]*//p' "$u" 2>/dev/null | tail -n 1)
        case "$us" in ''|root|0) ;; *) continue ;; esac
        grep -qsE '^[[:space:]]*DynamicUser=(yes|true|1)' "$u" && continue
        fs_stat unit "$u"
        sed -n 's/^[[:space:]]*Exec[A-Za-z]*=//p' "$u" 2>/dev/null | pe_words |
            while read -r w; do fs_stat unit "$w"; done
    done | awk '!s[$0]++' | cap 400 secrets.units
    for f in /etc/passwd /etc/shadow /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$f" ] && fs_stat auth "$f"
    done
    pth=$(sed -n 's/^[[:space:]]*PATH=//p' /etc/crontab 2>/dev/null | tail -n 1)
    for d in $(printf '%s\n' "${pth:-/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin}" \
               /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin | tr ':' '\n' | awk 'NF && !s[$0]++'); do
        case "$d" in /*) [ -d "$d" ] && fs_stat path "$d" ;; esac
    done
    if have getcap; then
        # program directories only: a recursive walk of /usr/local or /opt can take minutes on a build host
        $TMO getcap -r /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin 2>/dev/null | cap 200 privesc.capabilities |
            while read -r f rest; do
                printf '%s\n' "$rest" | grep -qE "$PE_CAPS" || continue
                # names only, matched as patterns (c[p], t[e]e, d[d]: the copy tools, which write any file as root)
                case "${f##*/}" in
                    python*|perl*|ruby*|node*|php*|lua*|gdb|vim*|vi|nvim|bash|sh|dash|zsh|busybox|env|find|awk|gawk|mawk|tar|c[p]|t[e]e|d[d])
                        fs_stat capx "$f" ;;
                    *) echo "host:file-capabilities" ;;
                esac
            done
    fi
}
pe_host() {  # host-wide words: escalation candidates any local user may try
    n=0
    # where setuid programs live, to a bounded depth (all of /usr and /opt can be millions of files), under a timeout
    for f in $( { $TMO find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/libexec /usr/lib /usr/lib64 -xdev \
                      -maxdepth 3 -perm -4000 -type f -user 0 2>/dev/null
                  $TMO find /opt -xdev -maxdepth 4 -perm -4000 -type f -user 0 2>/dev/null; } | awk '!s[$0]++' | cap 100 privesc.suid); do
        o=$(owner_of "$f"); [ -n "$o" ] || o=$(owner_of "${f#/usr}")
        [ -n "$o" ] || n=$((n + 1))
    done
    [ "$n" -gt 0 ] && echo suid-unpackaged
    grep -qsE '^[^#]*no_root_squash' /etc/exports /etc/exports.d/*.exports && echo nfs-no-root-squash
    printf '%s\n' $PRIVESC | grep -q '^host:file-capabilities$' && echo file-capabilities
}
fh_name() { n=$(awk -F: -v u="$1" '$3 == u { print $1; exit }' /etc/passwd 2>/dev/null); printf '%s' "${n:-$1}"; }
# fh_user USER: root, the groups that are root without a CVE (docker, lxd, disk), sudo without a password, a
# container runtime socket it may write, and credentials kept in its home that reach other systems
fh_user() {
    nm=$1
    ent=$(awk -F: -v n="$nm" '$1 == n { print $3 ":" $4 ":" $6; exit }' /etc/passwd 2>/dev/null)
    case "$nm" in *[!0-9]*) ;; *) [ -n "$ent" ] || ent="$nm::" ;; esac
    [ -n "$ent" ] || return 0
    uid=${ent%%:*}; home=${ent##*:}; w=""
    [ "$uid" = 0 ] && w="$w root"
    gn=" $(id -Gn "$nm" 2>/dev/null) "; gi=" $(id -G "$nm" 2>/dev/null) "
    [ "$uid" = 0 ] && gn="" && gi=""   # root needs no group, rule or socket to be root
    for g in docker lxd disk; do case "$gn" in *" $g "*) w="$w group-$g" ;; esac; done
    # sudoers: a NOPASSWD rule for the user, one of its groups or ALL (aliases are not resolved)
    for sf in /etc/sudoers /etc/sudoers.d/*; do
        [ -r "$sf" ] && [ -f "$sf" ] || continue
        sed 's/#.*//' "$sf" 2>/dev/null | grep 'NOPASSWD' | awk '{ print $1 }'
    done | while read -r who; do
        case "$who" in "$nm"|ALL) echo sudo-nopasswd ;; %*) case "$gn" in *" ${who#%} "*) echo sudo-nopasswd ;; esac ;; esac
    done | head -n 1 | grep -q . && w="$w sudo-nopasswd"
    for sk in /var/run/docker.sock:docker-socket /run/docker.sock:docker-socket /run/podman/podman.sock:podman-socket \
              /run/containerd/containerd.sock:containerd-socket; do
        f=${sk%:*}
        [ -S "$f" ] || continue
        case " $w " in *" ${sk#*:} "*) continue ;; esac
        set -- $(ls -ln "$f" 2>/dev/null)
        m=$1; so=$3; sg=$4
        if { [ "$so" = "$uid" ] && [ "$(printf '%s' "$m" | cut -c3)" = w ]; } ||
           { case "$gi" in *" $sg "*) true ;; *) false ;; esac && [ "$(printf '%s' "$m" | cut -c6)" = w ]; } ||
           { [ "$uid" != 0 ] && [ "$(printf '%s' "$m" | cut -c9)" = w ]; }; then w="$w ${sk#*:}"; fi
    done
    if [ -n "$home" ] && [ "$home" != / ] && [ -d "$home" ]; then
        [ -e "$home/.aws/credentials" ] && w="$w aws-credentials"
        { [ -e "$home/.config/gcloud/application_default_credentials.json" ] || [ -e "$home/.config/gcloud/credentials.db" ]; } && w="$w gcloud-credentials"
        { [ -e "$home/.azure/msal_token_cache.json" ] || [ -e "$home/.azure/accessTokens.json" ]; } && w="$w azure-credentials"
        [ -e "$home/.kube/config" ] && w="$w kubeconfig"
        for k in id_rsa id_ed25519 id_ecdsa id_dsa; do [ -e "$home/.ssh/$k" ] && { w="$w ssh-private-key"; break; }; done
        { [ -e "$home/.pgpass" ] || [ -e "$home/.my.cnf" ]; } && w="$w database-credentials"
        grep -qs '"auth"' "$home/.docker/config.json" && w="$w registry-credentials"
    fi
    # what root runs or trusts that it can change: a file it may write, or replace in a directory it may write (no
    # sticky bit); an interpreter with a root-making capability it may run; a directory in root's PATH it may write
    if [ "$uid" != 0 ] && [ -n "${PRIVESC:-}" ]; then
        w="$w$(printf '%s\n' $PRIVESC | awk -F: -v u="$uid" -v g="$gi" '
            function bit(m, o, gr, a, b, c) {
                if (o == u) return substr(m, a, 1) != "-"
                if (index(g, " " gr " ")) return substr(m, b, 1) != "-"
                return substr(m, c, 1) != "-" }
            function wr(m, o, gr) { return bit(m, o, gr, 3, 6, 9) }
            function swap(m, o, gr) { return wr(m, o, gr) && bit(m, o, gr, 4, 7, 10) && substr(m, 10, 1) !~ /[tT]/ }
            NF != 7 { next }
            $1 == "cron" && (wr($2, $3, $4) || swap($5, $6, $7)) { k["writable-root-cron"] = 1 }
            $1 == "unit" && (wr($2, $3, $4) || swap($5, $6, $7)) { k["writable-root-unit"] = 1 }
            $1 == "auth" && (wr($2, $3, $4) || swap($5, $6, $7)) { k["writable-auth-files"] = 1 }
            $1 == "capx" && bit($2, $3, $4, 4, 7, 10) { k["cap-escalation"] = 1 }
            $1 == "path" && wr($2, $3, $4) { k["writable-root-path"] = 1 }
            END { for (x in k) printf " %s", x }')"
    fi
    # credentials of applications and services it can read (the file and its directory, by mode; ACLs are not read)
    if [ "$uid" != 0 ] && [ -n "${SECRETS:-}" ]; then
        w="$w$(printf '%s\n' $SECRETS | awk -F: -v u="$uid" -v g="$gi" '
            function ok(m, o, gr, a, b, c) {
                if (o == u) return substr(m, a, 1) != "-"
                if (index(g, " " gr " ")) return substr(m, b, 1) != "-"
                return substr(m, c, 1) != "-" }
            NF == 7 && ok($2, $3, $4, 2, 5, 8) && ok($5, $6, $7, 4, 7, 10) { k[$1] = 1 }
            END { if ("app" in k) printf " app-config-credentials"; if ("unit" in k) printf " unit-environment-secrets" }')"
    fi
    printf 'U\t%s\t%s\t%s\n' "$nm" "$uid" "${w# }"
}
if [ "${FV_EXPOSURE:-1}" != 0 ]; then
    meta exposure 1
    SECRETS="$(fs_scan /var/www /var/www/* /var/www/*/* /srv/www/* /srv/http /srv/* /srv/*/* /opt/* /opt/*/*) $(fs_units)"
    PRIVESC=$(pe_scan | awk '!s[$0]++' | cap 1000 privesc)
    meta fact.privesc "$(pe_host | tr '\n' ' ' | sed 's/ $//')"
    # a cloud VM whose metadata service hands any process on it the credentials of the VM's role
    dmi=$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/bios_vendor /sys/class/dmi/id/product_name \
              /sys/class/dmi/id/chassis_asset_tag 2>/dev/null | tr '\n' ' ')
    case "$dmi" in
        *"Amazon EC2"*) meta fact.cloud amazon ;;
        *"Google Compute Engine"*|*Google*) meta fact.cloud google ;;
        *7783-7084-3265-9085-8269-3286-77*) meta fact.cloud azure ;;
        *OracleCloud*) meta fact.cloud oracle ;;
        *"Alibaba Cloud"*) meta fact.cloud alibaba ;;
    esac  # this section ran: an empty listener list means none, not "not collected"
    LSN=""
    if have ss; then
        LSN=$(ss -lntup 2>/dev/null | awk 'NR > 1') || LSN=""
        [ -n "$LSN" ] || ! ss -lnt >/dev/null 2>&1 || LSN=" "   # ss works and nothing listens
        [ -n "$LSN" ] || warn "listeners: ss failed; read from /proc/net instead (no process names)" >&3
    fi
    if [ -n "$LSN" ]; then
        printf '%s\n' "$LSN" | awk 'NF'
    elif have netstat && ! have ss; then
        netstat -lntup 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ {
            p = ($1 ~ /^tcp/) ? $7 : $6; if ($1 ~ /^tcp/ && $6 != "LISTEN") next
            printf "%s LISTEN 0 0 %s *:* %s\n", ($1 ~ /^tcp/ ? "tcp" : "udp"), $4, p }'
    else
        [ -r /proc/net/tcp ] || failed listeners "neither ss nor /proc/net/tcp could be read" >&3
        for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
            [ -r "$f" ] || continue
            awk -v f="$f" 'function hex(s,  i, n) { n = 0; s = tolower(s)
                    for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
                    return n }
                NR != 1 { split($2, a, ":")
                if (f ~ /tcp/ && $4 != "0A") next; if (f ~ /udp/ && $4 != "07") next
                h = a[1]; addr = h
                if (length(h) == 8) addr = sprintf("%d.%d.%d.%d", hex(substr(h,7,2)), hex(substr(h,5,2)), hex(substr(h,3,2)), hex(substr(h,1,2)))
                else if (h == "00000000000000000000000000000000") addr = "::"
                else if (h == "00000000000000000000000001000000") addr = "::1"
                else addr = "v6:" h
                printf "%s LISTEN 0 0 %s:%d *:* -\n", (f ~ /tcp/ ? "tcp" : "udp"), addr, hex(a[2]) }' "$f" 2>/dev/null
        done
    fi | awk '{
        net = $1; loc = $5; proc = $0
        n = split(loc, parts, ":"); port = parts[n]; addr = substr(loc, 1, length(loc) - length(port) - 1)
        gsub(/^\[|\]$/, "", addr); sub(/%.*/, "", addr)
        pid = "-"; name = "-"
        if (match(proc, /pid=[0-9]+/)) pid = substr(proc, RSTART + 4, RLENGTH - 4)
        else if (match(proc, /[0-9]+\/[^ ]+/)) { split(substr(proc, RSTART, RLENGTH), q, "/"); pid = q[1]; name = q[2] }
        if (match(proc, /\(\("[^"]+"/)) name = substr(proc, RSTART + 3, RLENGTH - 4)
        sub(/:$/, "", name)
        all = ""; t = proc
        while (match(t, /pid=[0-9]+/)) { all = all (all == "" ? "" : ",") substr(t, RSTART + 4, RLENGTH - 4); t = substr(t, RSTART + RLENGTH) }
        if (all == "") all = pid
        key = net " " addr " " port
        if (!(key in seen) && port ~ /^[0-9]+$/) { seen[key] = 1; print net, addr, port, pid, all, name }
    }' | cap 300 listeners | { OWNED=""; FHUSERS=""; PPIDS=""; while read -r net addr port pid pids name; do
        exe="-"
        if [ "$pid" != "-" ] && [ -r "/proc/$pid/exe" ] || [ -L "/proc/$pid/exe" ]; then
            exe=$(readlink "/proc/$pid/exe" 2>/dev/null | clean | sed 's/[[:space:]]*$//')
            [ -z "$exe" ] && exe="-"
        fi
        own="-"
        case "$exe" in
            -|*" (deleted)") ;;  # a replaced binary still running: the package database no longer describes it
            *) case "$OWNED" in
                   *"|$exe="*) own=${OWNED#*"|$exe="}; own=${own%%"|"*} ;;
                   *) own=$(owner_of "$exe"); [ -z "$own" ] && own="-"; OWNED="$OWNED|$exe=$own|" ;;
               esac ;;
        esac
        # who handles its requests: a worker's user when a root master shares the socket with workers (nginx,
        # Apache), else the owner's
        un=-
        for q in $(printf '%s' "$pids" | tr ',' ' '); do
            id=$(awk '$1 == "Uid:" { print $3 }' "/proc/$q/status" 2>/dev/null)
            [ -n "$id" ] || continue
            un=$id
            [ "$id" = 0 ] || break
        done
        if [ "$un" = 0 ] && [ "$pid" != - ]; then
            # netstat names only the master: a worker of the same program it started tells who handles requests
            [ -n "$PPIDS" ] || PPIDS=$(fh_ppids)
            # (the name, not the executable: a worker that changed its user cannot be read through /proc/<pid>/exe)
            pc=$(printf '%s\n' "$PPIDS" | awk -v p="$pid" '$2 == p { print $3; exit }')
            for q in $(printf '%s\n' "$PPIDS" | awk -v p="$pid" -v c="$pc" '$1 == p && $3 == c { print $2 }' | cap 20 listeners.children); do
                id=$(awk '$1 == "Uid:" { print $3 }' "/proc/$q/status" 2>/dev/null)
                [ -n "$id" ] && [ "$id" != 0 ] && { un=$id; break; }
            done
        fi
        [ "$un" = - ] || { un=$(fh_name "$un"); FHUSERS="$FHUSERS $un"; }
        printf 'S\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$net" "$addr" "$port" "$exe" "$name" "$own" "$un"
    done
    for un in $(printf '%s\n' $FHUSERS | awk '!s[$0]++' | cap 50 foothold.users); do fh_user "$un"; done; }

    # the host firewall's filter table as iptables-save prints it (legacy and nft back ends: ufw and Docker rules too);
    # the server works out which listening ports it drops. Only as root, and only when the kernel already has the
    # tables (otherwise reading them would load them); 'none' when no netfilter table is loaded for a family.
    #   R begin iptables <4|6> / X <line> / R end
    if [ "$(id -u 2>/dev/null)" = 0 ] && [ "$IN_CONTAINER" = 0 ] && [ "${FV_FIREWALL:-1}" = 1 ]; then
        for fam in 4 6; do
            if [ "$fam" = 4 ]; then sv=iptables-save; mre='^(ip_tables|iptable_filter|nf_tables) '
            else sv=ip6tables-save; mre='^(ip6_tables|ip6table_filter|nf_tables) '; fi
            if ! grep -qsE "$mre" /proc/modules; then meta "fact.firewall.v$fam" none; continue; fi
            have "$sv" || continue
            # read before the block opens: a cut table is said before it, not inside it
            fw=$($TMO "$sv" 2>/dev/null | sed -n '/^\*filter/,/^COMMIT/p' | cap 20000 "firewall.v$fam" | tr '\t' ' ' | sed 's/^/X\t/')
            # no filter table at all from a loaded firewall: the read failed (nf_tables without the iptables layer,
            # a timeout); no block, so the firewall stays unknown instead of reading as 'accepts everything'
            if [ -z "$fw" ]; then failed "firewall.v$fam" "$sv returned no filter table"; continue; fi
            printf 'R\tbegin\tiptables\t%s\n' "$fam"
            [ -n "$fw" ] && printf '%s\n' "$fw"
            printf 'R\tend\n'
        done
    fi

    # network kernel modules: loaded, built in, blocked ("install <m> /bin/false"; a 'blacklist' line does not
    # stop autoloading), loadable, or absent
    if [ "$IN_CONTAINER" = 0 ]; then
        KREL=$(uname -r 2>/dev/null)
        MODCONF=$(ls /etc/modprobe.d/*.conf /run/modprobe.d/*.conf /lib/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf 2>/dev/null)
        NOLOAD=0
        [ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)" = 1 ] && NOLOAD=1
        # every module file of the running kernel, once: names with '-' as '_' (as /proc/modules spells them)
        KOS=$(find "/lib/modules/$KREL" -name '*.ko*' 2>/dev/null | sed 's|.*/||; s|\.ko.*||' | tr - _)
        BUILTIN=$(sed 's|.*/||; s|\.ko.*||' "/lib/modules/$KREL/modules.builtin" 2>/dev/null | tr - _)
        # no module tree for the running kernel (a custom or vendor kernel, a container's view): a module not
        # loaded is then unknown, not absent
        KUNK=0
        if [ -z "$KOS" ] && [ -z "$BUILTIN" ]; then KUNK=1; failed kmod "no module files for kernel $KREL under /lib/modules"; fi
        # protocol modules a socket() autoloads, then network code loaded only when the host is set up to use it
        for m in sctp dccp tipc rds libceph ceph rbd x25 batman_adv drbd nvmet_tcp nvmet_rdma nvme_tcp nvme_rdma \
                 ib_core ib_isert ib_srpt rdma_rxe siw rtrs_core rtrs_server rtrs_client rnbd_server rnbd_client usbip_core ocfs2 dlm vxlan ip_vs geneve l2tp_core openvswitch \
                 nfsd ksmbd cifs wireguard; do
            st=absent
            mre=$(printf '%s' "$m" | sed 's/_/[-_]/g')
            if grep -qs "^$m " /proc/modules; then st=loaded
            elif printf '%s\n' "$BUILTIN" | grep -qx "$m"; then st=builtin
            elif [ "$NOLOAD" = 1 ]; then st=blocked
            elif [ -n "$MODCONF" ] && grep -qsE "^[[:space:]]*install[[:space:]]+$mre[[:space:]]+/(usr/)?s?bin/(false|true)" $MODCONF; then st=blocked
            elif [ "$KUNK" = 1 ]; then st=unknown
            elif printf '%s\n' "$KOS" | grep -qx "$m"; then
                st=loadable
                [ -n "$MODCONF" ] && grep -qsE "^[[:space:]]*blacklist[[:space:]]+$mre([[:space:]]|\$)" $MODCONF && st=loadable-blacklisted
            fi
            meta "fact.kmod.$m" "$st"
        done
    fi

    # targets of one nginx *_pass directive in a configuration body ($2): host:port, unix:path, 'variable' (set at
    # run time) or 'unresolved'; an upstream name is resolved to its servers, a scheme's default port is filled in
    ng_pass() {
        for t in $(printf '%s\n' "$2" | tr ';{}' '\n\n\n' |
                   sed -n "s/^[[:space:]]*$1[[:space:]]\{1,\}\([^[:space:]]*\)[[:space:]]*\$/\1/p" | sort -u | cap 200 nginx.pass_targets); do
            dp=80
            case "$t" in https://* | grpcs://*) dp=443 ;; esac
            t=${t#*://}
            case "$t" in
                *\$*) echo variable; continue ;;
                unix:*:/*) printf '%s\n' "${t%:/*}"; continue ;;
                unix:*) printf '%s\n' "$t"; continue ;;
            esac
            t=${t%%/*}
            case "$t" in
                *:[0-9]*) printf '%s\n' "$t" ;;
                *[!A-Za-z0-9_.-]* | '') echo unresolved ;;
                *) found=""
                   for u in $(printf '%s\n' "$2" | tr '\n' ' ' |
                              sed -n "s/.*upstream[[:space:]]\{1,\}$t[[:space:]]*{\([^}]*\)}.*/\1/p" | tr ';' '\n' |
                              sed -n 's/^[[:space:]]*server[[:space:]]\{1,\}\([^[:space:]]*\).*/\1/p'); do
                       case "$u" in *:[0-9]* | unix:*) printf '%s\n' "$u" ;; *) printf '%s:80\n' "$u" ;; esac
                       found=1
                   done
                   [ -n "$found" ] || printf '%s:%s\n' "$t" "$dp" ;;
            esac
        done
    }

    # what nginx serves as files, and who may request it: 'DIR GATE' for each location that can serve files (and a
    # server block's own root when no 'location /' takes every request). DIR is the location's alias, or its root
    # (from the location, an enclosing one, the server block or http) joined with the URL prefix of the location or
    # of the prefix location it is nested in: 'location ^~ /.well-known/ { root /srv/site; }' serves
    # /srv/site/.well-known, not /srv/site. A relative root is taken from nginx's prefix ($2); 'variable' when it
    # is set at run time or the prefix is not known. Left out: exact (=) and named (@) locations, and those that
    # return, proxy (proxy_pass, uwsgi, scgi, grpc, memcached) or deny all; a server block that returns.
    # GATE is basic, request and/or allow (auth_basic, auth_request, allow + deny all) joined with '+', as nginx
    # resolves them for that location: its own setting, else the nearest enclosing one (auth_basic off and
    # auth_request off end it; allow/deny of its own replace the outer list). Otherwise 'open'. An allow list is
    # 'allow-spoofable' when the realip module trusts a client-supplied header from (nearly) any address
    # (set_real_ip_from 0.0.0.0/0, ::/0 or another prefix shorter than /8, /16 for IPv6) in the location, an
    # enclosing one, the server block or http: then anyone can name an allowed address.
    # Directives in http count for the server blocks of conf.d files too (read after nginx.conf, not inside it).
    # Directives outside every block come from a snippet for 'include': where it is included is not known, so they
    # are not counted (a realip trust is: it can only remove an allow list).
    ng_served() {
        printf '%s\n' "$1" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk -v pre="$2" -v route="${3:-}" '
            BEGIN { cur = 0 }
            function path(v) { gsub(/["\047]/, "", v)
                if (v ~ /[$]/) return "variable"
                if (v !~ /^\//) { if (pre == "") return "variable"; v = pre "/" v }
                sub(/\/+$/, "", v); return (v == "" ? "/" : v) }
            function gate(x,   j, b, r, a, s, g) {
                b = ""; r = ""; a = ""; s = 0
                for (j = x + 0; ; j = par[j] + 0) {
                    if (b == "" && (j in ab)) b = ab[j]
                    if (r == "" && (j in ar)) r = ar[j]
                    if (a == "" && (j in acc)) a = ((j in dn) && !(j in aa)) ? ((j in al_) ? "allow" : "none") : "open"
                    if (j in rb) s = 1
                    if (j == 0) break }
                if (a == "none") return "-"
                g = ""
                if (b == "on") g = g "+basic"
                if (r == "on") g = g "+request"
                if (a == "allow") g = g (s ? "+allow-spoofable" : "+allow")
                return (g == "" ? "open" : substr(g, 2)) }
            function eroot(x,   j) { for (j = x + 0; ; j = par[j] + 0) { if (j in rt) return rt[j]; if (j == 0) return "" } }
            function pfx(x,   j) { for (j = x; j; j = par[j]) if (ty[j] == "location" && lk[j] == "prefix") return ur[j]; return "" }
            function srv(x,   j) { for (j = x; j; j = par[j]) if (ty[j] == "server") return j; return 0 }
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { n++; par[n] = cur; ty[n] = pend; ur[n] = puri; lk[n] = pkind; if (pend == "location" && pstop) sp[n] = 1
                       if (pend == "location" && pkind == "prefix" && puri == "/" && ty[cur] == "server") all[cur] = 1
                       cur = n; st = ""; pend = ""; next }
            t == "}" { cur = par[cur]; st = ""; pend = ""; next }
            t == ";" { c = split(st, w, /[[:space:]]+/); k = w[1]; v = w[2]; gsub(/["\047]/, "", v)
                       x = (ty[cur] == "http" || ty[cur] == "") ? 0 : cur
                       if (ty[cur] == "" && k != "set_real_ip_from") { st = ""; pend = ""; next }  # a snippet for include
                       if (k == "root" && c == 2) rt[x] = path(w[2])
                       if (k == "alias" && c == 2) ali[x] = path(w[2])
                       if (k == "auth_basic") ab[x] = (v == "off" ? "off" : "on")
                       if (k == "auth_request") ar[x] = (v == "off" ? "off" : "on")
                       if (k == "allow" || k == "deny") { acc[x] = 1
                           if (k == "deny" && v == "all") dn[x] = 1
                           if (k == "allow") { al_[x] = 1; if (v == "all") aa[x] = 1 } }
                       if (k == "set_real_ip_from" && v ~ /\/[0-9]+$/) { pl = v; sub(/.*\//, "", pl)
                           if ((v ~ /:/) ? (pl + 0 < 16) : (pl + 0 < 8)) rb[x] = 1 }
                       if (k == "return" || k == "internal" || k ~ /^(proxy|uwsgi|scgi|grpc|memcached)_pass$/) gone[x] = 1
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t)
              if (st == "server" || st == "http") pend = st
              else if (st ~ /^location[[:space:]]/) { c = split(st, q, /[[:space:]]+/); pend = "location"
                  if (c == 2) { pkind = "prefix"; puri = q[2] } else { pkind = q[2]; puri = q[c] }
                  gsub(/["\047]/, "", puri)
                  pstop = (pkind == "^~"); if (pstop) pkind = "prefix"
                  if (puri ~ /^@/) pkind = "named" }
              else pend = "other" }
            END { if (route != "") {
                      # the routing table for ng_route: D SERVER OUTCOME ROOT GATE for the server block itself, then
                      # L SERVER KIND OUTCOME root|alias PATH GATE URI for each location in order (named ones left out)
                      for (i = 1; i <= n; i++) {
                          if (ty[i] == "server") { r = eroot(i); g = gate(i)
                              print "D", i, ((i in gone) || g == "-") ? "refuse" : "serve", (r == "" ? "-" : r), g }
                          if (ty[i] != "location" || lk[i] == "named") continue
                          g = gate(i); o = ((i in gone) || (srv(i) in gone) || g == "-") ? "refuse" : "serve"
                          if (i in ali) { t = "alias"; r = ali[i] } else { t = "root"; r = eroot(i); if (r == "") r = "-" }
                          print "L", srv(i), (lk[i] == "prefix" ? ((i in sp) ? "^~" : "p") : lk[i]), o, t, r, g, ur[i] }
                      exit }
                  for (i = 1; i <= n; i++) {
                      if (ty[i] == "server" && !(i in gone) && !(i in all)) { r = eroot(i)
                          if (r != "") { g = gate(i); if (g != "-") print r, g } }
                      if (ty[i] != "location" || lk[i] == "=" || lk[i] == "named" || (i in gone) || (srv(i) in gone)) continue
                      if (i in ali) d = ali[i]
                      else { r = eroot(i); if (r == "") continue
                             u = pfx(i); sub(/\/+$/, "", u)
                             d = (r == "variable" || u == "") ? r : (r == "/" ? u : r u) }
                      g = gate(i); if (g != "-") print d, g } }' | sort -u
    }

    # which files nginx hands out as themselves: on stdin the routing table (ng_served ... route, server ids made
    # unique per configuration) and then 'F KIND PATH DOT' for each file found (DOT: deny, mixed or open, from the
    # server blocks' dot-file rules); out 'KIND STATE PATH WHY...' per file. A file handed out also gets the gate
    # of the location that serves it: gate-open, or gate-basic, gate-request, gate-allow, gate-allow-spoofable
    # (the weakest when several URLs serve it; none for a file no server block maps). For every URL a server block maps the file to,
    # the location is chosen as nginx does: an exact match, else the longest prefix (^~ stops there), else the first
    # regex that matches, else that prefix, else the server block itself. The file is served when that location
    # serves files (no return, proxy, internal or deny all) from the root or alias that leads back to the same file.
    # A regex awk cannot read ((?i), backreferences) makes the answer unknown; a lookaround is dropped, and a match
    # of what is left makes it unknown. A file no server block maps is judged as served.
    ng_route() {
        awk '
            function sq(p) { while (p ~ /\/\//) gsub(/\/\//, "/", p); return p }
            function under(f, d) { return d != "-" && d != "variable" && (d == "/" || index(f, d "/") == 1) }
            function rel(f, d) { return (d == "/") ? f : substr(f, length(d) + 1) }
            function ere(r,   o, i, c, n, inb, first, nx, dep, sk) {
                o = ""; inb = 0; n = length(r); dep = 0; loose = 0
                for (i = 1; i <= n; i++) { c = substr(r, i, 1)
                    if (c == "\\") { i++; nx = substr(r, i, 1)
                        if (nx == "d") o = o (inb ? "0-9" : "[0-9]")
                        else if (nx == "w") o = o (inb ? "A-Za-z0-9_" : "[A-Za-z0-9_]")
                        else if (nx == "s") o = o (inb ? "[:space:]" : "[[:space:]]")
                        else if (nx == "" || nx ~ /[A-Za-z0-9\\^]/ || nx == "]" || (inb && nx == "-")) return ""
                        else o = o (inb ? nx : "[" nx "]")
                        first = 0; continue }
                    if (inb) { if (c == "]" && !first) inb = 0; first = 0; o = o c; continue }
                    if (c == "[") { inb = 1; first = 1; o = o c; if (substr(r, i + 1, 1) == "^") { o = o "^"; i++ }; continue }
                    if (c == "(" && substr(r, i + 1, 1) == "?") {
                        nx = substr(r, i + 2, 1)
                        if (nx == ":") { i += 2; dep++; o = o c; continue }
                        if (nx == "!" || nx == "=" || nx == "<") {          # a lookaround: dropped, the rest is wider
                            sk = 1; i += 2
                            while (sk && i < n) { i++; c = substr(r, i, 1)
                                if (c == "\\") i++; else if (c == "(") sk++; else if (c == ")") sk-- }
                            if (sk) return ""
                            loose = 1; continue }
                        return "" }
                    if (c == "(") dep++
                    if (c == ")" && --dep < 0) return ""
                    o = o c }
                return (inb || dep) ? "" : o }
            function serves(s, m, url, f,   u) {
                sg = lg[s, m]
                if (lo[s, m] != "serve" || lp[s, m] == "-") return "on"
                if (lp[s, m] == "variable") return "unknown"
                if (lt[s, m] == "alias") { if (lk[s, m] ~ /^~/) return "unknown"
                    u = lu[s, m]; return (sq(lp[s, m] "/" substr(url, length(u) + 1)) == f) ? "off" : "on" }
                return (sq(lp[s, m] url) == f) ? "off" : "on" }
            function route(s, url, f,   m, k, best, bl, unk, r) {
                best = 0; bl = -1
                for (m = 1; m <= nl[s]; m++) { k = lk[s, m]
                    if (k == "=" && lu[s, m] == url) return serves(s, m, url, f)
                    if ((k == "p" || k == "^~") && index(url, lu[s, m]) == 1 && bl < length(lu[s, m])) { best = m; bl = length(lu[s, m]) } }
                if (!best || lk[s, best] != "^~") {
                    unk = 0
                    for (m = 1; m <= nl[s]; m++) { k = lk[s, m]
                        if (k != "~" && k != "~*") continue
                        if (lbad[s, m] == 2) { unk = 1; continue }
                        if ((k == "~*" ? tolower(url) : url) ~ lre[s, m]) {
                            if (lbad[s, m]) { unk = 1; continue }
                            r = serves(s, m, url, f); return unk ? "unknown" : r } }
                    if (unk) return "unknown" }
                if (best) return serves(s, best, url, f)
                sg = dg[s]
                return (ds[s] == "serve" && dr[s] != "-" && dr[s] != "variable" && sq(dr[s] url) == f) ? "off" : "on" }
            function decide(f,   s, m, nu, c, r, res, any, u) {
                res = ""; any = 0; fg = ""
                for (s in dr) { nu = 0
                    if (under(f, dr[s])) cand[++nu] = rel(f, dr[s])
                    for (m = 1; m <= nl[s]; m++) {
                        if (lt[s, m] == "root" && under(f, lp[s, m])) cand[++nu] = rel(f, lp[s, m])
                        if (lt[s, m] == "alias" && lk[s, m] !~ /^~/ && under(f, lp[s, m])) { u = lu[s, m]
                            cand[++nu] = sq(u "/" rel(f, lp[s, m])) } }
                    for (c = 1; c <= nu; c++) { any = 1; r = route(s, cand[c], f)
                        if (r == "off" && (fg == "" || sg == "open")) fg = sg
                        if (r == "off") res = "off"
                        if (r == "unknown" && res != "off") res = "unknown" } }
                if (!any) { fg = "-"; return "off" }
                if (res == "off") return "off"
                return (res == "" ? "on" : res) }
            $1 == "D" { ds[$2] = $3; dr[$2] = $4; dg[$2] = $5; next }
            $1 == "L" { m = ++nl[$2]; lk[$2, m] = $3; lo[$2, m] = $4; lt[$2, m] = $5; lp[$2, m] = $6; lg[$2, m] = $7
                        lu[$2, m] = $8
                        if ($3 == "~" || $3 == "~*") { e = ere($8); lre[$2, m] = ($3 == "~*") ? tolower(e) : e
                            lbad[$2, m] = (e == "") ? 2 : loose }
                        next }
            $1 == "F" { r = decide($3); k = $2; dot = ($2 ~ /^(git|env|svn|hg|dsstore)$/)
                        if (dot && $4 == "deny") v = "on dotfiles-denied"
                        else if (r == "on") v = "on refused-by-location"
                        else if (r == "unknown") v = "unknown location-unreadable"
                        else if (dot) v = ($4 == "mixed") ? "unknown dotfiles-denied-in-some" : "off dotfiles-served"
                        else v = "off served"
                        if (v ~ /^off/ && fg != "-") { g = (fg == "") ? "open" : fg; gsub(/\+/, " gate-", g); v = v " gate-" g }
                        sub(/ /, " " $3 " ", v)
                        print k, v }'
    }

    # what a server block shows anyone: 'ROOT autoindex' when it lists directories (autoindex on in it, any of its
    # locations or http), 'ROOT status' when a location answers stub_status with no allow/deny, auth_basic or
    # auth_request of its own or of the server block. ROOT is the block's first root, '-' when it declares none.
    ng_leaks() {
        printf '%s\n' "$1" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk '
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { d++; if (pend == "server") { n++; sd[d] = n }
                       if (pend == "location") { nl++; ld[d] = nl }
                       pend = ""; st = ""; next }
            t == "}" { if (d in ld) { l = ld[d]; if (lst[l] && !lpr[l]) stat[lsv[l]] = 1; delete ld[d] }
                       delete sd[d]; d--; st = ""; next }
            t == ";" { cur = 0; loc = 0
                       for (i = d; 0 < i; i--) { if (!loc && (i in ld)) loc = ld[i]; if (i in sd) { cur = sd[i]; break } }
                       c = split(st, w, /[[:space:]]+/); k = w[1]; v = w[2]; gsub(/["\047]/, "", v)
                       prot = (k == "deny" && v == "all") || ((k == "auth_basic" || k == "auth_request") && v != "off")
                       if (k == "autoindex" && v == "on") { if (cur) ai[cur] = 1; else gai = 1 }
                       if (loc) { lsv[loc] = cur; if (k == "stub_status") lst[loc] = 1; if (prot) lpr[loc] = 1 }
                       else if (cur && prot) spr[cur] = 1
                       if (cur && !loc && k == "root" && c == 2 && !(cur in rt)) { sub(/\/+$/, "", v); rt[cur] = (v == "" ? "/" : v) }
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t)
              if (st == "server") pend = "server"; else if (st ~ /^location[[:space:]]/) pend = "location"; else pend = "" }
            END { for (i = 1; i <= n; i++) { r = (i in rt) ? rt[i] : "-"
                      if (gai || (i in ai)) print r, "autoindex"
                      if ((i in stat) && !(i in spr)) print r, "status" } }'
    }

    # locations that refuse PHP scripts (deny all, return 403/404): their patterns, as extended regular expressions.
    # A location nested in a prefix location is prefixed with it. Patterns awk cannot read ((?...) groups) are left out.
    ng_phpdeny() {
        printf '%s\n' "$1" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk '
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { d++; if (pend != "") { lp[d] = pend; lr[d] = prx } pend = ""; st = ""; next }
            t == "}" { delete lp[d]; delete lr[d]; d--; st = ""; next }
            t == ";" { if ((d in lp) && (st ~ /^deny[[:space:]]+all$/ || st ~ /^return[[:space:]]+40[34]/) && tolower(lp[d]) ~ /php/)
                           print lp[d]
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t)
              if (st ~ /^location[[:space:]]/) {
                  c = split(st, q, /[[:space:]]+/); v = q[c]; gsub(/["\047]/, "", v)
                  rx = (q[2] == "~" || q[2] == "~*")
                  if (!rx) { gsub(/[.]/, "[.]", v); v = "^" v }
                  if ((d in lp) && !lr[d] && rx) v = lp[d] ".*" v
                  pend = (v ~ /\(\?/) ? "" : v; prx = rx }
              else pend = "" }'
    }

    # locations that hand requests to PHP (fastcgi_pass in them, or in an if inside them): 'ROOT<TAB>PATTERN', the
    # directory that location serves and the paths it takes, as an extended regular expression ('.' when it cannot
    # be read: a (?...) group, or an alias). A webroot whose server block has none never runs a .php file put there.
    ng_phpexec() {
        printf '%s\n' "$1" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk -v pre="$2" '
            function path(v) { gsub(/["\047]/, "", v)
                if (v ~ /[$]/) return "variable"
                if (v !~ /^\//) { if (pre == "") return "variable"; v = pre "/" v }
                sub(/\/+$/, "", v); return (v == "" ? "/" : v) }
            function eroot(x,   j) { for (j = x + 0; ; j = par[j] + 0) { if (j in rt) return rt[j]; if (j == 0) break }
                return (pre == "") ? "variable" : path(pre "/html") }
            BEGIN { cur = 0 }
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { n++; par[n] = cur; ty[n] = pend
                       if (pend == "location") { lp[n] = ppat; lx[n] = prx
                           for (j = cur; j; j = par[j]) if (ty[j] == "location") { if (!lx[j] && prx && lp[n] != ".") lp[n] = lp[j] ".*" lp[n]; break } }
                       cur = n; st = ""; pend = ""; next }
            t == "}" { cur = par[cur]; st = ""; pend = ""; next }
            t == ";" { c = split(st, w, /[[:space:]]+/); k = w[1]
                       x = (ty[cur] == "http" || ty[cur] == "") ? 0 : cur
                       if (k == "root" && c == 2) rt[x] = path(w[2])
                       if (k == "alias" && c == 2) { rt[x] = path(w[2]); al[x] = 1 }
                       if (k == "fastcgi_pass")
                           for (j = cur; j; j = par[j]) if (ty[j] == "location") {
                               p = lp[j]; sv = 0; for (i = cur; i; i = par[i]) { if (i in al) p = "."; if (ty[i] == "server") sv = 1 }
                               print (sv ? eroot(cur) : "variable") "\t" p; break }   # a snippet included elsewhere: root unknown
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t)
              if (st == "server" || st == "http" || st == "if" || st ~ /^if[[:space:]]*\(/) pend = (st == "server" || st == "http") ? st : "if"
              else if (st ~ /^location[[:space:]]/) {
                  c = split(st, q, /[[:space:]]+/); v = q[c]; gsub(/["\047]/, "", v)
                  prx = (q[2] == "~" || q[2] == "~*")
                  if (!prx) { gsub(/[.]/, "[.]", v); v = "^" v; if (q[2] == "=") v = v "$" }
                  ppat = (v ~ /\(\?/) ? "." : v; pend = "location" }
              else pend = "other" }' | awk '!s[$0]++'
    }

    # nginx: features enabled anywhere in its configuration (sites-available and backups excluded: not loaded)
    NGCONF=""
    NGPRE=""
    for b in $(for d in $(probe_dirs); do [ -x "$d/nginx" ] && printf '%s\n' "$d/nginx"; done | awk '!s[$0]++'); do
        v=$($TMO "$b" -V </dev/null 2>&1)
        c=$(printf '%s\n' "$v" | sed -n 's/.*--conf-path=\([^ ]*\).*/\1/p' | head -n 1)
        p=$(printf '%s\n' "$v" | sed -n 's/.*--prefix=\([^ ]*\).*/\1/p' | head -n 1)
        [ -n "$c" ] || continue
        NGCONF="$NGCONF $c"
        NGPRE="$NGPRE $c=${p:-/usr/local/nginx}"   # relative paths in the configuration are taken from here
    done
    NGF=""
    NGDIRS=""
    NGFILES=0
    NGFCGI=""
    NGUP=""
    NGPROXY=""
    NGROOTS=""
    NGSERVED=""
    NGSTATIC=""
    NGROUTE=""
    NGCI=0
    NGDOT=""
    NGGATE=""
    NGLEAK=""
    NGPHPDENY=""
    NGPHPEXEC=""
    NGTOK=""
    for c in $NGCONF /etc/nginx/nginx.conf /usr/local/nginx/conf/nginx.conf; do
        [ -r "$c" ] || continue
        d=${c%/*}
        case " $NGDIRS " in *" $d "*) continue ;; esac
        NGDIRS="$NGDIRS $d"
        # -L: Debian's sites-enabled/ holds symlinks into sites-available/ (read through the link, not directly)
        cfg=$(find -L "$d" -type f ! -path '*/sites-available/*' ! -name '*.dpkg-*' ! -name '*~' ! -name '*.bak' \
                   ! -name '*.orig' ! -name '*.disabled' 2>/dev/null)
        n=$(printf '%s\n' "$cfg" | awk 'NF' | wc -l)
        if [ "$n" -gt 500 ]; then
            trunc nginx.conf 500 "$n" "$d"
            cfg=$(printf '%s\n' "$cfg" | head -n 500)
            NGUP="$NGUP incomplete"; NGFCGI="$NGFCGI unresolved"; NGPROXY="$NGPROXY unresolved"
            NGSERVED="$NGSERVED variable"; NGSTATIC="$NGSTATIC variable"
        fi
        [ -n "$cfg" ] || continue
        # shellcheck disable=SC2086
        u=$(unreadable "$d" $cfg)
        if [ "$u" -gt 0 ]; then
            failed nginx.conf "$u configuration files or directories under $d not readable by $(id -un 2>/dev/null)"
            NGUP="$NGUP incomplete"; NGFCGI="$NGFCGI unresolved"; NGPROXY="$NGPROXY unresolved"
            NGSERVED="$NGSERVED variable"; NGSTATIC="$NGSTATIC variable"
        fi
        NGFILES=$((NGFILES + $(printf '%s\n' "$cfg" | wc -l)))
        # shellcheck disable=SC2086
        body=$(sed 's/#.*//' $cfg 2>/dev/null)
        printf '%s\n' "$body" | grep -qE 'listen[^;]*[[:space:]]http2|^[[:space:]]*http2[[:space:]]+on' && NGF="$NGF http2"
        printf '%s\n' "$body" | grep -qE 'listen[^;]*[[:space:]]quic|^[[:space:]]*http3[[:space:]]+on' && NGF="$NGF http3"
        printf '%s\n' "$body" | grep -qE '^[[:space:]]*mail[[:space:]]*\{' && NGF="$NGF mail"
        printf '%s\n' "$body" | grep -qE '^[[:space:]]*mirror[[:space:]]+[^o[:space:]]' && NGF="$NGF mirror"
        printf '%s\n' "$body" | grep -qE '^[[:space:]]*ssi[[:space:]]+on' && NGF="$NGF ssi"
        # does it name its version in the Server header and error pages: server_tokens per server block, from the
        # block or else http (on unless set off); 'some' when a location of the block sets it otherwise
        NGTOK="$NGTOK $(printf '%s\n' "$body" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk '
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { d++; if (pend == "server") { n++; sd[d] = n } pend = ""; st = ""; next }
            t == "}" { delete sd[d]; d--; st = ""; next }
            t == ";" { split(st, w, /[[:space:]]+/)
                       if (w[1] == "server_tokens") { v = (w[2] == "off") ? "off" : "on"; cur = 0; inner = 0
                           for (i = d; 0 < i; i--) if (i in sd) { cur = sd[i]; inner = (i < d); break }
                           if (!cur) g = v; else if (inner) lv[cur] = lv[cur] " " v; else sv[cur] = v }
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t); pend = (st == "server") ? "server" : "" }
            END { for (i = 1; i <= n; i++) { e = (i in sv) ? sv[i] : (g != "" ? g : "on")
                      x = lv[i]; gsub(e, "", x); gsub(/ /, "", x); print (x == "" ? e : "some") } }' | tr '\n' ' ')"
        # document roots: where application profiles look for sites (a root set from a variable cannot be read)
        NGROOTS="$NGROOTS $(printf '%s\n' "$body" | tr ';{}' '\n\n\n' |
                             sed -n 's/^[[:space:]]*root[[:space:]]\{1,\}\([^$[:space:]]*\)[[:space:]]*$/\1/p' |
                             sort -u | cap 200 nginx.doc_roots | tr '\n' ' ')"
        # what nginx serves: the directories its locations serve files from (ng_served), and a script path fixed in
        # fastcgi_param SCRIPT_FILENAME; 'variable' when one is set at run time (then no site can be ruled out)
        pre=$(printf '%s\n' $NGPRE | awk -v c="$c" 'index($0, c "=") == 1 { print substr($0, length(c) + 2); exit }')
        served=$(ng_served "$body" "$pre")
        NGCI=$((NGCI + 1))
        NGROUTE="$NGROUTE
$(ng_served "$body" "$pre" route | awk -v ci="$NGCI" '{ $2 = ci "." $2; print }')"
        NGSTATIC="$NGSTATIC $(printf '%s\n' "$served" | awk 'NF { print $1 }' | tr '\n' ' ')"
        NGGATE="$NGGATE $(printf '%s\n' "$served" | awk '$1 != "variable" && NF' | tr ' ' '=' | tr '\n' ' ')"
        NGSERVED="$NGSERVED $(printf '%s\n' "$served" | awk 'NF { print $1 }' | tr '\n' ' ') $(printf '%s\n' "$body" | tr ';{}' '\n\n\n' | awk '
            $1 == "fastcgi_param" && toupper($2) == "SCRIPT_FILENAME" { v = $3; gsub(/["\047]/, "", v)
                if (v ~ /^[$](document_root|realpath_root)/) next
                if (v ~ /[$]/ || v !~ /^\//) print "variable"; else { sub(/\/[^\/]*$/, "", v); print (v == "" ? "/" : v) } }' |
            sort -u | cap 300 nginx.script_dirs | tr '\n' ' ')"
        # where nginx hands requests on: FastCGI targets (an upstream name is resolved to its servers), and
        # whether it proxies at all (a pure reverse proxy runs no local application code)
        for t in $(printf '%s\n' "$body" | sed -n 's/.*fastcgi_pass[[:space:]]\{1,\}\([^;[:space:]]*\).*/\1/p' | sort -u); do
            case "$t" in
                unix:* | */* | *:[0-9]*) NGFCGI="$NGFCGI $t" ;;
                \$*) NGFCGI="$NGFCGI variable" ;;  # set at run time: cannot be resolved here
                *[!A-Za-z0-9_.-]*) NGFCGI="$NGFCGI unresolved" ;;
                *) found=""
                   for u in $(printf '%s\n' "$body" | tr '\n' ' ' |
                              sed -n "s/.*upstream[[:space:]]\{1,\}$t[[:space:]]*{\([^}]*\)}.*/\1/p" | tr ';' '\n' |
                              sed -n 's/^[[:space:]]*server[[:space:]]\{1,\}\([^[:space:]]*\).*/\1/p'); do
                       NGFCGI="$NGFCGI $u"; found=1
                   done
                   [ -n "$found" ] || NGFCGI="$NGFCGI unresolved" ;;
            esac
        done
        for k in proxy uwsgi scgi grpc; do
            printf '%s\n' "$body" | grep -qE "(^|[[:space:];])${k}_pass[[:space:]]" || continue
            NGUP="$NGUP $k"
            NGPROXY="$NGPROXY $(ng_pass "${k}_pass" "$body" | tr '\n' ' ')"
        done
        printf '%s\n' "$body" | grep -qE '(^|[[:space:];])fastcgi_pass[[:space:]]' && NGUP="$NGUP fastcgi"
        NGLEAK="$NGLEAK $(ng_leaks "$body" | tr ' ' '=' | tr '\n' ' ')"
        NGPHPDENY="$NGPHPDENY
$(ng_phpdeny "$body")"
        NGPHPEXEC="$NGPHPEXEC
$(ng_phpexec "$body" "$pre")"
        # files whose name starts with a dot (.git, .env): does a server block refuse them all (a location for /. or
        # /\. alone, or followed by (?!...), * or .*, that denies all or returns 403/404; /\.ht refuses only .ht*)?
        # 'ROOT deny|open' for each root a server block declares
        NGDOT="$NGDOT
$(printf '%s\n' "$body" | awk '{ gsub(/[{};]/, "\n&\n"); print }' | awk '
            { t = $0; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t) }
            t == "" { next }
            t == "{" { d++; if (pend == "server") { n++; sd[d] = n }
                       if (pend == "dot") dl = d
                       pend = ""; st = ""; next }
            t == "}" { if (dl == d) dl = 0; d--; st = ""; next }
            t == ";" { if (dl && (st ~ /^deny[[:space:]]+all$/ || st ~ /^return[[:space:]]+40[34]/)) den[cur] = 1
                       if (cur && st ~ /^root[[:space:]]+[^$[:space:]]+$/) { v = st; sub(/^root[[:space:]]+/, "", v)
                           gsub(/["\047]/, "", v); sub(/\/+$/, "", v); rt[cur] = rt[cur] " " (v == "" ? "/" : v) }
                       st = ""; pend = ""; next }
            { st = (st == "" ? t : st " " t)
              if (st == "server") pend = "server"
              else if (st ~ /^location[[:space:]]/) { c = split(st, q, /[[:space:]]+/); gsub(/["\047]/, "", q[c])
                  pend = (q[c] ~ /^\^?\/(\\)?\.($|\(\?!|\.?\*)/) ? "dot" : "" }
              else pend = "" }
            { cur = 0; for (i = d; 0 < i; i--) if (i in sd) { cur = sd[i]; break } }
            END { for (i = 1; i <= n; i++) { c = split(rt[i], w, " ")
                      for (j = 1; j <= c; j++) print w[j], (i in den ? "deny" : "open") } }')"
    done
    if [ -n "$NGDIRS" ]; then
        meta fact.nginx.conf_dirs "${NGDIRS# }"
        meta fact.nginx.conf_files "$NGFILES"
        meta fact.nginx.features "$(printf '%s\n' $NGF | awk '!s[$0]++' | tr '\n' ' ' | sed 's/ $//')"
        # on (every server block shows it), off (none does), or some
        case " $NGTOK " in
            *" off "*) case " $NGTOK " in *" on "*|*" some "*) meta fact.nginx.server_tokens some ;;
                                           *) meta fact.nginx.server_tokens off ;; esac ;;
            *" some "*) meta fact.nginx.server_tokens some ;;
            *) meta fact.nginx.server_tokens on ;;
        esac
        meta fact.nginx.upstreams "$(printf '%s\n' $NGUP | awk 'NF && !s[$0]++' | tr '\n' ' ' | sed 's/ $//')"
        meta fact.nginx.fastcgi "$(printf '%s\n' $NGFCGI | awk 'NF && !s[$0]++' | cap 50 nginx.fastcgi | tr '\n' ' ' | sed 's/ $//')"
        # where it forwards requests (proxy, grpc, uwsgi, scgi): which local services and containers it exposes
        meta fact.nginx.roots "$(printf '%s\n' $NGSERVED | awk 'NF && !s[$0]++' | cap 300 nginx.roots | tr '\n' ' ' | sed 's/ $//')"
        # the sites' own directories and the two above them (a framework keeps .env next to public/)
        SECRETS="${SECRETS:-} $(fs_scan $(printf '%s\n' $NGSERVED $NGROOTS | awk 'NF && !s[$0]++ { d = $0; for (i = 0; i < 3 && d != ""; i++) { print d; sub(/\/[^\/]*$/, "", d) } }' | cap 300 secrets.web_dirs))"
        # who may request each root: ROOT=open, or =basic, =request, =allow joined with '+' (one entry per server block)
        meta fact.nginx.gates "$(printf '%s\n' $NGGATE | awk 'NF' | cap 300 nginx.gates | tr '\n' ' ' | sed 's/ $//')"
        meta fact.nginx.proxy "$(printf '%s\n' $NGPROXY | awk 'NF && !s[$0]++' | cap 100 nginx.proxy | tr '\n' ' ' | sed 's/ $//')"
    fi

    # files nobody meant to publish, in what nginx serves: a repository, an environment file, a database dump, a
    # backup or editor copy, a site archive, a phpinfo page, Adminer. Names only: no file is read except a phpinfo
    # candidate, for the call. Two levels deep, at most 50 a root.
    #   A webroot-<kind> <off|unknown|on> <path> <why>   (on: nginx answers its URL without it, ng_route; dot files:
    #   on also when every server block refuses names starting with a dot)
    if [ "${FV_WEBROOT:-1}" = 1 ]; then
        # what nginx itself shows: directory listings and its status page
        for l in $(printf '%s\n' $NGLEAK | awk 'NF && !s[$0]++' | cap 100 nginx.leaks); do
            case "${l##*=}" in
                autoindex) printf 'A\twebroot-autoindex\toff\t%s\tautoindex-on\n' "${l%=*}" ;;
                status) printf 'A\twebroot-status\toff\t%s\tstub-status-open\n' "${l%=*}" ;;
            esac
        done
        for r in $(printf '%s\n' $NGSTATIC | awk 'NF && !s[$0]++' | cap 100 webroot.dirs); do
            case "$r" in variable|/|/usr|/usr/*|/etc|/etc/*|/bin|/sbin|/lib*|/proc*|/sys*|/dev*|/var|/var/lib*|/home|/root|/opt|/srv|/tmp|/run*) continue ;; esac
            [ -d "$r" ] && ! [ -L "$r" ] || continue
            # the server blocks that declare this root: do they all refuse dot files?
            dot=$(printf '%s\n' "$NGDOT" | awk -v r="$r" '$1 == r || index(r, $1 "/") == 1 { s[$2] = 1 }
                    END { if (("deny" in s) && ("open" in s)) print "mixed"; else if ("deny" in s) print "deny"; else print "open" }')
            for dir in "$r" "$r"/*/; do
                dir=${dir%/}
                [ -d "$dir" ] && ! [ -L "$dir" ] || continue
                case "${dir##*/}" in node_modules|vendor|.git) [ "$dir" = "$r" ] || continue ;; esac
                for f in "$dir"/* "$dir"/.[!.]*; do
                    [ -e "$f" ] && ! [ -L "$f" ] || continue
                    b=${f##*/}; k=""
                    case "$b" in
                        .git) [ -f "$f/HEAD" ] && k=git ;;
                        .svn) { [ -f "$f/wc.db" ] || [ -f "$f/entries" ]; } && k=svn ;;
                        .hg) { [ -f "$f/requires" ] || [ -d "$f/store" ]; } && k=hg ;;
                        .DS_Store) [ -f "$f" ] && k=dsstore ;;
                        web.config) [ -f "$f" ] && k=webconfig ;;
                        .env|.env.local|.env.prod*|.env.dev*|.env.stag*|.env.test|.env.backup|.env.bak|.env.old) [ -f "$f" ] && k=env ;;
                        *.sql|*.sql.gz|*.sql.bz2|*.sql.xz|*.sql.zip|*.dump) [ -f "$f" ] && k=dump ;;
                        *.bak|*.old|*.orig|*.save|*.swp|*.swo|*~) [ -f "$f" ] && k=backup ;;
                        *.zip|*.tar|*.tar.gz|*.tgz|*.tar.bz2|*.tar.xz|*.7z|*.rar) [ -f "$f" ] && [ "$dir" = "$r" ] && k=archive ;;
                        phpinfo.php|info.php|php_info.php|pi.php|i.php|test.php) [ -f "$f" ] && grep -qs 'phpinfo[[:space:]]*(' "$f" && k=phpinfo ;;
                        adminer*.php) [ -f "$f" ] && k=adminer ;;
                    esac
                    [ -n "$k" ] || continue
                    printf 'F %s %s %s\n' "$k" "$f" "$dot"
                done
            done | cap 50 webroot.files
        done | { printf '%s\n' "$NGROUTE"; cat; } | ng_route | while read -r k v f w; do
            printf 'A\twebroot-%s\t%s\t%s\t%s\n' "$k" "$v" "$f" "$w"
        done
    fi

    # a proxy URL (one per line on stdin) as host:port, unix:path, 'variable' (the host is set at run time) or
    # 'unresolved'; a scheme's default port is filled in, a balancer name is skipped (its members are listed)
    px_url() {
        awk '{ t = $0; gsub(/"/, "", t); sub(/^proxy:/, "", t)
               if (t ~ /^unix:/) { sub(/[|].*/, "", t); print t; next }
               if (t !~ /^[A-Za-z0-9+.-]+:\/\//) { print "unresolved"; next }
               sch = tolower(t); sub(/:\/\/.*/, "", sch)
               h = t; sub(/^[^:]*:\/\//, "", h); sub(/\/.*/, "", h)
               if (sch == "balancer") next
               if (h ~ /[$%]/) { print "variable"; next }
               if (h == "") { print "unresolved"; next }
               if (h ~ /:[0-9]+$/) { print h; next }
               dp = (sch ~ /^(https|wss|h2)$/) ? 443 : (sch == "ajp") ? 8009 : (sch == "fcgi") ? 8000 : (sch == "scgi") ? 4000 : (sch == "uwsgi") ? 3031 : 80
               print h ":" dp }'
    }
    # Apache httpd: where mod_proxy forwards requests (ProxyPass, ProxyPassMatch, BalancerMember, a proxy: handler,
    # RewriteRule [P]); the *-available directories and backups are not loaded. Apache's own files sit at most two
    # levels down (conf-enabled/x.conf, conf.d/x.conf, conf/httpd.conf, conf/extra/x.conf): a deeper tree is a
    # copy left there (a site backup), and reading it would push the real files past the 500-file limit
    APDIRS=""
    APPROXY=""
    APFCGI=""
    APPHP=""
    for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf /usr/local/etc/apache24; do
        [ -d "$d" ] || continue
        cfg=$(find -L "$d" -maxdepth 2 \( -name logs -o -name modules -o -name run -o -name state \) -prune -o -type f \
                   ! -path '*/sites-available/*' ! -path '*/conf-available/*' ! -path '*/mods-available/*' ! -name '*.so' \
                   ! -name '*.dpkg-*' ! -name '*~' ! -name '*.bak' ! -name '*.orig' ! -name '*.disabled' -print 2>/dev/null)
        n=$(printf '%s\n' "$cfg" | awk 'NF' | wc -l)
        if [ "$n" -gt 500 ]; then
            trunc apache.conf 500 "$n" "$d"
            cfg=$(printf '%s\n' "$cfg" | head -n 500)
            APPROXY="$APPROXY unresolved"; APFCGI="$APFCGI unresolved"; APPHP="$APPHP unresolved"
        fi
        [ -n "$cfg" ] || continue
        APDIRS="$APDIRS $d"
        # shellcheck disable=SC2086
        u=$(unreadable "$d" $cfg)
        if [ "$u" -gt 0 ]; then
            failed apache.conf "$u configuration files or directories under $d not readable by $(id -un 2>/dev/null)"
            APPROXY="$APPROXY unresolved"; APFCGI="$APFCGI unresolved"; APPHP="$APPHP unresolved"
        fi
        # shellcheck disable=SC2086
        APPROXY="$APPROXY $(sed 's/^[[:space:]]*#.*//' $cfg 2>/dev/null | awk -v d="$d" '
            { k = tolower($1) }
            # a file included from outside the directory read here is not read: its targets are unknown
            k == "include" || k == "includeoptional" { f = $2; gsub(/"/, "", f); if (f ~ /^\// && index(f, d "/") != 1) print "unresolved" }
            k == "proxypass" || k == "proxypassmatch" { for (i = 2; i <= NF; i++) if ($i ~ /:\/\// || $i ~ /^"?unix:/) { print $i; break } }
            k == "balancermember" { print $2 }
            k == "sethandler" || k == "addhandler" { for (i = 2; i <= NF; i++) if ($i ~ /^"?proxy:/) print $i }
            k == "rewriterule" && tolower($NF) ~ /^\[(.*,)?p(,.*)?\]$/ { print $3 }' | cap 200 apache.proxy_lines | px_url | tr '\n' ' ')"
        # where it hands PHP requests: FastCGI targets (a proxy: handler or ProxyPassMatch to fcgi://, mod_fastcgi's
        # FastCgiExternalServer) as unix:PATH or HOST:PORT, and PHP loaded into Apache itself (mod_php: its branch
        # from libphpX.Y.so, its major version from libphpX.so, else 'default')
        # shellcheck disable=SC2086
        APFCGI="$APFCGI $(sed 's/^[[:space:]]*#.*//' $cfg 2>/dev/null | awk '
            { k = tolower($1) }
            k == "sethandler" || k == "addhandler" || k == "proxypassmatch" || k == "proxypass" {
                for (i = 2; i <= NF; i++) { t = $i; gsub(/"/, "", t); sub(/^proxy:/, "", t)
                    if (tolower(t) !~ /fcgi:\/\//) continue
                    if (t ~ /^unix:/) { sub(/[|].*/, "", t); print t; break }
                    sub(/^[^:]*:\/\//, "", t); sub(/\/.*/, "", t)
                    if (t ~ /[$%]/ || t == "") print "variable"; else print (t ~ /:[0-9]+$/ ? t : t ":8000"); break } }
            k == "fastcgiexternalserver" { for (i = 3; i < NF; i++) if ($i == "-socket") print "unix:" $(i + 1); else if ($i == "-host") print $(i + 1) }' |
            cap 50 apache.fastcgi_lines | tr '\n' ' ')"
        # shellcheck disable=SC2086
        APPHP="$APPHP $(sed 's/^[[:space:]]*#.*//' $cfg 2>/dev/null | awk 'tolower($1) == "loadmodule" && tolower($2) ~ /php/ {
                v = $3; gsub(/"/, "", v); sub(/.*\//, "", v)
                if (v ~ /^libphp[0-9]+(\.[0-9]+)?\.so$/) { sub(/^libphp/, "", v); sub(/\.so$/, "", v); print v } else print "default" }' |
            cap 10 apache.php_module_lines | tr '\n' ' ')"
    done
    if [ -n "$APDIRS" ]; then
        meta fact.apache.conf_dirs "${APDIRS# }"
        meta fact.apache.proxy "$(printf '%s\n' $APPROXY | awk 'NF && !s[$0]++' | cap 100 apache.proxy | tr '\n' ' ' | sed 's/ $//')"
        meta fact.apache.fastcgi "$(printf '%s\n' $APFCGI | awk 'NF && !s[$0]++' | cap 50 apache.fastcgi | tr '\n' ' ' | sed 's/ $//')"
        meta fact.apache.php_modules "$(printf '%s\n' $APPHP | awk 'NF && !s[$0]++' | cap 10 apache.php_modules | tr '\n' ' ' | sed 's/ $//')"
    fi
    # HAProxy: the servers of its backends; a server-template (names from DNS) or a destination set per request
    # cannot be resolved here
    HADIRS=""
    HAPROXY_T=""
    for d in /etc/haproxy /usr/local/etc/haproxy; do
        [ -d "$d" ] || continue
        cfg=$(find -L "$d" -type f -name '*.cfg' ! -name '*~' ! -name '*.bak' ! -name '*.orig' 2>/dev/null)
        n=$(printf '%s\n' "$cfg" | awk 'NF' | wc -l)
        if [ "$n" -gt 100 ]; then
            trunc haproxy.conf 100 "$n" "$d"
            cfg=$(printf '%s\n' "$cfg" | head -n 100)
            HAPROXY_T="$HAPROXY_T unresolved"
        fi
        [ -n "$cfg" ] || continue
        HADIRS="$HADIRS $d"
        # shellcheck disable=SC2086
        u=$(unreadable "$d" $cfg)
        if [ "$u" -gt 0 ]; then
            failed haproxy.conf "$u configuration files or directories under $d not readable by $(id -un 2>/dev/null)"
            HAPROXY_T="$HAPROXY_T unresolved"
        fi
        # shellcheck disable=SC2086
        HAPROXY_T="$HAPROXY_T $(sed 's/#.*//' $cfg 2>/dev/null | awk '
            { k = tolower($1) }
            k == "server" && 3 <= NF { a = $3; sub(/^ipv[46]@/, "", a)
                if (a ~ /^unix@/) { sub(/^unix@/, "", a); print "unix:" a }
                else if (a ~ /^\//) print "unix:" a
                else if (a ~ /[$]/) print "variable"
                else if (a ~ /^[A-Za-z0-9_.-]+:[0-9]+$/ || a ~ /^\[?[0-9A-Fa-f:]+\]?:[0-9]+$/) print a
                else print "unresolved" }
            k == "server-template" { print "unresolved" }
            (k == "http-request" || k == "tcp-request") && $0 ~ /set-dst/ { print "variable" }' | cap 200 haproxy.server_lines | tr '\n' ' ')"
    done
    if [ -n "$HADIRS" ]; then
        meta fact.haproxy.conf_dirs "${HADIRS# }"
        meta fact.haproxy.proxy "$(printf '%s\n' $HAPROXY_T | awk 'NF && !s[$0]++' | cap 100 haproxy.proxy | tr '\n' ' ' | sed 's/ $//')"
    fi

    # php-fpm pools: which PHP branch listens where (version|listen|up when the socket or port is bound now)
    fpm_pool() {   # VERSION FILE: the pools a php-fpm configuration file declares
        v=$1; f=$2
        pu=$(sed -n 's/^[[:space:]]*user[[:space:]]*=[[:space:]]*\([^[:space:];]*\).*/\1/p' "$f" 2>/dev/null | tail -n 1)
        for l in $(sed -n 's/^[[:space:]]*listen[[:space:]]*=[[:space:]]*\([^[:space:];]*\).*/\1/p' "$f" 2>/dev/null); do
            st=down
            case "$l" in
                /*) awk -v p="$l" '$NF == p { f = 1 } END { exit !f }' /proc/net/unix 2>/dev/null && st=up ;;
                *) pt=${l##*:}
                   awk -v p="$pt" 'NR != 1 && $4 == "0A" { split($2, a, ":"); if (a[2] == sprintf("%04X", p)) f = 1 }
                                   END { exit !f }' /proc/net/tcp /proc/net/tcp6 2>/dev/null && st=up ;;
            esac
            FPM="$FPM $v|$l|$st|${pu:--}"
        done
    }
    FPM=""
    for f in /etc/php/*/fpm/pool.d/*.conf /etc/php5/fpm/pool.d/*.conf /etc/php-fpm.d/*.conf /etc/opt/remi/php*/php-fpm.d/*.conf \
             /opt/remi/php*/root/etc/php-fpm.d/*.conf /etc/php[0-9]*/php-fpm.d/*.conf; do
        [ -r "$f" ] || continue
        case "$f" in
            /etc/php/*/fpm/*) v=${f#/etc/php/}; v=${v%%/*} ;;
            /etc/php5/fpm/*) v=5 ;;
            */remi/php*) v=${f#*/remi/php}; v=${v%%/*}; v=$(printf '%s' "$v" | sed 's/^\([0-9]\)\([0-9]\)$/\1.\2/') ;;
            /etc/php[0-9]*/php-fpm.d/*) v=${f#/etc/php}; v=${v%%/*}; v=$(printf '%s' "$v" | sed 's/^\([0-9]\)\([0-9]\)$/\1.\2/') ;;
            *) v=default ;;
        esac
        fpm_pool "$v" "$f"
    done
    # the php-fpm masters running now, as 'exe|config' ('-' when not readable: exe needs root, the command line
    # does not): which build's PHP answers FastCGI (a source build left on disk next to a newer one answers nothing)
    FPMM=""
    for d in /proc/[0-9]*; do
        read -r c 2>/dev/null < "$d/comm" || continue
        case "$c" in php-fpm*) ;; *) continue ;; esac
        cl=$(tr '\000' ' ' < "$d/cmdline" 2>/dev/null)
        case "$cl" in *"master process"*) ;; *) continue ;; esac
        cf=$(printf '%s\n' "$cl" | sed -n 's/.*master process (\([^ ()]*\)).*/\1/p')
        ex=$(readlink "$d/exe" 2>/dev/null | sed 's/ (deleted)$//')
        case "$ex" in *" "*|*"|"*) ex="" ;; esac
        FPMM="$FPMM ${ex:--}|${cf:--}"
    done
    # the pools of a php-fpm built from source (configuration outside /etc): from the configuration its master was
    # started with and the files it includes (a relative include is taken from the build's prefix), as
    # '@PREFIX|listen|state|user' (PREFIX: the build's install prefix, /opt/php-b for /opt/php-b/sbin/php-fpm)
    for m in $(printf '%s\n' $FPMM | awk 'NF && !s[$0]++' | cap 10 php.fpm_masters_read); do
        ex=${m%%|*}; cf=${m#*|}
        case "$cf" in /etc/*|-|'') continue ;; esac
        [ -r "$cf" ] || continue
        case "$cf" in */etc/*) pre=${cf%%/etc/*} ;; *) pre=${ex%/*}; pre=${pre%/sbin}; pre=${pre%/bin} ;; esac
        [ -n "$pre" ] && [ "$pre" != - ] || continue
        fpm_pool "@$pre" "$cf"
        for i in $(sed -n 's/^[[:space:]]*include[[:space:]]*=[[:space:]]*\([^[:space:];]*\).*/\1/p' "$cf" 2>/dev/null | cap 5 php.fpm_includes); do
            case "$i" in /*) ;; *) i="$pre/$i" ;; esac
            # shellcheck disable=SC2086
            for f in $i; do
                [ -r "$f" ] && [ "$f" != "$cf" ] && fpm_pool "@$pre" "$f"
            done
        done
    done
    [ -n "$FPMM" ] && meta fact.php.fpm_masters "$(printf '%s\n' $FPMM | awk 'NF && !s[$0]++' | cap 10 php.fpm_masters | tr '\n' ' ' | sed 's/ $//')"
    # what a foothold in a PHP pool gets: its user's (a pool runs as its own user, not the web server's)
    for pu in $(printf '%s\n' $FPM | awk -F '|' '$4 != "-" && $4 != "" && !s[$4]++ { print $4 }' | cap 20 foothold.pool_users); do fh_user "$pu"; done
    [ -n "$FPM" ] && meta fact.php.fpm_pools "$(printf '%s\n' $FPM | awk 'NF && !s[$0]++' | cap 50 php.fpm_pools | tr '\n' ' ' | sed 's/ $//')"
    # does PHP name its version in X-Powered-By (expose_php, On by default and in php.ini-production): per FPM
    # branch, php.ini then its conf.d in order, the last setting wins; 'VERSION=on|off'
    if [ -n "$FPM" ]; then
        XP=""
        for v in $(printf '%s\n' $FPM | awk -F '|' '$1 !~ /^@/ && !s[$1]++ { print $1 }' | cap 10 php.expose_php); do
            r=$(printf '%s' "$v" | tr -d .)
            case "$v" in
                default) xf="/etc/php.ini $(ls /etc/php.d/*.ini 2>/dev/null)" ;;
                *) xf="/etc/php/$v/fpm/php.ini $(ls /etc/php/"$v"/fpm/conf.d/*.ini 2>/dev/null) /etc/opt/remi/php$r/php.ini $(ls /etc/opt/remi/php"$r"/php.d/*.ini 2>/dev/null)" ;;
            esac
            x=on
            for f in $xf; do
                [ -r "$f" ] || continue
                w=$(sed -n 's/^[[:space:]]*expose_php[[:space:]]*=[[:space:]]*"\{0,1\}\([A-Za-z0-9]*\).*/\1/p' "$f" 2>/dev/null | tail -n 1)
                case "$w" in [Oo]ff|0|[Ff]alse|[Nn]o) x=off ;; [Oo]n|1|[Tt]rue|[Yy]es) x=on ;; esac
            done
            XP="$XP $v=$x"
        done
        meta fact.php.expose_php "${XP# }"
    fi
    # directories that a PHP pool's user can write under the root of a location handing requests to PHP (ng_phpexec),
    # where that location takes a .php file there and no location refuses it: a file put there (an upload, a plugin
    # flaw that writes) runs as code. A root no PHP location serves is static, whatever its permissions. The highest
    # such directories, at most 5 a root.
    #   A webroot-writable-php off <dir> php-user-writable php-executed
    case " ${NGUP:-} " in *" fastcgi "*) wp=1 ;; *) wp=0 ;; esac
    if [ "${FV_WEBROOT:-1}" = 1 ] && [ "$wp" = 1 ] && [ -n "$FPM" ]; then
        for pu in $(printf '%s\n' $FPM | awk -F '|' '$3 == "up" && $4 != "-" && $4 != "" && $4 != "root" && !s[$4]++ { print $4 }' | cap 10 webroot.writable_users); do
            pid=$(awk -F: -v n="$pu" '$1 == n { print $3; exit }' /etc/passwd 2>/dev/null)
            [ -n "$pid" ] || continue
            gx=""
            for g in $(id -G "$pu" 2>/dev/null); do gx="$gx -o ( -group $g -perm -0020 )"; done
            for r in $(printf '%s\n' "${NGPHPEXEC:-}" | awk -F '\t' 'NF == 2 && !s[$1]++ { print $1 }' | cap 100 webroot.writable_roots); do
                case "$r" in variable|/|/usr|/usr/*|/etc|/etc/*|/bin|/sbin|/lib*|/proc*|/sys*|/dev*|/var|/var/lib*|/home|/root|/opt|/srv|/tmp|/run*) continue ;; esac
                [ -d "$r" ] && ! [ -L "$r" ] || continue
                # shellcheck disable=SC2086
                find "$r" -maxdepth 4 -type d \( -name .git -o -name node_modules \) -prune -o -type d \
                     \( -perm -0002 -o \( -user "$pid" -perm -0200 \) $gx \) -print 2>/dev/null | cap 2000 webroot.writable_scan |
                    PATS=$NGPHPDENY EXEC=$(printf '%s\n' "$NGPHPEXEC" | awk -F '\t' -v r="$r" '$1 == r { print $2 }') awk -v r="$r" '
                        BEGIN { n = split(ENVIRON["PATS"], p, "\n"); m = split(ENVIRON["EXEC"], e, "\n") }   # (-v would eat backslashes)
                        { u = substr($0, length(r) + 1) "/x.php"; for (i = 1; i <= n; i++) if (p[i] != "" && tolower(u) ~ tolower(p[i])) next
                          for (i = 1; i <= m; i++) if (e[i] != "" && tolower(u) ~ tolower(e[i])) { print gsub(/\//, "/", u) "\t" $0; next } }' |
                    sort -n | cut -f2 |
                    awk '{ for (i in top) if (index($0 "/", top[i] "/") == 1) next; top[++k] = $0; print }' | cap 5 webroot.writable_top |
                    while read -r dir; do
                        printf 'A\twebroot-writable-php\toff\t%s\tphp-user-writable php-executed\n' "$dir"
                    done
            done
        done | awk '!s[$0]++' | cap 50 webroot.writable
    fi
fi

# ------------------------------------------------------------------ applications (profiles)
# Web applications are files, not packages. What an application looks like, where its version is written and
# where its extensions live comes from application profiles (data, not code: docs/app-profiles.md): the
# catalog the server sends in FV_APPS, plus /etc/fleetvuln/apps.d/*.app (the administrator's own profiles, and
# 'instance <app> <root>' lines declaring where an application lives). Only fixed extractors run; paths are
# relative to the site root and may not leave it. Read-only, bounded.
app_extract() {  # app_extract <kind> <file> <field>: a version (or title) as the application itself writes it
    case "$1" in
        php-assign) sed -n "s/^[[:space:]]*\$$3[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$2" ;;
        php-const) sed -n -e "s/.*const[[:space:]]\{1,\}$3[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" \
                          -e "s/.*define([[:space:]]*['\"]$3['\"][[:space:]]*,[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$2" ;;
        header) head -n 60 "$2" | tr -d '\r' | sed -n "s/^[[:space:]*#@/]*$3:[[:space:]]*//p" ;;
        json) sed -n "s/.*\"$3\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$2" ;;
        xml-tag) sed -n "s/.*<$3>[[:space:]]*\([^<]*\)<\/$3>.*/\1/p" "$2" ;;
        line) head -n 1 "$2" ;;
    esac 2>/dev/null | head -n 1 | tr -d '\r' | tr '\t' ' ' | cut -c1-200 | sed 's/[[:space:]]*$//'
}
app_safe() {  # a profile path: relative, no parent directories, no metacharacters beyond a glob star
    case "$1" in ""|/*|*..*|*[!A-Za-z0-9_./*-]*) return 1 ;; esac
}
app_field() {  # a field or variable name an extractor puts into a sed expression: letters, digits, _ - and space
    case "$1" in ""|*[!A-Za-z0-9_\ -]*) return 1 ;; esac
}
APPS=$(printf '%s\n' "${FV_APPS:-}"; cat /etc/fleetvuln/apps.d/*.app 2>/dev/null)
APPS=$(printf '%s\n' "$APPS" | grep -v '^[[:space:]]*#' | grep "$(printf '\t')")
APPN=0
APPFOUND=""
for app in $(printf '%s\n' "$APPS" | awk -F'\t' '$1 == "app" && $2 ~ /^[a-z0-9_-]+$/ { print $2 }' | sort -u); do
    prof=$(printf '%s\n' "$APPS" | awk -F'\t' -v a="$app" '$1 == "app" { cur = $2; next } cur == a')
    get() { printf '%s\n' "$prof" | awk -F'\t' -v k="$1" '$1 == k' | head -n "${2:-1}"; }
    marker=$(get marker | cut -f2); app_safe "$marker" || continue
    vline=$(get version); vkind=$(printf '%s' "$vline" | cut -f2); vfile=$(printf '%s' "$vline" | cut -f3)
    vfield=$(printf '%s' "$vline" | cut -f4)
    comp=$(get component); ckind=$(printf '%s' "$comp" | cut -f2); cid=$(printf '%s' "$comp" | cut -f3)
    cname=$(printf '%s' "$comp" | cut -f4)
    title=$(get title | cut -f2)
    subs=". $(get subdir 10 | cut -f2 | tr '\n' ' ')"
    search=$(get search 10 | cut -f2 | tr '\n' ' ')
    declared=$(printf '%s\n' "$APPS" | awk -F'\t' -v a="$app" '$1 == "instance" && $2 == a { print $3 }')
    seen=""; found=0
    # shellcheck disable=SC2086
    for r in $declared ${NGROOTS:-} $search /var/www /var/www/* /var/www/*/* /srv/www/* /srv/http /usr/share/nginx/html \
             /home/*/public_html /home/*/www; do
        for sd in $subs; do
            [ "$sd" = . ] || app_safe "$sd" || continue
            w=$r; [ "$sd" = . ] || w="$r/$sd"
            [ -r "$w/$marker" ] || continue
            case " $seen " in *" $w "*) continue ;; esac
            seen="$seen $w"; found=$((found + 1)); APPN=$((APPN + 1))
            [ "$found" -gt 50 ] && break 2
            v=""; app_safe "$vfile" && app_field "$vfield" && v=$(app_extract "$vkind" "$w/$vfile" "$vfield")
            case "$ckind" in
                cpe) printf 'C\t%s\t%s\t%s\t%s\tapp profile %s\tapplication\n' "$app" "$v" "$w" "$cid" "$app" ;;
                ecosystem) printf 'L\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cid" "${cname:-$app}" "$v" "$w" "$title" "$app" ;;
            esac
            printf '%s\n' "$prof" | awk -F'\t' '$1 == "ext"' | cap 10 apps.extensions | while IFS="$(printf '\t')" read -r _ eco eglob ekind efile efield etitle; do
                app_safe "$eglob" && app_safe "$efile" && app_field "$efield" || continue
                [ -z "$etitle" ] || app_field "$etitle" || continue
                n=0
                for d in $w/$eglob; do
                    n=$((n + 1)); [ "$n" -gt 300 ] && break
                    if [ -d "$d" ]; then
                        main=""
                        for f in $d/$efile; do
                            [ -f "$f" ] || continue
                            if [ -n "$etitle" ]; then grep -q -s "$etitle:" "$f" || continue; fi
                            main=$f; break
                        done
                    else
                        case "${d##*/}" in $efile) ;; *) continue ;; esac
                        main=$d
                        [ -z "$etitle" ] || grep -q -s "$etitle:" "$main" || continue
                    fi
                    [ -n "$main" ] || continue
                    slug=${d##*/}; [ -d "$d" ] || slug=${slug%.*}
                    t=""; [ -n "$etitle" ] && t=$(app_extract "$ekind" "$main" "$etitle")
                    printf 'L\t%s\t%s\t%s\t%s\t%s\t%s\n' "$eco" "$slug" "$(app_extract "$ekind" "$main" "$efield")" "$d" "$t" "$app"
                done
            done
        done
    done
    for r in $declared; do
        case " $seen " in *" $r "*|*" $r/"*) ;; *) printf 'W\tdeclared %s at %s: %s not found\n' "$app" "$r" "$marker" ;; esac
    done
    [ "$found" -gt 0 ] && APPFOUND="$APPFOUND $app:$found"
done
[ -n "$APPFOUND" ] && meta fact.apps.found "${APPFOUND# }"

# ------------------------------------------------------------------ dependency lock files (site roots)
# composer.lock, package-lock.json / npm-shrinkwrap.json, yarn.lock where a site or application lives: the server
# reads them (JSON is not parsed here). Sent with what is installed beside them, since a locked package that is
# not on disk is not there. At most 4 MB a file, 16 MB and 50 files in all.
# lk_dir ROOT DIR MAXFILES MAXBYTES: the lock files in ROOT+DIR, reported under DIR (ROOT is '' on the host,
# /proc/<pid>/root for a container); LKN / LKB count files and bytes against the limits
lk_dir() {
    for lf in composer.lock package-lock.json npm-shrinkwrap.json yarn.lock Cargo.lock; do
        f="$1$2/$lf"
        [ -f "$f" ] && [ -r "$f" ] && ! [ -L "$f" ] || continue
        sz=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
        case "$sz" in ''|*[!0-9]*) continue ;; esac
        if [ "$sz" -gt 4194304 ] || [ $((LKB + sz)) -gt "$4" ] || [ "$LKN" -ge "$3" ]; then
            warn "lock file not sent (size limits): $2/$lf ($sz bytes)"
            continue
        fi
        LKN=$((LKN + 1)); LKB=$((LKB + sz))
        printf 'F\tbegin\t%s\t%s\t%s\t%s\n' "$lf" "$2/$lf" "$sz" "${LKSCOPE:-site}"
        case "$lf" in
            Cargo.lock)  # linked statically: built here when target/ is beside it
                [ -d "$1$2/target" ] && ! [ -L "$1$2/target" ] && printf 'F\tinstalled\t*\n' ;;
            composer.lock)
                [ -d "$1$2/vendor" ] && ! [ -L "$1$2/vendor" ] && printf 'F\tinstalled\t%s\n' "$(cd "$1$2/vendor" 2>/dev/null &&
                    for v in */*; do [ -d "$v" ] && printf '%s ' "$v"; done | head -c 200000)" ;;
            *)
                [ -d "$1$2/node_modules" ] && ! [ -L "$1$2/node_modules" ] && printf 'F\tinstalled\t%s\n' "$(cd "$1$2/node_modules" 2>/dev/null &&
                    for v in * @*/*; do case "$v" in @*/*|[!@]*) [ -d "$v" ] && printf '%s ' "$v" ;; esac; done |
                    head -c 200000)" ;;
        esac
        tr '\t\r' '  ' < "$f" | sed 's/^/X\t/'
        printf '\nF\tend\n'
    done
}
if [ "${FV_LOCKFILES:-1}" = 1 ]; then
    LKSEEN=" "; LKN=0; LKB=0
    # shellcheck disable=SC2086
    for r in ${NGROOTS:-} /var/www /var/www/* /var/www/*/* /srv/www/* /srv/http /srv/* /srv/*/* /opt/* /opt/*/* \
             /usr/share/nginx/html /home/*/public_html /home/*/www /home/*/app*; do
        [ -d "$r" ] || continue
        for d in "$r" "${r%/*}"; do
            case "$d" in ''|/|/home|/opt|/srv|/var|/usr/share/nginx|*/node_modules/*|*/vendor/*) continue ;; esac
            case "$LKSEEN" in *" $d "*) continue ;; esac
            LKSEEN="$LKSEEN$d "
            lk_dir "" "$d" 50 16777216
        done
    done
fi

# developer and CI build trees (opt-in): what a build installs runs at build time, so a malicious package there is
# a compromise of the build host and of what it builds. At most 100 files and 12 MB.
if [ "${FV_DEVTREES:-0}" = 1 ] && [ "${FV_LOCKFILES:-1}" = 1 ]; then
    LKN=0; LKB=0; LKSCOPE=dev
    for d in /home/*/* /home/*/*/* /home/*/*/*/* /root/* /root/*/* /home/*/actions-runner/_work/*/* \
             /opt/actions-runner/_work/*/* /home/gitlab-runner/builds/*/*/* /builds/*/* /var/lib/jenkins/workspace/*; do
        [ -d "$d" ] && ! [ -L "$d" ] || continue
        case "$d" in */node_modules*|*/vendor*|*/.cache*|*/.npm*|*/.cargo*|*/.local*|*/target*) continue ;; esac
        case "$LKSEEN" in *" $d "*) continue ;; esac
        LKSEEN="$LKSEEN$d "
        lk_dir "" "$d" 100 12582912
    done
    LKSCOPE=site
fi

# ------------------------------------------------------------------ declared components
# /etc/fleetvuln/components.d/*.tsv:  name<TAB>version<TAB>path<TAB>cpe<TAB>detection<TAB>class
for f in /etc/fleetvuln/components.d/*.tsv; do
    [ -r "$f" ] || continue
    grep -v '^[[:space:]]*#' "$f" | grep -v '^[[:space:]]*$' | while IFS= read -r line; do
        printf 'C\t%s\n' "$line"
    done
done

# ------------------------------------------------------------------ globally installed tools
# what npm -g, pipx, pip --user and cargo install put on the host, with the dependencies they run with:
# L <ecosystem> <name> <version> <root> '' '' <how installed>
gl_dist() {   # Python distributions in a site-packages directory
    for m in "$1"/*.dist-info; do
        [ -d "$m" ] || continue
        b=${m##*/}; b=${b%.dist-info}
        printf 'L\tPyPI\t%s\t%s\t%s\t\t\t%s\n' "${b%%-[0-9]*}" "${b#*-}" "$2" "$3"
    done
}
if [ "${FV_GLOBALS:-1}" = 1 ]; then
    HOMES=$(for h in /root /home/*; do [ -d "$h" ] && ! [ -L "$h" ] && printf '%s\n' "$h"; done | cap 200 globals.homes)
    # npm: every package directory under a global node_modules (scoped and nested ones too); the name is the
    # directory's, the version the manifest's first "version"
    for nm in /usr/lib/node_modules /usr/local/lib/node_modules /opt/homebrew/lib/node_modules; do
        [ -d "$nm" ] || continue
        find "$nm" -name package.json -type f 2>/dev/null | cap 5000 globals.npm | while IFS= read -r f; do
            d=${f%/package.json}; p=${d%/*}
            case "${p##*/}" in
                node_modules) n=${d##*/} ;;
                @*) [ "$(basename "${p%/*}")" = node_modules ] || continue; n="${p##*/}/${d##*/}" ;;
                *) continue ;;
            esac
            # the manifest's own top-level name and version (an alias such as string-width-cjs is string-width)
            nv=$(awk '{ l = $0; t = l; gsub(/"([^"\\]|\\.)*"/, "s", t)
                        if (dep == 1 && match(l, /^[[:space:]]*"(name|version)"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
                            k = l; sub(/^[[:space:]]*"/, "", k); sub(/".*/, "", k)
                            v = l; sub(/^[^:]*:[[:space:]]*"/, "", v); sub(/".*/, "", v)
                            if (!(k in got)) got[k] = v }
                        dep += gsub(/[{]/, "", t) - gsub(/[}]/, "", t) }
                      END { printf "%s\t%s", got["name"], got["version"] }' "$f")
            v=${nv#*"$TAB"}
            case "${nv%%"$TAB"*}" in ''|*[!A-Za-z0-9@/._-]*) ;; *) n=${nv%%"$TAB"*} ;; esac
            [ -n "$v" ] && printf 'L\tnpm\t%s\t%s\t%s\t\t\tnpm-global\n' "$n" "$v" "$d"
        done
    done
    for h in $HOMES; do
        # pipx: one virtual environment per tool, and the shared one (pip, setuptools) they all load
        for v in "$h"/.local/pipx/venvs/* "$h"/.local/share/pipx/venvs/* "$h"/.local/pipx/shared "$h"/.local/share/pipx/shared; do
            [ -d "$v" ] && ! [ -L "$v" ] || continue
            for sp in "$v"/lib/python3*/site-packages; do [ -d "$sp" ] && gl_dist "$sp" "$v" pipx; done
        done
        # pip install --user
        for sp in "$h"/.local/lib/python3*/site-packages; do [ -d "$sp" ] && gl_dist "$sp" "$sp" pip-user; done
        # cargo install: the crates it built, from its own records (registry crates only)
        for cr in "$h"/.cargo/.crates2.json "$h"/.cargo/.crates.toml; do
            [ -f "$cr" ] || continue
            grep -o '"[A-Za-z0-9_-]\{1,64\} [0-9][^ "]\{0,40\} (registry+[^)"]*)"' "$cr" 2>/dev/null | cap 500 globals.cargo |
                awk -v r="$h/.cargo" '{ gsub(/"/, ""); printf "L\tcrates.io\t%s\t%s\t%s\t\t\tcargo-install\n", $1, $2, r }'
            break
        done
    done | awk '!s[$0]++'
    for d in /opt/pipx/venvs/* /opt/pipx/shared; do
        [ -d "$d" ] && ! [ -L "$d" ] || continue
        for sp in "$d"/lib/python3*/site-packages; do [ -d "$sp" ] && gl_dist "$sp" "$d" pipx; done
    done
fi

# ------------------------------------------------------------------ Rust programs (cargo auditable)
# A Rust program built with cargo auditable carries its dependency list in the ELF section .dep-v0 (zlib-compressed
# JSON, parsed by the server). It is found through the ELF headers alone: od reads the 64-byte header, the section
# header table and the section name table, then the section itself (at most 512 KB), sent as hex in a block
#   F begin cargo-auditable <path> <bytes> site / X <hex> / F installed * / F end
aud_hdr() {   # FILE -> "class endian shoff shentsize shnum shstrndx", or nothing for a file that is not ELF
    od -An -v -tu1 -N 64 "$1" 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) b[n++] = $i }
        function num(o, l,   i, v) { v = 0
            for (i = l - 1; 0 <= i; i--) v = v * 256 + (b[5] == 2 ? b[o + l - 1 - i] : b[o + i])
            return v }
        END { if (n != 64 || b[0] != 127 || b[1] != 69 || b[2] != 76 || b[3] != 70) exit
              o = (b[4] == 2) ? num(40, 8) : num(32, 4)
              if (1099511627776 < o) exit
              if (b[4] == 2) printf "2 %d %.0f %d %d %d\n", b[5], o, num(58, 2), num(60, 2), num(62, 2)
              else if (b[4] == 1) printf "1 %d %.0f %d %d %d\n", b[5], o, num(46, 2), num(48, 2), num(50, 2) }'
}
aud_hex() {   # FILE PATH: the F block for FILE (reported as PATH) when it has a .dep-v0 section
    hd=$(aud_hdr "$1")
    [ -n "$hd" ] || return 0
    set -- "$1" "$2" $hd
    case "$5$6$7$8" in *[!0-9]*) return 0 ;; esac
    [ "$5" -le 0 ] || [ "$7" -le 0 ] || [ "$7" -gt 4096 ] || [ "$8" -ge "$7" ] && return 0
    case "$6" in 40|64) ;; *) return 0 ;; esac
    # every section: "name-offset offset size", and the name table's offset and size first
    secs=$(od -An -v -tu1 -j "$5" -N $(($6 * $7)) "$1" 2>/dev/null | awk -v c="$3" -v e="$4" -v ent="$6" -v k="$7" -v sx="$8" '
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        function num(o, l,   i, v) { v = 0
            for (i = l - 1; 0 <= i; i--) v = v * 256 + (e == 2 ? b[o + l - 1 - i] : b[o + i])
            return v }
        END { if (n != ent * k) exit
              for (s = 0; s < k; s++) { o = s * ent
                  if (c == 2) { nm[s] = num(o, 4); of[s] = num(o + 24, 8); sz[s] = num(o + 32, 8) }
                  else { nm[s] = num(o, 4); of[s] = num(o + 16, 4); sz[s] = num(o + 20, 4) } }
              for (s = 0; s < k; s++) if (1099511627776 < of[s] || 1099511627776 < sz[s]) of[s] = sz[s] = 0
              printf "%.0f %.0f\n", of[sx], sz[sx]
              for (s = 0; s < k; s++) printf "%.0f %.0f %.0f\n", nm[s], of[s], sz[s] }')
    [ -n "$secs" ] || return 0
    st=$(printf '%s\n' "$secs" | head -n 1)
    case "$st" in *[!0-9\ ]*) return 0 ;; esac
    [ "${st#* }" -gt 0 ] && [ "${st#* }" -le 1048576 ] || return 0
    # the name-table offset of ".dep-v0" (46 100 101 112 45 118 48 0), then the section with that name
    at=$(od -An -v -tu1 -j "${st% *}" -N "${st#* }" "$1" 2>/dev/null | awk -v s="$secs" '
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        END { split("46 100 101 112 45 118 48 0", w, " ")
              for (p = 0; p + 8 <= n; p++) { for (j = 1; j <= 8 && b[p + j - 1] == w[j]; j++) ;
                  if (j == 9 && (p == 0 || b[p - 1] == 0)) break }
              if (n < p + 8) exit
              m = split(s, l, "\n"); for (i = 2; i <= m; i++) { split(l[i], f, " "); if (f[1] == p) { print f[2], f[3]; exit } } }')
    case "$at" in ''|*[!0-9\ ]*) return 0 ;; esac
    [ "${at#* }" -gt 0 ] && [ "${at#* }" -le 524288 ] || { warn "$2: its cargo auditable section is empty or larger than 512 KB"; return 0; }
    printf 'F\tbegin\tcargo-auditable\t%s\t%s\tsite\n' "$2" "${at#* }"
    od -An -v -tx1 -j "${at% *}" -N "${at#* }" "$1" 2>/dev/null | tr -d ' \n' | fold -w 128 | sed 's/^/X\t/'
    printf '\nF\tinstalled\t*\nF\tend\n'
}
# running programs (root sees every process) with their mount namespace: a process in a container is read with that
# container, under the path it has there (a function: bash before 4.3 misparses a case inside $(...))
aud_procs() {
    for p in /proc/[0-9]*; do
        x=$(readlink "$p/exe" 2>/dev/null) || continue
        case "$x" in /*" (deleted)") continue ;; /*) ;; *) continue ;; esac
        printf '%s\t%s\t%s\n' "$(readlink "$p/ns/mnt" 2>/dev/null)" "${p#/proc/}" "$x"
    done | cap 4000 auditable.processes
}
AUDPROCS=""
if [ "${FV_AUDITABLE:-1}" = 1 ] && have od; then
    AUDPROCS=$(aud_procs)
    MYMNT=$(readlink /proc/self/ns/mnt 2>/dev/null)
    # then where programs nobody packaged are installed
    { printf '%s\n' "$AUDPROCS" | awk -F '\t' -v m="$MYMNT" '$1 == m { printf "%s\t/proc/%s/exe\n", $3, $2 }'
      for d in /usr/local/bin /usr/local/sbin /opt/*/bin /opt/*/sbin /opt/*/*/bin /usr/local/*/bin /srv/*/bin \
               /root/.cargo/bin /home/*/.cargo/bin $FV_EXTRA_DIRS; do
          [ -d "$d" ] || continue
          for x in "$d"/*; do [ -f "$x" ] && [ -x "$x" ] && printf '%s\t%s\n' "$x" "$x"; done
      done | cap 4000 auditable.files
    } | awk -F '\t' '!s[$1]++' | cap 3000 auditable.programs | while IFS="$TAB" read -r x src; do
        aud_hex "$src" "$x"
    done
fi

# ------------------------------------------------------------------ services that answer without authentication
# Datastores, control APIs and admin interfaces serve anyone who connects unless authentication is turned on. For
# each one running on the host: whether it is, read from its command line and its configuration file. Only the
# verdict and fixed words saying why are sent, never a value from the file.
#   A <service> <on|off|unknown> <executable|-> <why>
# au_val FILE KEY: the value of the last active 'KEY value', 'KEY: value' or 'KEY = value' line ('' when none)
au_val() {
    sed -n "s/^[[:space:]]*$2[[:space:]]*[:=]\{0,1\}[[:space:]]*\([^#]*\).*/\1/p" "$1" 2>/dev/null |
        sed 's/[[:space:]]*$//; s/^["'"'"']//; s/["'"'"']$//' | tail -n 1
}
au_redis() {   # PORT: the configuration file of the instance on PORT, then its verdict
    for f in /etc/redis/redis.conf /etc/redis.conf /etc/redis/redis-server.conf "/etc/redis/redis-$1.conf" \
             "/etc/redis/$1.conf" /etc/redis/default.conf /usr/local/etc/redis.conf /usr/local/etc/redis/redis.conf; do
        [ -e "$f" ] || continue
        [ -r "$f" ] || { au_unread=1; continue; }
        pt=$(au_val "$f" port); [ -n "$pt" ] || pt=6379
        [ "$pt" = "$1" ] || continue
        if [ -n "$(au_val "$f" requirepass)" ]; then echo "on requirepass"
        elif [ -n "$(au_val "$f" aclfile)" ]; then echo "unknown aclfile"
        elif grep -qE '^[[:space:]]*user[[:space:]]+default[[:space:]]' "$f" 2>/dev/null &&
             ! grep -qE '^[[:space:]]*user[[:space:]]+default[[:space:]].*[[:space:]]nopass' "$f" 2>/dev/null; then echo "on acl-user"
        elif [ "$(au_val "$f" protected-mode)" = no ]; then echo "off no-password protected-mode-off"
        else echo "unknown no-password protected-mode"
        fi
        return
    done
    if [ "${au_unread:-0}" = 1 ]; then echo "unknown config-unreadable"; else echo "unknown config-not-found"; fi
}
au_ini() {     # FILE SECTION KEY: the value of KEY in [SECTION] of an INI file (Grafana)
    awk -v s="$2" -v k="$3" '{ l = $0; sub(/^[[:space:]]+/, "", l) }
        l ~ /^[;#]/ { next }
        l ~ /^\[/ { sec = l; gsub(/^\[|\].*$/, "", sec); next }
        sec == s && index(l, "=") { kk = substr(l, 1, index(l, "=") - 1); sub(/[[:space:]]+$/, "", kk)
            if (kk == k) { v = substr(l, index(l, "=") + 1); sub(/^[[:space:]]+/, "", v); sub(/[[:space:]]+$/, "", v); val = v } }
        END { print val }' "$1" 2>/dev/null
}
au_yaml() {    # FILE a.b.c: the scalar at that path of a YAML file, '' when none (block style only)
    awk -v want="$2" '{ l = $0; sub(/[[:space:]]#.*/, "", l); sub(/^#.*/, "", l) }
        l ~ /^[[:space:]]*$/ || l ~ /^[[:space:]]*-/ || !index(l, ":") { next }
        { match(l, /^ */); ind = RLENGTH; t = substr(l, ind + 1)
          k = substr(t, 1, index(t, ":") - 1); v = substr(t, index(t, ":") + 1)
          sub(/^[[:space:]]+/, "", v); sub(/[[:space:]]+$/, "", v); gsub(/^["'"'"']|["'"'"']$/, "", v)
          while (0 < n && ind <= lv[n]) n--
          n++; lv[n] = ind; ky[n] = k
          path = ky[1]; for (i = 2; i <= n; i++) path = path "." ky[i]
          if (path == want) val = v }
        END { print val }' "$1" 2>/dev/null
}
au_grafana() {  # CONFIG
    [ -r "$1" ] || { echo "unknown config-unreadable"; return; }
    an=$(au_ini "$1" auth.anonymous enabled)
    if [ "$an" = true ]; then
        if [ "$(au_ini "$1" auth.anonymous org_role)" = Admin ]; then echo "off anonymous-access anonymous-admin"
        else echo "off anonymous-access"; fi
    elif [ "$(au_ini "$1" auth.proxy enabled)" = true ] && [ -z "$(au_ini "$1" auth.proxy whitelist)" ]; then
        echo "off auth-proxy-without-whitelist"
    else echo "on login-required"
    fi
}
au_jenkins() {  # JENKINS_HOME
    f=$1/config.xml
    if ! [ -e "$f" ]; then echo "unknown config-not-found"
    elif ! [ -r "$f" ]; then echo "unknown config-unreadable"
    elif grep -qs '<useSecurity>false' "$f"; then echo "off security-disabled"
    elif grep -qs 'AuthorizationStrategy$Unsecured' "$f"; then echo "off unsecured-authorization"
    elif grep -qsE 'Hudson\.Administer:anonymous|Administer:anonymous' "$f"; then echo "off anonymous-administer"
    elif grep -qs '<denyAnonymousReadAccess>false' "$f"; then echo "unknown anonymous-read"
    else echo "on login-required"
    fi
}
au_kubelet() {  # the command line: the flags' defaults, then the config file's, then flags given
    an=true; md=AlwaysAllow; cf=""
    for w in "$@"; do case "$w" in --config=*) cf=${w#--config=} ;; esac; done
    if [ -n "$cf" ]; then
        an=false; md=Webhook
        [ -r "$cf" ] || { echo "unknown config-unreadable"; return; }
        v=$(au_yaml "$cf" authentication.anonymous.enabled); [ -n "$v" ] && an=$v
        v=$(au_yaml "$cf" authorization.mode); [ -n "$v" ] && md=$v
    fi
    for w in "$@"; do
        case "$w" in --anonymous-auth=*) an=${w#--anonymous-auth=} ;; --authorization-mode=*) md=${w#--authorization-mode=} ;; esac
    done
    if [ "$an" = true ] && [ "$md" = AlwaysAllow ]; then echo "off anonymous-auth always-allow"
    elif [ "$md" = AlwaysAllow ]; then echo "on client-auth-required always-allow"
    elif [ "$an" = true ]; then echo "on anonymous-auth webhook-authorization"
    else echo "on anonymous-auth-off"
    fi
}
au_prometheus() {  # the command line
    wc=""; adm=""
    for w in "$@"; do
        case "$w" in --web.config.file=*) wc=${w#--web.config.file=} ;; --web.enable-admin-api|--web.enable-lifecycle) adm=" admin-api" ;; esac
    done
    if [ -z "$wc" ]; then echo "off no-web-config$adm"
    elif ! [ -r "$wc" ]; then echo "unknown config-unreadable"
    elif grep -qsE '^[[:space:]]*basic_auth_users[[:space:]]*:' "$wc" ||
         grep -qsE 'client_auth_type[[:space:]]*:[[:space:]]*"?RequireAndVerifyClientCert' "$wc"; then echo "on web-config-auth"
    else echo "off no-web-config-auth$adm"
    fi
}
au_jupyter() {  # PID, then the command line: an empty token and no password is a shell for anyone
    tok=unset; pw=""
    for w in "$@"; do
        case "$w" in
            --*App.token=|--*App.token=\'\'|--*App.token=\"\"|--IdentityProvider.token=|--IdentityProvider.token=\'\'|--IdentityProvider.token=\"\") tok=empty ;;
            --*App.token=*|--IdentityProvider.token=*) tok=set ;;
            --*App.password=?*|--*hashed_password=?*) pw=1 ;;
        esac
    done
    uid=$(awk '$1 == "Uid:" { print $2 }' "/proc/$1/status" 2>/dev/null)
    home=$(awk -F: -v u="$uid" '$3 == u { print $6; exit }' /etc/passwd 2>/dev/null)
    for f in "$home"/.jupyter/jupyter_server_config.py "$home"/.jupyter/jupyter_notebook_config.py \
             "$home"/.jupyter/jupyter_lab_config.py "$home"/.jupyter/jupyter_server_config.json \
             "$home"/.jupyter/jupyter_notebook_config.json; do
        [ -n "$home" ] && [ -e "$f" ] || continue
        [ -r "$f" ] || { echo "unknown config-unreadable"; return; }
        grep -qsE "(App|IdentityProvider)\.token[[:space:]]*=[[:space:]]*(''|\"\")" "$f" && [ "$tok" = unset ] && tok=empty
        grep -qsE '"token"[[:space:]]*:[[:space:]]*""' "$f" && [ "$tok" = unset ] && tok=empty
        grep -qsE "(password|hashed_password)[\"']?[[:space:]]*[=:][[:space:]]*[u]?[\"'][^\"']" "$f" && pw=1
    done
    if [ -n "$pw" ]; then echo "on password"
    elif [ "$tok" = empty ]; then echo "off empty-token"
    else echo "on token"
    fi
}
au_env() {     # PID VAR: the value of VAR in the process's environment; status 2 when it cannot be read
    head -c 1 "/proc/$1/environ" >/dev/null 2>&1 || return 2
    tr '\000' '\n' < "/proc/$1/environ" 2>/dev/null | sed -n "s/^$2=//p" | tail -n 1
}
au_flag() {    # NAME WORDS...: the value of --NAME (as --NAME=V or --NAME V), '-' when given bare, '' when absent
    n=$1; shift; r=""
    while [ $# -gt 0 ]; do
        case "$1" in
            "--$n="*) r=${1#*=} ;;
            "--$n") if [ $# -gt 1 ] && [ "${2#-}" = "$2" ]; then r=$2; shift; else r=-; fi ;;
        esac
        shift
    done
    printf '%s' "$r"
}
au_vllm() {    # PID, then the command line: --api-key or VLLM_API_KEY guards the OpenAI routes
    pid=$1; shift
    if [ -n "$(au_flag api-key "$@")" ]; then echo "on api-key"; return; fi
    k=$(au_env "$pid" VLLM_API_KEY); st=$?
    if [ "$st" = 2 ]; then echo "unknown environment-unreadable"
    elif [ -n "$k" ]; then echo "on api-key"
    else echo "off no-api-key"
    fi
}
au_webui() {   # PID: WEBUI_AUTH=False turns the login off and makes every visitor an administrator
    v=$(au_env "$1" WEBUI_AUTH); st=$?
    if [ "$st" = 2 ]; then echo "unknown environment-unreadable"; return; fi
    case "$v" in [Ff]alse|0|[Nn]o) echo "off auth-disabled" ;; *) echo "on login-required" ;; esac
}
au_etcd() {    # PID, then the command line: client certificates; role-based users live in its data, not its files
    pid=$1; shift
    c=$(au_flag client-cert-auth "$@"); cf=$(au_flag config-file "$@")
    [ -n "$c" ] || c=$(au_env "$pid" ETCD_CLIENT_CERT_AUTH)
    [ -n "$cf" ] || cf=$(au_env "$pid" ETCD_CONFIG_FILE)
    if [ -z "$c" ] && [ -n "$cf" ] && [ "$cf" != - ]; then
        [ -r "$cf" ] || { echo "unknown config-unreadable"; return; }
        c=$(au_yaml "$cf" client-cert-auth)
    fi
    case "$c" in -|true) echo "on client-cert-auth" ;; *) echo "unknown no-client-cert-auth" ;; esac
}
au_kibana() {  # the command line: Kibana asks for a login only when Elasticsearch security is on
    nx=""
    f=$(au_flag config "$@"); [ -n "$f" ] && [ "$f" != - ] || f=/etc/kibana/kibana.yml
    for w in "$@"; do case "$w" in -c) nx=1 ;; *) [ -n "${nx:-}" ] && { f=$w; nx=""; } ;; esac; done
    [ -r "$f" ] || { echo "unknown config-unreadable"; return; }
    if [ "$(au_yaml "$f" xpack.security.enabled)" = false ]; then echo "off security-disabled"
    elif [ -n "$(au_yaml "$f" elasticsearch.username)$(au_yaml "$f" elasticsearch.serviceAccountToken)" ]; then
        echo "on elasticsearch-credentials"
    elif [ -e "${f%/*}/kibana.keystore" ]; then echo "unknown keystore"
    else echo "off no-elasticsearch-credentials"
    fi
}
au_jolokia() { # the -javaagent options: user= (or a config file with user=) turns authentication on
    for w in "$@"; do
        case "$w" in -javaagent:*jolokia*) o=${w#*=}; [ "$o" = "$w" ] && o="" ;; *) continue ;; esac
        case ",$o," in *,user=?*) echo "on agent-user"; return ;; esac
        case ",$o," in *,config=*)
            cf=${o#*config=}; cf=${cf%%,*}
            [ -r "$cf" ] || { echo "unknown config-unreadable"; return; }
            grep -qsE '^[[:space:]]*user[[:space:]]*=[[:space:]]*[^[:space:]]' "$cf" && { echo "on agent-user"; return; } ;;
        esac
        echo "off no-agent-user"; return
    done
}
if [ "${FV_AUTH:-1}" = 1 ] && [ "$IN_CONTAINER" = 0 ]; then
    for p in /proc/[0-9]*; do
        set -f   # the command line is split into words, never expanded as a pattern
        [ -r "$p/cmdline" ] || continue
        # a process in a container reads its own files: it is not judged by the host's
        grep -qsE 'docker|kubepods|containerd|libpod|lxc' "$p/cgroup" && continue
        cl=$(tr '\000' ' ' 2>/dev/null < "$p/cmdline" | head -c 4000)
        [ -n "$cl" ] || continue
        # shellcheck disable=SC2086
        set -- $cl
        a0=${1##*/}
        x=$(readlink "$p/exe" 2>/dev/null); [ -n "$x" ] || x=-
        au_unread=0
        case "$a0" in
            redis-server*)
                pt=${2##*:}; case "$pt" in ''|*[!0-9]*) pt=6379 ;; esac
                v=$(au_redis "$pt")
                printf 'A\tredis\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            memcached)
                case " $cl " in *" -S "*|*" --enable-sasl "*) v="on sasl" ;; *) v="off no-sasl" ;; esac
                printf 'A\tmemcached\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            mongod)
                v=""; cf=""
                while [ $# -gt 0 ]; do
                    case "$1" in
                        --auth) v="on auth-option" ;;
                        --noauth) v="off noauth-option" ;;
                        -f|--config) cf=$2 ;;
                        --config=*) cf=${1#--config=} ;;
                    esac
                    shift
                done
                if [ -z "$v" ] && [ -n "$cf" ]; then
                    if ! [ -r "$cf" ]; then v="unknown config-unreadable"
                    elif grep -qE '^[[:space:]]*authorization[[:space:]]*:[[:space:]]*"?enabled' "$cf" ||
                         grep -qE '^[[:space:]]*auth[[:space:]]*=[[:space:]]*true' "$cf"; then v="on authorization-enabled"
                    elif grep -qE '^[[:space:]]*keyFile[[:space:]]*:' "$cf"; then v="on keyfile"
                    else v="off authorization-not-enabled"
                    fi
                fi
                [ -n "$v" ] || v="off authorization-not-enabled"
                printf 'A\tmongodb\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            dockerd)
                tcp=0; tls=0
                case " $cl " in *" -H tcp://"*|*" -H=tcp://"*|*" --host tcp://"*|*" --host=tcp://"*) tcp=1 ;; esac
                case " $cl " in *" --tlsverify "*|*" --tlsverify=true "*) tls=1 ;; esac
                if [ -r /etc/docker/daemon.json ]; then
                    grep -qs '"tcp://' /etc/docker/daemon.json && tcp=1
                    grep -qsE '"tlsverify"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json && tls=1
                fi
                if [ "$tcp" = 1 ] && [ "$tls" = 1 ]; then printf 'A\tdocker-api\ton\t%s\ttlsverify\n' "$x"
                elif [ "$tcp" = 1 ]; then printf 'A\tdocker-api\toff\t%s\ttcp-without-tlsverify\n' "$x"
                fi ;;
            java)
                case " $cl " in
                    *org.elasticsearch.bootstrap*)
                        cd=/etc/elasticsearch
                        for w in $cl; do case "$w" in -Des.path.conf=*) cd=${w#-Des.path.conf=} ;; esac; done
                        f=$cd/elasticsearch.yml
                        if ! [ -r "$f" ]; then v="unknown config-unreadable"
                        else
                            s=$(au_val "$f" 'xpack\.security\.enabled')
                            case "$s" in true) v="on xpack-security" ;; false) v="off xpack-security-disabled" ;;
                                         *) v="unknown xpack-security-unset" ;; esac
                        fi
                        printf 'A\telasticsearch\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
                    *jenkins.war*)
                        jh=/var/lib/jenkins
                        for w in $cl; do case "$w" in -DJENKINS_HOME=*) jh=${w#-DJENKINS_HOME=} ;; esac; done
                        v=$(au_jenkins "$jh")
                        printf 'A\tjenkins\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
                esac
                case " $cl " in *-javaagent:*jolokia*)
                    v=$(au_jolokia "$@")
                    printf 'A\tjolokia\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
                esac ;;
            grafana-server|grafana)
                [ "$a0" = grafana ] && [ "$2" != server ] && continue
                gc=/etc/grafana/grafana.ini; nx=""
                for w in $cl; do
                    [ -n "$nx" ] && { gc=$w; nx=""; continue; }
                    case "$w" in --config=*|-config=*) gc=${w#*=} ;; --config|-config) nx=1 ;; esac
                done
                v=$(au_grafana "$gc")
                printf 'A\tgrafana\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            kubelet)
                v=$(au_kubelet "$@")
                printf 'A\tkubelet\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            prometheus)
                v=$(au_prometheus "$@")
                printf 'A\tprometheus\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            jupyter-lab|jupyter-notebook|jupyter-server|jupyter|vllm|open-webui|mcp-proxy|python*)
                case " $cl " in
                    *jupyter-lab*|*jupyter-notebook*|*jupyter-server*|*jupyter_server*|*" -m notebook"*|*"jupyter lab"*|*"jupyter notebook"*|*"jupyter server"*)
                        sv=jupyter; v=$(au_jupyter "${p#/proc/}" "$@") ;;
                    *vllm.entrypoints*|*"vllm serve "*|*"/vllm serve "*)
                        sv=vllm; v=$(au_vllm "${p#/proc/}" "$@") ;;
                    *open-webui*serve*|*open_webui*)
                        sv=open-webui; v=$(au_webui "${p#/proc/}") ;;
                    *mcp-proxy*|*mcp_proxy*)
                        # a bridge that puts a local MCP server's tools on HTTP; it has no login option of its own
                        case " $cl " in *" --port"*|*" --sse-port"*|*" --host"*|*" --sse-host"*) ;; *) continue ;; esac
                        sv=mcp-bridge; v="unknown mcp-bridge" ;;
                    *) continue ;;
                esac
                printf 'A\t%s\t%s\t%s\t%s\n' "$sv" "${v%% *}" "$x" "${v#* }" ;;
            ollama)
                [ "$2" = serve ] || continue
                printf 'A\tollama\toff\t%s\tno-authentication-built-in\n' "$x" ;;
            etcd)
                v=$(au_etcd "${p#/proc/}" "$@")
                printf 'A\tetcd\t%s\t%s\t%s\n' "${v%% *}" "$x" "${v#* }" ;;
            node*)
                case " $cl " in
                    */kibana/*|*kibana/src/cli*) sv=kibana; v=$(au_kibana "$@") ;;
                    *supergateway*) sv=mcp-bridge; v="unknown mcp-bridge" ;;
                    *) continue ;;
                esac
                printf 'A\t%s\t%s\t%s\t%s\n' "$sv" "${v%% *}" "$x" "${v#* }" ;;
        esac
    done | awk '!s[$0]++' | cap 200 auth.checks
fi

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

# ------------------------------------------------------------------ running containers
# Each running Docker/Podman container: its own OS and packages, read from its root filesystem through
# /proc/<pid>/root. Nothing runs inside the container and nothing is written to it. Needs root.
# A file inside is read only if it is not an absolute symlink (that would resolve against the host's root).
ctr_file() {
    cf="$1$2"
    if [ -L "$cf" ]; then
        case "$(readlink "$cf" 2>/dev/null)" in /*) return 1 ;; esac
    fi
    [ -f "$cf" ] && [ -r "$cf" ] && printf '%s' "$cf"
}
ctr_safe() {  # ROOT PATH: no component of PATH inside the container is an absolute symlink
    cs_p=""; cs_ifs=$IFS; IFS=/
    for cs_x in $2; do
        [ -n "$cs_x" ] || continue
        cs_p="$cs_p/$cs_x"
        if [ -L "$1$cs_p" ]; then
            case "$(readlink "$1$cs_p" 2>/dev/null)" in /*) IFS=$cs_ifs; return 1 ;; esac
        fi
    done
    IFS=$cs_ifs
    return 0
}
ctr_dpkg() {  # dpkg status file(s) -> P deb lines; distroless status.d entries carry no Status field
    sd=$1; shift
    awk -v sd="$sd" '
        function out() { if (p != "" && (st ~ / installed$/ || (sd == 1 && st == "")))
                             printf "P\tdeb\t%s\t%s\t%s\t%s\t%s\n", p, v, s, a, m
                         p = v = s = a = m = st = "" }
        FNR == 1 && sd == 1 { out() }
        /^Package: / { p = substr($0, 10) }    /^Status: / { st = substr($0, 9) }
        /^Version: / { v = substr($0, 10) }    /^Source: / { s = substr($0, 9) }
        /^Architecture: / { a = substr($0, 15) } /^Maintainer: / { m = substr($0, 13) }
        /^$/ { out() } END { out() }' "$@"
}
ctr_apk() {
    awk -F: '
        /^P:/ {p=substr($0,3)} /^V:/ {v=substr($0,3)} /^o:/ {o=substr($0,3)} /^A:/ {a=substr($0,3)}
        /^$/ { if (p!="") printf "P\tapk\t%s\t%s\t%s\t%s\n", p, v, o, a; p=v=o=a="" }
        END { if (p!="") printf "P\tapk\t%s\t%s\t%s\t%s\n", p, v, o, a }' "$1"
}
# a Kubernetes container through the CRI (containerd, CRI-O): the same eight fields docker inspect gives. A key the
# runtime leaves out is read through index, so it prints '<no value>' (removed) instead of failing the template.
cri_info() {
    c=$(crictl inspect -o go-template --template '{{index .status.labels "io.kubernetes.pod.namespace"}}	{{index .status.labels "io.kubernetes.pod.name"}}	{{.status.metadata.name}}	{{.status.image.image}}	{{.status.imageRef}}	{{with index . "info"}}{{index . "pid"}}{{end}}	{{with index . "info"}}{{index . "sandboxID"}}{{end}}	{{with index . "info"}}{{with index . "runtimeSpec"}}{{with index . "process"}}{{index . "cwd"}}{{end}}{{end}}{{end}}' "$1" 2>/dev/null |
       head -n 1 | sed 's/<no value>//g' | tr -d '\r')
    [ -n "$c" ] || return 1
    sid=$(printf '%s' "$c" | cut -f7)
    case "$sid" in ''|*[!0-9a-f]*) p="" ;; *)
        p=$(crictl inspectp -o go-template --template '{{with index .status "network"}}{{index . "ip"}}{{end}}	{{with index .status "linux"}}{{with index . "namespaces"}}{{with index . "options"}}{{index . "network"}}{{end}}{{end}}{{end}}	{{with index . "info"}}{{with index . "config"}}{{range index . "port_mappings"}}{{index . "host_ip"}}|{{index . "host_port"}}|{{index . "container_port"}}|{{index . "protocol"}} {{end}}{{end}}{{end}}' "$sid" 2>/dev/null |
           head -n 1 | sed 's/<no value>//g' | tr -d '\r') ;;
    esac
    printf '%s\t%s\n' "$c" "$p" | awk -F'\t' -v OFS='\t' '{
        name = $1 "." $2 "." $3; gsub(/[^A-Za-z0-9_.-]/, "_", name); name = substr(name, 1, 127)
        mode = ($10 == "NODE") ? "host" : "kubernetes"
        n = split($11, m, " "); ports = ""
        for (i = 1; i <= n; i++) {
            split(m[i], q, "|"); if (q[2] == "" || q[2] == "0") continue
            pr = tolower(q[4]); pr = (pr == "" || pr == "0" || pr == "tcp") ? "tcp" : (pr == "1" || pr == "udp") ? "udp" : "sctp"
            ports = ports q[1] "|" q[2] "|" q[3] "/" pr " "
        }
        print name, $4, $5, $6, mode, ports, (mode == "host" || $9 == "" ? "" : "kubernetes|" $9 " "), $8 }'
}
# rootless Podman of other users, read from /proc without running anything as them: each container has a conmon
# (its id, name, bundle and pidfile are in its arguments); its OCI config names its network namespace; pasta's -t
# arguments, or the host sockets of a rootlessport holding that namespace open, are its published ports; aardvark's
# files name its networks
rl_arg() { printf '%s\n' "$1" | awk -v k="$2" 'p { print; exit } $0 == k { p = 1 }'; }
rl_ids() {   # conmon processes of users other than root
    for d in /proc/[0-9]*; do
        [ "$(awk '/^Uid:/ { print $2; exit }' "$d/status" 2>/dev/null)" = 0 ] && continue
        case "$(tr '\0' ' ' 2>/dev/null < "$d/cmdline")" in */conmon\ *--api-version*) printf '%s\n' "${d#/proc/}" ;; esac
    done | cap 200 containers.rootless
}
rl_fwd() {   # N <netns> <addr|port|cport/proto ...>: what each forwarder publishes, by the namespace it serves
    # listening sockets (tcp LISTEN, udp unconnected): inode, address, port, decoded from hex
    SOCK=$(cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null | awk '
        function hx(h,   i, v) { v = 0; h = tolower(h); for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
        function b(h, k) { return substr(h, k, 2) }
        $4 == "0A" || $4 == "07" { split($2, a, ":"); h = a[1]
            if (length(h) == 8) ad = hx(b(h,7)) "." hx(b(h,5)) "." hx(b(h,3)) "." hx(b(h,1))
            else { ad = ""; for (w = 0; w < 4; w++) { x = substr(h, w * 8 + 1, 8)
                       ad = ad (w ? ":" : "") b(x,7) b(x,5) ":" b(x,3) b(x,1) } }
            print $10, ad, hx(a[2]) }')
    for d in /proc/[0-9]*; do
        c=$(tr '\0' '\n' 2>/dev/null < "$d/cmdline") || continue
        case "$(printf '%s' "$c" | head -n 1)" in
            */pasta | pasta | */pasta.avx2 | pasta.avx2)
                ns=$(rl_arg "$c" --netns); [ -n "$ns" ] || continue
                printf 'N\t%s\t%s\n' "$ns" "$(printf '%s\n' "$c" | awk '
                    p { n = split($0, it, ","); for (i = 1; i <= n; i++) { s = it[i]; a = ""
                            if (s == "none" || s == "auto" || s == "all") continue
                            if (index(s, "/")) { a = substr(s, 1, index(s, "/") - 1); s = substr(s, index(s, "/") + 1) }
                            sub(/%[^\/]*/, "", a); h = s; c = s
                            if (index(s, ":")) { h = substr(s, 1, index(s, ":") - 1); c = substr(s, index(s, ":") + 1) }
                            sub(/-.*/, "", h); sub(/-.*/, "", c)
                            if (h ~ /^[0-9]+$/) printf "%s|%s|%s/%s ", a, h, c, pr } p = 0; next }
                    $0 == "-t" || $0 == "--tcp-ports" { p = 1; pr = "tcp" } $0 == "-u" || $0 == "--udp-ports" { p = 1; pr = "udp" }')" ;;
            rootlessport)
                ns=""; ino=""
                for f in "$d"/fd/*; do
                    l=$(readlink "$f" 2>/dev/null) || continue
                    case "$l" in */netns/*) ns=$l ;; socket:\[*) l=${l#socket:[}; ino="$ino ${l%]} " ;; esac
                done
                [ -n "$ns" ] || continue
                printf 'N\t%s\t%s\n' "$ns" "$(printf '%s\n' "$SOCK" | awk -v ino="$ino" '
                    index(ino, " " $1 " ") { printf "%s|%s|?/tcp ", $2, $3 }')" ;;
        esac
    done
}
rl_info() {   # the eight fields docker inspect gives, for the container of conmon $1
    c=$(tr '\0' '\n' 2>/dev/null < "/proc/$1/cmdline")
    cid=$(rl_arg "$c" -c); nm=$(rl_arg "$c" -n); bd=$(rl_arg "$c" -b); pf=$(rl_arg "$c" -p)
    case "$cid" in ''|*[!0-9a-f]*) return 1 ;; esac
    cpid=$(head -c 20 "$pf" 2>/dev/null | tr -cd '0-9')
    u=$(awk '/^Uid:/ { print $2; exit }' "/proc/$1/status")
    un=$(awk -F: -v u="$u" '$3 == u { print $1; exit }' /etc/passwd); un=${un:-uid$u}
    cfg="$bd/config.json"
    ns=$(grep -o '"type": *"network", *"path": *"[^"]*"' "$cfg" 2>/dev/null | head -n 1 | sed 's/.*"path": *"//; s/"$//')
    wd=$(grep -o '"cwd": *"[^"]*"' "$cfg" 2>/dev/null | head -n 1 | sed 's/.*: *"//; s/"$//')
    cj="${bd%/overlay-containers/*}/overlay-containers/containers.json"
    img=$(awk -v id="$cid" '{ i = index($0, "\"id\":\"" id "\""); if (!i) next; s = substr($0, i)
            j = index(substr(s, 2), "\"id\":\""); if (j) s = substr(s, 1, j)
            n = ""; m = ""
            if (match(s, /image-name\\":\\"[^\\]*/)) n = substr(s, RSTART + 15, RLENGTH - 15)
            if (match(s, /"image":"[0-9a-f]*"/)) m = substr(s, RSTART + 9, RLENGTH - 10)
            printf "%s\t%s", n, m; exit }' "$cj" 2>/dev/null)
    case "$img" in *"$TAB"*) ;; *) img="$TAB" ;; esac
    nets=""
    for f in "${pf%/containers/overlay-containers/*}"/containers/networks/aardvark-dns/*; do
        [ -f "$f" ] || continue
        case "${f##*/}" in aardvark.pid | *.lock) continue ;; esac
        ip=$(awk -v id="$cid" '$1 == id { print $2; exit }' "$f")
        [ -n "$ip" ] && nets="$nets${f##*/}|$ip "
    done
    if [ -z "$ns" ]; then mode=host; elif [ -n "$nets" ]; then mode=${nets%%|*}; else mode=rootless; fi
    ports=""
    [ -n "$ns" ] && ports=$(printf '%s\n' "$RLFWD" | awk -F'\t' -v ns="$ns" '$2 == ns { printf "%s", $3 }')
    printf '%s.%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$un" "$nm" "${img%%"$TAB"*}" "${img#*"$TAB"}" "$cpid" "$mode" "$ports" "$nets" "$wd"
}
if [ "${FV_CONTAINERS:-1}" = 1 ] && [ "$IN_CONTAINER" = 0 ]; then
    CSEEN=" "
    for rt in docker podman crictl rootless; do
        if [ "$rt" = rootless ]; then
            ids=$(rl_ids)
            [ -n "$ids" ] || continue
            RLFWD=$(rl_fwd)
        else
            have "$rt" || continue
            ids=$("$rt" ps -q --no-trunc 2>/dev/null) || { warn "$rt ps failed (not root?): its containers are not inventoried"; continue; }
        fi
        cn=0
        for id in $ids; do
            case "$CSEEN" in *" $id "*) continue ;; esac   # podman-docker: one container, two CLIs
            CSEEN="$CSEEN$id "
            cn=$((cn + 1))
            [ "$cn" -gt 100 ] && { warn "more than 100 running $rt containers: the rest are not inventoried"; break; }
            if [ "$rt" = crictl ]; then info=$(cri_info "$id"); elif [ "$rt" = rootless ]; then info=$(rl_info "$id"); else
            info=$("$rt" inspect --format "{{.Name}}$TAB{{.Config.Image}}$TAB{{.Image}}$TAB{{.State.Pid}}$TAB{{.HostConfig.NetworkMode}}$TAB{{range \$p, \$b := .NetworkSettings.Ports}}{{range \$b}}{{.HostIp}}|{{.HostPort}}|{{\$p}} {{end}}{{end}}$TAB{{range \$n, \$v := .NetworkSettings.Networks}}{{\$n}}|{{\$v.IPAddress}} {{end}}$TAB{{.Config.WorkingDir}}" "$id" 2>/dev/null | head -n 1 | tr -d '\r'); fi
            [ -n "$info" ] || { warn "$rt inspect failed for container $(printf '%.12s' "$id")"; continue; }
            cname=$(printf '%s' "$info" | cut -f1 | sed 's,^/,,')
            cpid=$(printf '%s' "$info" | cut -f4)
            R=/proc/$cpid/root
            case "$cpid" in ''|0|*[!0-9]*) R="" ;; esac
            # how a proxy container routes to it (Traefik, caddy-docker-proxy, nginx-proxy): tokens only, never a
            # label's or a variable's value
            hints=""
            [ "$rt" = crictl ] || [ "$rt" = rootless ] || hints=$("$rt" inspect --format '{{range $k, $v := .Config.Labels}}L {{$k}}={{$v}}{{"\n"}}{{end}}{{range .Config.Env}}E {{.}}{{"\n"}}{{end}}{{range .Config.Cmd}}A {{.}}{{"\n"}}{{end}}{{range .Args}}A {{.}}{{"\n"}}{{end}}' "$id" 2>/dev/null |
                awk '{ l = tolower($0) }
                     l ~ /^l traefik\.enable=/ { v = substr(l, 18); print "traefik.enable=" (v == "true" || v == "false" ? v : "other") }
                     l ~ /^l traefik\.(http|tcp|udp)\.routers\.[^.=]+\.rule=/ { print "traefik.router" }
                     l ~ /^l caddy(_[0-9]+)?(\.[^=]*)?=/ { print "caddy" }
                     l ~ /^e virtual_host=./ { print "virtual_host" }
                     l ~ /^a .*providers\.docker\.exposedbydefault=false/ || l ~ /^e traefik_providers_docker_exposedbydefault=false/ { print "exposedbydefault=false" }' |
                sort -u | tr '\n' ' ')
            if [ -n "$R" ]; then
                for tf in /etc/traefik/traefik.yml /etc/traefik/traefik.yaml /etc/traefik/traefik.toml /traefik.yml /traefik.toml; do
                    tff=$(ctr_file "$R" "$tf") || continue
                    grep -qiE 'exposedbydefault[[:space:]]*[:=][[:space:]]*false' "$tff" && hints="$hints exposedbydefault=false"
                done
            fi
            printf 'K\tbegin\t%s\t%s\t%s\n' "$cname" "$(printf '%s' "$info" | cut -f2-3,5-8)" "$hints"
            if [ -z "$R" ] || ! [ -d "$R/etc" ]; then
                warn "container $cname: root filesystem not readable (collector without root?)"
                printf 'K\tend\n'
                continue
            fi
            osf=$(ctr_file "$R" /etc/os-release) || osf=$(ctr_file "$R" /usr/lib/os-release) || osf=""
            if [ -n "$osf" ]; then
                ov() { sed -n "s/^$1=//p" "$osf" | head -n 1 | sed 's/^"//; s/"$//; s/^'"'"'//; s/'"'"'$//' | tr '\t\r' '  '; }
                meta os.id "$(ov ID)"; meta os.version_id "$(ov VERSION_ID)"; meta os.id_like "$(ov ID_LIKE)"
                meta os.pretty "$(ov PRETTY_NAME)"; meta os.codename "$(ov VERSION_CODENAME)"
            else
                warn "container $cname: no os-release (scratch or distroless image?)"
            fi
            meta fact.container 1
            dst=$(ctr_file "$R" /var/lib/dpkg/status) && ctr_dpkg 0 "$dst"
            if [ -d "$R/var/lib/dpkg/status.d" ]; then
                set -- "$R"/var/lib/dpkg/status.d/*
                [ -f "$1" ] && ctr_dpkg 1 "$@"
            fi
            apkf=$(ctr_file "$R" /lib/apk/db/installed) && ctr_apk "$apkf"
            # the application's own dependencies: lock files where it lives, Python packages pip installed
            wd=$(printf '%s' "$info" | cut -f8)
            case "$wd" in /*) ;; *) wd="" ;; esac
            if [ "${FV_LOCKFILES:-1}" = 1 ] && [ "${CTOT:-0}" -ge 33554432 ]; then
                warn "container $cname: lock files not sent (32 MB for all containers reached)"
            elif [ "${FV_LOCKFILES:-1}" = 1 ]; then
                LKN=0; LKB=0; CSEEN2=" "
                for g in "$R"/srv/* "$R"/opt/* "$R"/var/www/*; do [ -d "$g" ] && wd="$wd ${g#"$R"}"; done
                # shellcheck disable=SC2086
                for d in $wd /app /usr/src/app /srv/app /opt/app /home/node/app /code /var/www/html /var/www; do
                    case "$d" in /|/opt|/srv|/var|/usr|/home|/root|/etc|/proc*|/sys*|/dev*|*/node_modules*|*/vendor*) continue ;; esac
                    case "$CSEEN2" in *" $d "*) continue ;; esac
                    CSEEN2="$CSEEN2$d "
                    [ -d "$R$d" ] && ctr_safe "$R" "$d" || continue
                    lk_dir "$R" "$d" 20 8388608
                done
                CTOT=$((${CTOT:-0} + LKB))
            fi
            pn=0
            for sp in "$R"/usr/local/lib/python3*/site-packages "$R"/usr/local/lib/python3*/dist-packages \
                      "$R"/opt/*/lib/python3*/site-packages "$R"/app/.venv/lib/python3*/site-packages \
                      "$R"/opt/venv/lib/python3*/site-packages "$R"/usr/src/app/.venv/lib/python3*/site-packages; do
                [ -d "$sp" ] && ctr_safe "$R" "${sp#"$R"}" || continue
                for m in "$sp"/*.dist-info; do
                    [ -d "$m" ] || continue
                    pn=$((pn + 1)); [ "$pn" -gt 3000 ] && break 2
                    b=${m##*/}; b=${b%.dist-info}
                    printf 'L\tPyPI\t%s\t%s\t%s\n' "${b%%-[0-9]*}" "${b#*-}" "${sp#"$R"}"
                done
            done
            # Rust programs built with cargo auditable that run in it, under their paths there
            if [ -n "$AUDPROCS" ] && [ -n "$R" ]; then
                cmnt=$(readlink "/proc/$cpid/ns/mnt" 2>/dev/null)
                [ -n "$cmnt" ] && printf '%s\n' "$AUDPROCS" | awk -F '\t' -v m="$cmnt" '$1 == m && !s[$3]++ { print $2 "\t" $3 }' |
                    cap 50 container.auditable | while IFS="$TAB" read -r ap ax; do aud_hex "/proc/$ap/exe" "$ax"; done
            fi
            # rpm: querying a database can create lock files beside it, so the container's database is copied to a
            # temporary directory on the host and the host's rpm reads the copy; nothing is written to the container
            rdb=""
            for rd in /usr/lib/sysimage/rpm /var/lib/rpm; do
                if [ -d "$R$rd" ] && ctr_safe "$R" "$rd" && { [ -f "$R$rd/rpmdb.sqlite" ] || [ -f "$R$rd/Packages" ] ||
                       [ -f "$R$rd/Packages.db" ]; }; then rdb=$rd; break; fi
            done
            if [ -n "$rdb" ]; then
                rsz=$(du -sk "$R$rdb" 2>/dev/null | cut -f1)
                if ! have rpm; then
                    warn "container $cname: rpm packages not read (no rpm on the host to read a copy of its database); inventory its image instead (reachability method docker)"
                elif [ "${rsz:-0}" -gt 262144 ]; then
                    warn "container $cname: rpm database larger than 256 MB, not copied"
                elif RTMP=$(mktemp -d 2>/dev/null) && [ -d "$RTMP" ]; then
                    for x in "$R$rdb"/*; do
                        case "${x##*/}" in __db* | *.lock) continue ;; esac
                        [ -f "$x" ] && ! [ -L "$x" ] && cp "$x" "$RTMP/" 2>/dev/null
                    done
                    rout=$(rpm --dbpath "$RTMP" -qa --qf 'P\trpm\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\t%{EPOCH}\t%{VENDOR}\n' 2>/dev/null |
                           grep -v "^P${TAB}rpm${TAB}gpg-pubkey${TAB}")
                    rm -rf "${RTMP:?}"
                    if [ -n "$rout" ]; then
                        printf '%s\n' "$rout"
                    else
                        warn "container $cname: the host's rpm could not read its database (another format: $(ls "$R$rdb" 2>/dev/null | head -n 3 | tr '\n' ' '))"
                    fi
                else
                    warn "container $cname: rpm packages not read (no temporary directory)"
                fi
            fi
            printf 'K\tend\n'
        done
    done
fi
} 3>&1
exit 0
