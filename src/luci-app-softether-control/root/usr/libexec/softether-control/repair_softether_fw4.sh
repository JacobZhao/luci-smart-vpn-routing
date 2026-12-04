#!/bin/sh
# Migrate this client to native OpenVPN/fw4; control its split-tunnel connection.
# Run: sh repair_softether_fw4.sh check [source_zone]
#      sh repair_softether_fw4.sh apply [source_zone]
#      sh repair_softether_fw4.sh rollback BACKUP_DIR
#      sh repair_softether_fw4.sh setup | on | off | status
set -eu
umask 077

case "${1:-}" in
    check|apply)
        if [ -n "${SMARTVPN_SOURCE_ID:-}" ]; then
            OLD=$(python3 -B /usr/libexec/softether-control/nativeid.py source "$SMARTVPN_SOURCE_ID")
        else
            OLD=$(python3 -B /usr/libexec/softether-control/nativeid.py source)
        fi ;;
    rollback)
        [ "$#" = 2 ] || { echo 'Supply the backup directory.' >&2; exit 1; }
        marker=$(cat "$2/repair.marker") || exit 1
        OLD=${marker#softether_}
        OLD=${OLD%-v1} ;;
    *) OLD=$(python3 -B /usr/libexec/softether-control/nativeid.py) ;;
esac
case "$OLD" in
    native|cfg[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) echo 'Invalid legacy OpenVPN section identifier.' >&2; exit 1 ;;
esac
NEW="softether_$OLD"
DEV="ovpn_$OLD"
PKG='luci-app-openvpn-client'
SRC="/var/etc/openvpn-client/$OLD"
DST="/etc/openvpn/$NEW"
ZONE="${NEW}_zone"
FWD="${NEW}_forward"
VPNZONE=$DEV
INC='/var/etc/luci-app-openvpn-client.include'
SELF=$(readlink -f "$0")
AUTO_ROLLBACK=0
BACKUP=''
CONTROL_TMP=''
PROFILE_TMP=''
ROUTE_FILE='/etc/softether-control/routes.conf'
LEGACY_ROUTE_FILE='/etc/softether-routes.conf'
SESSION_ROUTES='/var/run/smart-vpn-routing/openvpn-routes.conf'
POLICY='/usr/libexec/softether-control/policyroute.py'
CONTROL_MARKER="$DST/.split-manual-v2"

say() { printf '%s\n' "$*"; }
die() { say "ERROR: $*" >&2; exit 1; }
exists() { uci -q get "$1" >/dev/null 2>&1; }
is_true() { case "$1" in 1|true|on|yes|enabled) return 0;; *) return 1;; esac; }
zone_sections() { uci -q show firewall | sed -n 's/^\(firewall\.[^.]*\)=zone$/\1/p'; }
zone_exists() {
    for ze_sec in $(zone_sections); do
        [ "$(uci -q get "$ze_sec.name")" = "$1" ] && return 0
    done
    return 1
}
pending_check() {
    for pc_pkg in firewall openvpn "$PKG"; do
        [ -z "$(uci -q changes "$pc_pkg" 2>/dev/null || :)" ] ||
            die "Pending UCI changes in $pc_pkg. Save or revert them before continuing."
    done
}
save_option() {
    if uci -q get "$1" > "$BACKUP/$2.value"; then
        : > "$BACKUP/$2.present"
    else
        rm -f "$BACKUP/$2.value"
    fi
}
restore_option() {
    if [ -f "$rb_dir/$2.present" ]; then
        uci set "$1=$(cat "$rb_dir/$2.value")"
    else
        uci -q delete "$1" 2>/dev/null || :
    fi
}
placeholder() {
    [ -f "$1" ] && awk '/^[[:space:]]*(#|$)/ {next} {exit 1}' "$1"
}

# Deliberately accepts only the known generated profile and ordinary options.
# Refuse arbitrary includes, file paths, or custom script hooks.
profile() {
    awk -v dev="$DEV" '
      function bad() {print "Unsupported profile line " NR " (directive or path needs review)" > "/dev/stderr"; exit 1}
      /^[[:space:]]*(#|;|$)/ {print; next}
      $1 == "dev" {if (NF != 2 || $2 != dev || ++ndev != 1) bad(); print; next}
      $1 == "dev-type" {if (NF != 2 || $2 != "tun" || ++ntype != 1) bad(); print; next}
      $1 == "up" || $1 == "down" || $1 == "ipchange" || $1 == "route-up" {
        if (NF != 2 || $2 != $1 ".sh") bad(); next
      }
      $1 == "tls-verify" {if (NF != 2 || $2 != "tls-verify.sh") bad(); print; next}
      $1 == "script-security" {if (NF != 2 || $2 !~ /^[23]$/) bad(); next}
      $1 == "log" || $1 == "log-append" {if (NF != 2 || $2 != "openvpn.log") bad(); next}
      $1 ~ /^(ca|cert|key|auth-user-pass|tls-auth|tls-crypt)$/ {
        if ($2 != $1 || NF < 2 || NF > 3) bad()
        if (NF == 3 && ($1 != "tls-auth" || $3 !~ /^[01]$/)) bad()
        print; next
      }
      $1 == "http-proxy" || $1 == "socks-proxy" {
        if (NF < 3 || NF > 4 || (NF == 4 && $4 != "proxy-auth")) bad(); print; next
      }
      $1 ~ /^(client|float|remote|proto|resolv-retry|nobind|persist-key|persist-tun|auth-nocache|route-nopull|verb|cipher|auth|data-ciphers|data-ciphers-fallback|route|route-gateway|route-metric|route-delay|pull-filter|remote-cert-tls|verify-x509-name|tls-version-min|tls-version-max|comp-lzo|compress|allow-compression|disable-dco|connect-retry|connect-timeout|remote-random|explicit-exit-notify|mssfix|tun-mtu|ping|ping-restart|keepalive)$/ {print; next}
      {bad()}
      END {if (ndev != 1 || ntype != 1) exit 1; print "script-security 2"}
    ' "$SRC/client.conf"
}

basic_requirements() {
    [ "$(id -u)" = 0 ] || die 'Run this script as root on iStoreOS.'
    for br_cmd in uci ubus fw4 awk sed grep cp mv rm chmod mkdir mktemp readlink date cmp; do
        command -v "$br_cmd" >/dev/null 2>&1 || die "Missing command: $br_cmd"
    done
    [ -x /etc/init.d/openvpn ] || die 'Native /etc/init.d/openvpn is missing.'
    [ -x /etc/init.d/firewall ] || die 'Firewall init script is missing.'
    [ -x "/etc/init.d/$PKG" ] || die 'Expected legacy client init script is missing.'
}

preflight() {
    basic_requirements
    pending_check
    [ "$(uci -q get "$PKG.$OLD" || :)" = clients ] || die "Missing expected $PKG.$OLD clients section."
    [ -f "$SRC/client.conf" ] && [ ! -L "$SRC/client.conf" ] || die "Generated profile missing or is a symlink: $SRC/client.conf"
    [ ! -e "$DST" ] && [ ! -L "$DST" ] || die "Destination already exists: $DST. Refusing a second migration."
    for pf_key in "openvpn.$NEW" "firewall.$ZONE" "firewall.$FWD"; do
        ! exists "$pf_key" || die "UCI section already exists: $pf_key"
    done
    ! zone_exists "$VPNZONE" || die "Firewall zone name already exists: $VPNZONE"
    [ -z "$(uci -q get "$PKG.$OLD.routes" || :)" ] || die 'GUI static routes exist. Translate/review them before migration; this script will not discard them.'
    [ "$(uci -q get "$PKG.$OLD.dev" || :)" = tun ] || die 'This repair is specifically for the confirmed TUN profile.'
    profile >/dev/null || die 'Profile contains unexpected directives; no changes made.'
    placeholder "$SRC/route-up.sh" || die 'route-up.sh is not the expected empty plugin placeholder.'
    placeholder "$SRC/tls-verify.sh" || die 'tls-verify.sh contains custom validation; review it before migration.'
    grep -F 'ipcalc.sh ${ifconfig_local} ${ifconfig_netmask}' "$SRC/up.sh" >/dev/null ||
        die 'up.sh does not match the diagnosed plugin implementation.'
    for pf_file in ca auth-user-pass; do
        [ -s "$SRC/$pf_file" ] && [ ! -L "$SRC/$pf_file" ] || die "Missing or unexpected credential asset: $pf_file"
    done
    for pf_file in cert key tls-auth tls-crypt proxy-auth; do
        [ ! -L "$SRC/$pf_file" ] || die "Refusing symlink asset: $pf_file"
    done
    for pf_file in $(awk '$1 ~ /^(ca|cert|key|auth-user-pass|tls-auth|tls-crypt)$/ {print $2} ($1 == "http-proxy" || $1 == "socks-proxy") && NF == 4 {print $4}' "$SRC/client.conf"); do
        [ -s "$SRC/$pf_file" ] || die "Referenced asset is missing or empty: $pf_file"
    done
    SOURCE_ZONE=''
    if [ "$#" -gt 0 ]; then
        case "$1" in ''|*[!A-Za-z0-9_-]*) die 'Invalid source-zone name.';; esac
        zone_exists "$1" || die "Source firewall zone does not exist: $1"
        SOURCE_ZONE=$1
    elif zone_exists lan; then
        SOURCE_ZONE=lan
    fi
    [ "$SOURCE_ZONE" != "$VPNZONE" ] || die 'Source and VPN zones must differ.'
    BOOT_BEFORE=0
    /etc/init.d/openvpn enabled && BOOT_BEFORE=1
    if [ "$BOOT_BEFORE" = 0 ]; then
        for pf_sec in $(uci -q show openvpn 2>/dev/null | sed -n 's/^\(openvpn\.[^.]*\)=openvpn$/\1/p'); do
            if is_true "$(uci -q get "$pf_sec.enabled" || :)" || is_true "$(uci -q get "$pf_sec.enable" || :)"; then
                die 'Other enabled native OpenVPN instances exist; enabling boot would affect them.'
            fi
        done
        for pf_conf in /etc/openvpn/*.conf; do
            [ ! -f "$pf_conf" ] || die 'Top-level /etc/openvpn/*.conf exists; review native autostart before migration.'
        done
    fi
    fw4 check >/dev/null || die 'Existing fw4 configuration does not validate.'
    say "Profile: $OLD -> native OpenVPN $NEW; device: $DEV"
    if [ -n "$SOURCE_ZONE" ]; then
        say "Forwarding: $SOURCE_ZONE -> $VPNZONE only, with masquerading; replies allowed."
    else
        say 'No lan firewall zone exists: router-only VPN, with no new LAN forwarding.'
    fi
    say 'VPN input REJECT, output ACCEPT, forward REJECT. No reverse forwarding is added.'
    say 'Existing server-pushed routes are preserved, including its full-tunnel redirect. DNS integration is not added.'
}

rollback_impl() {
    rb_dir=$1
    [ -f "$rb_dir/repair.marker" ] && [ "$(cat "$rb_dir/repair.marker")" = "$NEW-v1" ] || {
        say 'Invalid backup directory.' >&2; return 1;
    }
    [ ! -f "$rb_dir/rolled-back" ] || { say 'This backup has already been rolled back.' >&2; return 1; }
    rb_status=0
    /etc/init.d/openvpn stop "$NEW" >/dev/null 2>&1 || :
    for rb_key in "openvpn.$NEW" "firewall.$FWD" "firewall.$ZONE"; do
        uci -q delete "$rb_key" 2>/dev/null || :
    done
    if [ -f "$rb_dir/source-changed" ]; then
        if [ "$(uci -q get "$PKG.$OLD" || :)" = clients ]; then
            restore_option "$PKG.$OLD.enabled" old-enabled || rb_status=1
        else
            say 'Original plugin section no longer exists; it was not recreated.' >&2
            rb_status=1
        fi
    fi
    if [ -f "$rb_dir/include-changed" ]; then
        if [ "$(uci -q get firewall.openvpn_client.path || :)" = "$INC" ]; then
            restore_option firewall.openvpn_client.enabled include-enabled || rb_status=1
        else
            say 'Shared firewall include was changed later; leaving it untouched.' >&2
            rb_status=1
        fi
    fi
    for rb_pkg in openvpn firewall "$PKG"; do
        [ ! -f "/etc/config/$rb_pkg" ] || uci -q commit "$rb_pkg" || rb_status=1
    done
    if [ -f "$rb_dir/openvpn-created" ] && [ -z "$(uci -q show openvpn 2>/dev/null || :)" ]; then
        rm -f /etc/config/openvpn || rb_status=1
    fi
    if [ -f "$DST/.repair-backup" ] && [ "$(cat "$DST/.repair-backup")" = "$rb_dir" ]; then
        mv "$DST" "$rb_dir/migrated-files" || rb_status=1
    fi
    if [ -f "$rb_dir/boot-changed" ]; then
        uci -q show openvpn > "$rb_dir/openvpn.after-rollback.show" 2>/dev/null || :
        rb_new_autostart=0
        for rb_conf in /etc/openvpn/*.conf; do [ ! -f "$rb_conf" ] || rb_new_autostart=1; done
        if [ "$rb_new_autostart" = 0 ] && cmp -s "$rb_dir/openvpn.before.show" "$rb_dir/openvpn.after-rollback.show"; then
            /etc/init.d/openvpn disable || rb_status=1
        else
            say 'Other native OpenVPN configuration changed; boot enablement was left untouched.' >&2
        fi
    fi
    if fw4 check >/dev/null; then /etc/init.d/firewall reload || rb_status=1; else rb_status=1; fi
    if [ -f "$rb_dir/old-enabled.value" ] && [ "$(cat "$rb_dir/old-enabled.value")" = 1 ]; then
        "/etc/init.d/$PKG" start "$OLD" || rb_status=1
    fi
    [ "$rb_status" = 0 ] && : > "$rb_dir/rolled-back"
    say "Rollback finished; backup retained: $rb_dir"
    return "$rb_status"
}

on_exit() {
    ex_status=$1
    trap - 0 HUP INT TERM
    if [ -n "$CONTROL_TMP" ]; then rm -rf "$CONTROL_TMP" || :; fi
    if [ -n "$PROFILE_TMP" ]; then rm -f "$PROFILE_TMP" || :; fi
    if [ "$ex_status" -ne 0 ] && [ "$AUTO_ROLLBACK" = 1 ]; then
        set +e
        say "Installation failed; attempting scoped rollback from $BACKUP" >&2
        rollback_impl "$BACKUP"
        say "Review rollback results. Persistent recovery command: sh '$BACKUP/repair_softether_fw4.sh' rollback '$BACKUP'" >&2
    fi
    exit "$ex_status"
}
trap 'on_exit $?' 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM

apply() {
    preflight "$@"
    BACKUP=$(mktemp -d "/root/softether-$OLD-backup.XXXXXX")
    chmod 700 "$BACKUP"
    printf '%s\n' "$NEW-v1" > "$BACKUP/repair.marker"
    cp "$SELF" "$BACKUP/repair_softether_fw4.sh"
    mkdir "$BACKUP/config" "$BACKUP/runtime" "$BACKUP/staged"
    for ap_pkg in firewall openvpn "$PKG"; do
        if [ -f "/etc/config/$ap_pkg" ]; then cp -p "/etc/config/$ap_pkg" "$BACKUP/config/$ap_pkg"; fi
    done
    cp -R "$SRC/." "$BACKUP/runtime/"
    uci -q show openvpn > "$BACKUP/openvpn.before.show" 2>/dev/null || :
    save_option "$PKG.$OLD.enabled" old-enabled
    save_option firewall.openvpn_client.enabled include-enabled
    printf '%s\n' "$BOOT_BEFORE" > "$BACKUP/native-boot-before"
    printf '%s\n' "$SOURCE_ZONE" > "$BACKUP/source-zone"
    profile > "$BACKUP/staged/client.conf"
    for ap_file in ca cert key auth-user-pass tls-auth tls-crypt proxy-auth tls-verify.sh; do
        [ ! -f "$SRC/$ap_file" ] || cp "$SRC/$ap_file" "$BACKUP/staged/$ap_file"
    done
    chmod 600 "$BACKUP/staged/"*
    chmod 700 "$BACKUP/staged/tls-verify.sh"
    printf '%s\n' "$BACKUP" > "$BACKUP/staged/.repair-backup"
    chmod -R go-rwx "$BACKUP"
    say "Backup: $BACKUP"
    say "Rollback: sh '$BACKUP/repair_softether_fw4.sh' rollback '$BACKUP'"

    AUTO_ROLLBACK=1
    mkdir -p /etc/openvpn
    mv "$BACKUP/staged" "$DST"
    if [ ! -e /etc/config/openvpn ]; then
        : > "$BACKUP/openvpn-created"
        : > /etc/config/openvpn
    fi
    : > "$BACKUP/source-changed"
    uci set "$PKG.$OLD.enabled=0"
    uci commit "$PKG"
    # Delete the exact procd instance before plugin cleanup, avoiding respawn.
    ubus call service delete "{\"name\":\"$PKG\",\"instance\":\"${PKG}_$OLD\"}" >/dev/null 2>&1 || :
    "/etc/init.d/$PKG" stop "$OLD" >/dev/null 2>&1 || :
    ap_service=$(ubus call service list '{"name":"luci-app-openvpn-client"}') || die 'Could not verify that the legacy instance stopped.'
    if printf '%s\n' "$ap_service" | grep -F "\"${PKG}_$OLD\"" >/dev/null; then
        die 'Legacy procd instance is still registered; refusing to start a duplicate tunnel.'
    fi
    ap_other=0
    for ap_sec in $(uci -q show "$PKG" | sed -n "s/^\($PKG\.[^.]*\)=clients$/\1/p"); do
        [ "$(uci -q get "$ap_sec.enabled" || :)" != 1 ] || ap_other=1
    done
    if [ "$ap_other" = 0 ] && [ "$(uci -q get firewall.openvpn_client.path || :)" = "$INC" ]; then
        : > "$BACKUP/include-changed"
        uci set firewall.openvpn_client.enabled=0
    fi
    uci set "openvpn.$NEW=openvpn"
    uci set "openvpn.$NEW.enabled=1"
    uci set "openvpn.$NEW.config=$DST/client.conf"
    uci set "firewall.$ZONE=zone"
    uci set "firewall.$ZONE.name=$VPNZONE"
    uci add_list "firewall.$ZONE.device=$DEV"
    uci set "firewall.$ZONE.input=REJECT"
    uci set "firewall.$ZONE.output=ACCEPT"
    uci set "firewall.$ZONE.forward=REJECT"
    uci set "firewall.$ZONE.masq=1"
    uci set "firewall.$ZONE.mtu_fix=1"
    if [ -n "$SOURCE_ZONE" ]; then
        uci set "firewall.$FWD=forwarding"
        uci set "firewall.$FWD.src=$SOURCE_ZONE"
        uci set "firewall.$FWD.dest=$VPNZONE"
    fi
    uci commit openvpn
    uci commit firewall
    fw4 check >/dev/null
    /etc/init.d/firewall reload
    if [ "$BOOT_BEFORE" = 0 ]; then
        : > "$BACKUP/boot-changed"
        /etc/init.d/openvpn enable
    fi
    /etc/init.d/openvpn start "$NEW"
    : > "$BACKUP/installed"
    AUTO_ROLLBACK=0
    say 'Migration installed. This does not yet confirm a successful VPN connection.'
    say "Inspect: logread -e '$NEW'"
    say 'Look for Initialization Sequence Completed, then test the intended remote host.'
    say "Rollback: sh '$BACKUP/repair_softether_fw4.sh' rollback '$BACKUP'"
}

# Controls below apply only to the already migrated native instance.
control_requirements() {
    [ "$(id -u)" = 0 ] || die 'Run this script as root on iStoreOS.'
    for cr_cmd in uci ubus jsonfilter ip awk grep cp mv rm chmod mkdir mktemp cmp sleep; do
        command -v "$cr_cmd" >/dev/null 2>&1 || die "Missing command: $cr_cmd"
    done
    [ -x /etc/init.d/openvpn ] || die 'Native /etc/init.d/openvpn is missing.'
    [ "$(uci -q get "openvpn.$NEW" || :)" = openvpn ] &&
        [ "$(uci -q get "openvpn.$NEW.config" || :)" = "$DST/client.conf" ] ||
        die 'The expected migrated native instance/config was not found. Complete the original migration first.'
    [ -f "$DST/client.conf" ] && [ ! -L "$DST/client.conf" ] && [ ! -L "$DST" ] ||
        die 'The persistent VPN profile is missing or is an unexpected symlink.'
}
control_pending_check() {
    [ -z "$(uci -q changes openvpn 2>/dev/null || :)" ] ||
        die 'Pending UCI changes in openvpn. Save or revert them before continuing.'
}
control_clear_runtime_flags() {
    # Clear only this instance's state overrides, never other runtime options.
    uci -q -P /var/state revert "openvpn.$NEW.enabled" 2>/dev/null || :
    uci -q -P /var/state revert "openvpn.$NEW.enable" 2>/dev/null || :
}
control_overrides_check() {
    # This is the effective UCI view used by the native init script.
    [ "$(uci -q -c "$1" -P /var/state get "openvpn.$NEW.config" || :)" = "$DST/client.conf" ] ||
        die 'A runtime override points this instance at a different profile.'
    for cv_opt in up down ipchange route_up route_pre_down; do
        [ -z "$(uci -q -c "$1" -P /var/state get "openvpn.$NEW.$cv_opt" || :)" ] ||
            die "Custom UCI hook $cv_opt needs review before split/manual setup."
    done
    for cv_pair in "dev:$DEV" 'dev_type:tun' 'script_security:2'; do
        cv_value=$(uci -q -c "$1" -P /var/state get "openvpn.$NEW.${cv_pair%%:*}" || :)
        [ -z "$cv_value" ] || [ "$cv_value" = "${cv_pair#*:}" ] || die 'Conflicting UCI device or script-security override.'
    done
    if grep -E '^[[:space:]]*tls-verify[[:space:]]' "$DST/client.conf" >/dev/null; then
        placeholder "$DST/tls-verify.sh" || die 'Custom tls-verify.sh needs review before split/manual setup.'
    fi
}
control_overlap_check() {
    "$POLICY" check-openvpn "$@" || die 'Review the VPN service assignments and destinations on the Routing tab.'
}
control_stop() {
    cs_services=$(ubus call service list '{"name":"openvpn"}') || die 'Could not inspect the native instance before stopping it.'
    cs_pid=$(printf '%s\n' "$cs_services" | jsonfilter -e "@.openvpn.instances.$NEW.pid" 2>/dev/null || :)
    case "$cs_pid" in
        ''|0) cs_pid='';;
        *[!0-9]*) die 'Unexpected native process ID; no stop requested.';;
    esac
    "$POLICY" cancel
    /etc/init.d/openvpn stop "$NEW" >/dev/null 2>&1 || :
    # procd stop is asynchronous; wait for the old process and TUN to close.
    cs_wait=0
    while :; do
        cs_services=$(ubus call service list '{"name":"openvpn"}') || die 'Could not verify that the native instance stopped.'
        cs_busy=0
        if printf '%s\n' "$cs_services" | grep -F "\"$NEW\"" >/dev/null; then cs_busy=1; fi
        if [ -n "$cs_pid" ] && kill -0 "$cs_pid" 2>/dev/null; then cs_busy=1; fi
        if ip link show dev "$DEV" >/dev/null 2>&1; then cs_busy=1; fi
        [ "$cs_busy" = 0 ] && break
        [ "$cs_wait" -lt 20 ] || die 'Timed out waiting for this VPN process/device to stop. Inspect its logs before retrying; the profile was not replaced.'
        sleep 1
        cs_wait=$((cs_wait + 1))
    done
}
split_profile() {
    awk -v dev="$DEV" -v routes="$SESSION_ROUTES" -v policy="$ROUTE_FILE" -v oldroutes="$LEGACY_ROUTE_FILE" -v legacy="${1:-}" '
        function bad() {print "Unsupported split-tunnel profile line " NR " (review directive or hook)" > "/dev/stderr"; exit 1}
        /^[[:space:]]*(#|;|$)/ {print; next}
        $1 == "config" && NF == 2 && ($2 == routes || $2 == oldroutes || $2 == policy) {next}
        $1 ~ /^(redirect-gateway|redirect-private|route|route-ipv6|route-nopull)$/ {next}
        $1 == "dev" {if (NF != 2 || $2 != dev || ++ndev != 1) bad(); print; next}
        $1 == "dev-type" {if (NF != 2 || $2 != "tun" || ++ntype != 1) bad(); print; next}
        $1 == "tls-verify" {if (NF != 2 || $2 != "tls-verify.sh") bad(); print; next}
        $1 ~ /^(client|float|remote|proto|resolv-retry|nobind|persist-key|persist-tun|auth-nocache|verb|cipher|auth|data-ciphers|data-ciphers-fallback|route-gateway|route-metric|route-delay|pull-filter|remote-cert-tls|verify-x509-name|tls-version-min|tls-version-max|comp-lzo|compress|allow-compression|disable-dco|connect-retry|connect-timeout|remote-random|explicit-exit-notify|mssfix|tun-mtu|ping|ping-restart|keepalive|ca|cert|key|auth-user-pass|tls-auth|tls-crypt|http-proxy|socks-proxy|script-security)$/ {print; next}
        {bad()}
        END {if (ndev != 1 || ntype != 1) exit 1
            print "route-nopull"
            if (legacy == "legacy") {
                # Compare an inline route tail against the validated local policy.
                while ((getline line < policy) > 0)
                    if (line ~ /^route /) print line
                close(policy)
            } else print "config " (legacy == "v3" ? oldroutes : routes)}
    ' "$DST/client.conf"
}
control_setup() {
    control_requirements
    control_pending_check
    control_overlap_check
    control_overrides_check /etc/config
    split_profile >/dev/null || die 'Profile requires review; no changes made.'
    BACKUP=$(mktemp -d "/root/softether-$OLD-control.XXXXXX")
    chmod 700 "$BACKUP"
    cp "$SELF" "$BACKUP/repair_softether_fw4.sh"
    cp "$DST/client.conf" "$BACKUP/client.conf.before"
    save_option "openvpn.$NEW.enabled" native-enabled
    save_option "openvpn.$NEW.enable" native-enable
    [ ! -f "$CONTROL_MARKER" ] || cp "$CONTROL_MARKER" "$BACKUP/marker.before"
    split_profile > "$BACKUP/client.conf.new"
    chmod 600 "$BACKUP/"*
    say "Split/manual backup: $BACKUP"
    control_stop
    "$POLICY" prepare
    # Persist OFF before replacing the profile; a later failure stays off at boot.
    uci set "openvpn.$NEW.enabled=0"
    uci set "openvpn.$NEW.enable=0"
    uci commit openvpn
    control_clear_runtime_flags
    mv "$BACKUP/client.conf.new" "$DST/client.conf"
    printf '%s\n' "$NEW-split-manual-v2" > "$CONTROL_MARKER"
    chmod 600 "$CONTROL_MARKER"
    say 'OpenVPN is configured to use the destinations saved on the Routing tab.'
    say 'This instance is OFF and will remain off after reboot. Other instances are unchanged.'
    say "Start manually: sh '$SELF' on"
}
control_on() {
    control_requirements
    on_service=$(ubus call service list '{"name":"openvpn"}') || die 'Could not verify OpenVPN startup state.'
    if [ -n "$(printf '%s\n' "$on_service" | jsonfilter -e "@.openvpn.instances.$NEW" 2>/dev/null)" ] || ip link show dev "$DEV" >/dev/null 2>&1; then
        die 'This OpenVPN instance is already active. Disconnect before starting a new policy snapshot.'
    fi
    control_pending_check
    [ -f "$CONTROL_MARKER" ] && [ "$(cat "$CONTROL_MARKER")" = "$NEW-split-manual-v2" ] ||
        die 'Run setup once before using on.'
    [ "$(uci -q get "openvpn.$NEW.enabled" || :)" = 0 ] &&
        [ "$(uci -q get "openvpn.$NEW.enable" || :)" = 0 ] ||
        die 'Persistent startup flags changed. Run setup to restore manual startup.'
    control_overlap_check "$DST/client.conf"
    CONTROL_TMP=$(mktemp -d "/tmp/softether-$OLD-control.XXXXXX")
    chmod 700 "$CONTROL_TMP"
    mkdir "$CONTROL_TMP/delta"
    split_profile > "$CONTROL_TMP/checked.conf" || die 'The profile now contains unsupported options; review it before on.'
    upgrade_profile=0
    if ! cmp -s "$CONTROL_TMP/checked.conf" "$DST/client.conf"; then
        split_profile legacy > "$CONTROL_TMP/legacy.conf"
        if ! cmp -s "$CONTROL_TMP/legacy.conf" "$DST/client.conf"; then
            split_profile v3 > "$CONTROL_TMP/legacy.conf"
        fi
        cmp -s "$CONTROL_TMP/legacy.conf" "$DST/client.conf" || die 'Split routes changed outside Smart VPN Routing. Run setup again.'
        upgrade_profile=1
    fi
    cp /etc/config/openvpn "$CONTROL_TMP/openvpn"
    chmod 600 "$CONTROL_TMP/openvpn"
    uci -c "$CONTROL_TMP" -t "$CONTROL_TMP/delta" set "openvpn.$NEW.enabled=1"
    uci -c "$CONTROL_TMP" -t "$CONTROL_TMP/delta" commit openvpn
    control_clear_runtime_flags
    [ "$(uci -q -c "$CONTROL_TMP" -P /var/state get "openvpn.$NEW.enabled" || :)" = 1 ] ||
        die 'A runtime UCI override prevents this private manual start.'
    control_overrides_check "$CONTROL_TMP"
    "$POLICY" prepare
    if [ "$upgrade_profile" = 1 ]; then
        # Upgrade only a previously generated native route tail.
        # Keep the replacement on the same filesystem and leave the credentials in place.
        PROFILE_TMP=$(mktemp "$DST/.routes-profile.XXXXXX")
        cat "$CONTROL_TMP/checked.conf" > "$PROFILE_TMP"
        mv -f "$PROFILE_TMP" "$DST/client.conf"
        PROFILE_TMP=''
    fi
    if ! UCI_CONFIG_DIR="$CONTROL_TMP" /etc/init.d/openvpn start "$NEW"; then
        "$POLICY" stop
        die 'The native OpenVPN start failed.'
    fi
    say 'Manual start requested; persistent startup remains OFF.'
    say "Inspect: logread -e '$NEW'"
    say 'Look for Initialization Sequence Completed and test a host in each remote subnet.'
}
control_off() {
    control_requirements
    control_pending_check
    control_stop
    "$POLICY" stop
    control_clear_runtime_flags
    say 'This VPN instance is stopped. Other OpenVPN instances were not stopped.'
}
control_status() {
    control_requirements
    ct_services=$(ubus call service list '{"name":"openvpn"}') || die 'Could not read procd status.'
    ct_running=$(printf '%s\n' "$ct_services" | jsonfilter -e "@.openvpn.instances.$NEW.running" 2>/dev/null || :)
    ct_pid=$(printf '%s\n' "$ct_services" | jsonfilter -e "@.openvpn.instances.$NEW.pid" 2>/dev/null || :)
    say "Instance: $NEW; procd running: ${ct_running:-false}; PID: ${ct_pid:-none}"
    say "Persistent startup: enabled=$(uci -q get "openvpn.$NEW.enabled" || :), enable=$(uci -q get "openvpn.$NEW.enable" || :)"
    if [ -f "$CONTROL_MARKER" ]; then say 'Split/manual setup marker: present'; else say 'Split/manual setup marker: absent'; fi
    if ip link show dev "$DEV" >/dev/null 2>&1; then
        ip -4 addr show dev "$DEV"
        ip -4 route show dev "$DEV"
    else
        say "Tunnel device $DEV is absent."
    fi
    say 'A running process or tunnel device alone does not prove connectivity.'
    say "Inspect current logs with: logread -e '$NEW'"
}

[ "$#" -ge 1 ] || die 'Usage: check [source_zone] | apply [source_zone] | rollback BACKUP_DIR | setup | on | off | status'
action=$1
shift
case "$action" in
    check) [ "$#" -le 1 ] || die 'Too many arguments.'; preflight "$@"; say 'Preflight passed; no configuration changes made.';;
    apply) [ "$#" -le 1 ] || die 'Too many arguments.'; apply "$@";;
    setup|on|off|status)
        [ "$#" = 0 ] || die 'This command takes no additional arguments.'
        "control_$action"
        ;;
    rollback)
        [ "$#" = 1 ] || die 'Supply the backup directory.'
        basic_requirements
        pending_check
        rb_path=$(readlink -f "$1")
        set +e
        rollback_impl "$rb_path"
        exit $?
        ;;
    *) die 'Usage: check [source_zone] | apply [source_zone] | rollback BACKUP_DIR | setup | on | off | status';;
esac
