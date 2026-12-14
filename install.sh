#!/bin/sh
# Installs the plugin on OPNsense: sh install.sh            Removes it again: sh install.sh remove
# Nothing is enabled by the installation. Do that yourself under Services > unhole.
set -e
cd "$(dirname "$0")"
[ -x /usr/local/sbin/configctl ] || { echo "This is not OPNsense." >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Must be run as root." >&2; exit 1; }

case ${1:-} in ''|remove|fjern) ;; *) echo "Usage: sh install.sh [remove]" >&2; exit 1 ;; esac

FILES=$(cd src && find . -type f | sed 's|^\./||')
if [ -n "$1" ]; then
    for f in $FILES; do rm -f "/usr/local/$f"; done
    for d in controllers models views; do
        find "/usr/local/opnsense/mvc/app/$d/OPNsense/Unhole" -type d -empty -delete 2>/dev/null || true
    done
    rmdir /usr/local/opnsense/scripts/unhole 2>/dev/null || true
else
    for f in $FILES; do
        case $f in *.py) mode=755 ;; *) mode=644 ;; esac
        mkdir -p "/usr/local/$(dirname "$f")"
        install -m $mode "src/$f" "/usr/local/$f"
    done
fi
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
service configd restart
sleep 2
configctl cron restart
configctl filter reload
if [ -n "$1" ]; then
    pfctl -q -t unhole_bypass -T kill 2>/dev/null || true
    rm -f /var/run/unhole.json /var/run/unhole.json.lock /var/run/unhole_bypass.txt
    echo "Removed. The rules are gone. The settings are still in config.xml."
else
    echo "Installed. Open Services > unhole in OPNsense. Log out and in again if the menu item is missing."
fi
