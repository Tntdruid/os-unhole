#!/bin/sh
# Installerer pluginnet på OPNsense: sh install.sh            Fjerner det igen: sh install.sh fjern
# Intet slås til af installationen. Det gør du selv under Services > unhole.
set -e
cd "$(dirname "$0")"
[ -x /usr/local/sbin/configctl ] || { echo "Dette er ikke en OPNsense." >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Skal køres som root." >&2; exit 1; }

FILES=$(cd src && find . -type f | sed 's|^\./||')
if [ "$1" = fjern ]; then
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
if [ "$1" = fjern ]; then
    pfctl -q -t unhole_bypass -T kill 2>/dev/null || true
    rm -f /var/run/unhole.json /var/run/unhole.json.lock /var/run/unhole_bypass.txt
    echo "Fjernet. Reglerne er taget ud. Indstillingerne ligger stadig i config.xml."
else
    echo "Installeret. Åbn Services > unhole i OPNsense. Log ud og ind igen, hvis menupunktet mangler."
fi
