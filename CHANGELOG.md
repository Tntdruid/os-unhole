# Changelog

## 0.2 (2026-12-14)

- The settings page, messages and installation script are now in English.
- README in English and Danish, a logo, and the MIT license.
- `install.sh remove` removes the plugin. `fjern` still works.

## 0.1.1 (2026-12-14)

- Fixed: an exempt Pi-hole or other DNS server timed out on new names, because its lookups over IPv6 were blocked. The
  plugin now finds the IPv6 addresses of the exempt machines and the unhole servers by itself and exempts them too.
- The web page shows the addresses it has found.

Tested on OPNsense 26.7.11 with three Pi-holes and IPv6.

## 0.1 (2026-12-13)

First release.

- Sends bypassing DNS to the first unhole server that answers, or blocks it.
- Blocks encrypted DNS on port 853 (DoT and DoQ).
- Checks the servers every minute, switches server by itself, and removes the rules if none of them answer.
- Page under Services → unhole with settings and status.
- `install.sh` installs and removes the plugin.

Tested on OPNsense 26.7. IPv6 has not been tested in practice.
