<p align="center"><img src="logo.svg" width="96" alt=""></p>

# os-unhole

**English** · [Dansk](README.da.md)

OPNsense plugin that sends all DNS through [unhole](https://github.com/Tntdruid/unhole), also from devices with a
hard-coded DNS server such as `8.8.8.8`. Enter the IP addresses of your unhole servers under **Services → unhole**.

| Bypassing DNS | What happens |
|---|---|
| Port 53, IPv4 | Sent to the first unhole server that answers (or blocked, if you choose that) |
| Port 53, IPv6 | The same, if you have entered an IPv6 server. Otherwise blocked, so the device uses IPv4 |
| Port 853 (DoT and DoQ) | Blocked, so the device falls back to plain DNS |
| Port 443 (DoH) | **Not caught.** It looks like normal web traffic. Block known DoH servers with a list in unhole |

- **The rules do not take DNS down.** The plugin checks the servers every minute. If the first one does not answer, the
  next one is used. If none of them answer, the rules are removed until one does. It can take up to a minute to notice.
- **Applies to new connections.** A device that already has an open connection to another DNS server keeps it until it is
  closed. After the firewall restarts, it can also take up to a minute before the rules are there.
- **Your own rules are not touched**, and your own port forwards always win. Disable the plugin, and its rules are gone.
- **Never towards the internet.** Networks with a gateway are rejected and skipped.
- **Always exempt:** the unhole servers, the firewall itself, and what you enter under Exceptions. If you have other DNS
  servers with their own Unbound, such as a Pi-hole, enter them there, or they will stop working. The IPv4 address is
  enough: the IPv6 addresses of the machine are found from its network card and exempted too. It can take up to a minute
  before a completely new address is included.

The plugin does not replace DHCP. Keep handing out unhole as the DNS server, so that devices ask it directly. If unhole is
on the same network as the device, redirected queries appear to come from the firewall, because the reply could not find its
way back otherwise. Those queries therefore get the first group in unhole. If unhole is on another network, it sees the
real device.

Do not use IPv6 addresses that change when your internet provider gives you a new prefix.

## Installation

Tested on OPNsense 26.7. Try it on an OPNsense you can do without first, and make a backup under **System → Configuration
→ Backups**.

```bash
git clone https://github.com/Tntdruid/os-unhole
cd os-unhole
ssh root@<OPNsense> mkdir -p /root/os-unhole
scp -r install.sh src root@<OPNsense>:/root/os-unhole/
ssh root@<OPNsense> sh /root/os-unhole/install.sh
```

Nothing is enabled by the installation. Remove the plugin again with `sh /root/os-unhole/install.sh remove`. A major
OPNsense upgrade may require you to install it again.

If something goes wrong, remove the rules from the console: `rm /var/run/unhole.json; configctl filter reload`. They are
back within a minute if the plugin is still enabled.

## See what it does

```sh
configctl unhole status
grep unhole /tmp/rules.debug
```

## Tests

```bash
git clone --depth 1 https://github.com/opnsense/core .opnsense-core
php tests/rules_test.php       # the rules, made by OPNsense's own code
python3 tests/monitor_test.py  # the monitoring
```

On GitHub, the rules are also read by `pfctl` on a real FreeBSD.

The comments in the code are in Danish. This plugin is not made by or affiliated with OPNsense.

## License

[MIT](LICENSE)
