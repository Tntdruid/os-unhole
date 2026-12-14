<p align="center"><img src="logo.svg" width="96" alt=""></p>

# os-unhole

[English](README.md) · **Dansk**

Plugin til OPNsense, der sender al DNS gennem [unhole](https://github.com/Tntdruid/unhole), også fra enheder med en fast
DNS-server som `8.8.8.8`. Skriv IP-adresserne på dine unhole-servere under **Services → unhole**.

| DNS udenom | Hvad sker der |
|---|---|
| Port 53, IPv4 | Sendes til den første unhole, der svarer (eller blokeres, hvis du vælger det) |
| Port 53, IPv6 | Det samme, hvis du har skrevet en IPv6-server. Ellers blokeret, så enheden bruger IPv4 |
| Port 853 (DoT og DoQ) | Blokeres, så enheden falder tilbage til almindelig DNS |
| Port 443 (DoH) | **Fanges ikke.** Det ligner almindelig webtrafik. Bloker kendte DoH-servere med en liste i unhole |

- **Nettet mister ikke DNS på grund af reglerne.** Hvert minut spørger pluginnet serverne. Svarer den første ikke, bruges
  den næste. Svarer ingen, tages reglerne ud, til en af dem svarer igen. Der kan gå op til et minut, før det opdages.
- **Gælder nye forbindelser.** En enhed, der allerede har en åben forbindelse til en anden DNS-server, beholder den, til
  den lukkes. Efter en genstart af firewallen kan der også gå op til et minut, før reglerne er der.
- **Dine egne regler røres ikke**, og dine egne port forwards vinder altid. Slås pluginnet fra, forsvinder dets regler.
- **Aldrig mod internettet.** Net med en gateway bliver afvist og sprunget over.
- **Altid undtaget:** unhole-serverne, firewallen selv og det, du skriver under Exceptions. Har du andre DNS-servere med
  egen Unbound, fx Pi-hole, så skriv dem dér, ellers går de i stå. IPv4-adressen er nok: maskinens IPv6-adresser findes ud
  fra dens netkort og undtages også. En helt ny adresse kan være op til et minut om at komme med.

Pluginnet erstatter ikke DHCP. Del stadig unhole ud som DNS-server, så enhederne spørger direkte. Er unhole på samme net
som enheden, står firewallen som afsender for det, der bliver omdirigeret, for ellers kan svaret ikke finde tilbage.
De opslag får derfor den første gruppe i unhole. Er unhole på et andet net, ses den rigtige enhed.

Brug ikke IPv6-adresser, der skifter, når din internetudbyder giver dig et nyt net.

## Installation

Prøv det på en OPNsense, du kan undvære, først, og tag en backup under **System → Configuration → Backups**.

```powershell
ssh root@<OPNsense> mkdir -p /root/os-unhole
scp -r install.sh src root@<OPNsense>:/root/os-unhole/
ssh root@<OPNsense> sh /root/os-unhole/install.sh
```

Intet slås til af installationen. Fjern pluginnet igen med `sh /root/os-unhole/install.sh remove`. En større opdatering af
OPNsense kan kræve, at det installeres igen.

Går noget galt, så fjern reglerne fra konsollen: `rm /var/run/unhole.json; configctl filter reload`. De kommer igen inden
for et minut, hvis pluginnet stadig er slået til.

## Se, hvad det gør

```sh
configctl unhole status
grep unhole /tmp/rules.debug
```

## Test

```bash
git clone --depth 1 https://github.com/opnsense/core .opnsense-core
php tests/rules_test.php       # reglerne, lavet af OPNsense' egen kode
python3 tests/monitor_test.py  # overvågningen
```

På GitHub bliver reglerne også læst af `pfctl` på en rigtig FreeBSD.

## Licens

[MIT](LICENSE)
