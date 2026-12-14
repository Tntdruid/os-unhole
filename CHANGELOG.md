# Ændringer

## 0.1.1 (2026-12-14)

- Rettet: en undtaget Pi-hole eller anden DNS-server fik timeout på nye navne, fordi dens opslag over IPv6 blev blokeret.
  Pluginnet finder nu selv IPv6-adresserne på de undtagne maskiner og på unhole-serverne og undtager dem også.
- Websiden viser de adresser, der er fundet.

Prøvet på OPNsense 26.7.11 med tre Pi-holes og IPv6.

## 0.1 (2026-12-13)

Første udgave.

- Sender DNS udenom til den første unhole, der svarer, eller blokerer den.
- Blokerer krypteret DNS på port 853 (DoT og DoQ).
- Tjekker serverne hvert minut, skifter selv server og tager reglerne ud, hvis ingen svarer.
- Side under Services → unhole med indstillinger og status.
- `install.sh` installerer og fjerner pluginnet.

Prøvet på OPNsense 26.7. IPv6 er ikke prøvet i praksis.
