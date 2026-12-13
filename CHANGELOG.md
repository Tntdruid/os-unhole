# Ændringer

## 0.1 (2026-12-13)

Første udgave.

- Sender DNS udenom til den første unhole, der svarer, eller blokerer den.
- Blokerer krypteret DNS på port 853 (DoT og DoQ).
- Tjekker serverne hvert minut, skifter selv server og tager reglerne ud, hvis ingen svarer.
- Side under Services → unhole med indstillinger og status.
- `install.sh` installerer og fjerner pluginnet.

Prøvet på OPNsense 26.7. IPv6 er ikke prøvet i praksis.
