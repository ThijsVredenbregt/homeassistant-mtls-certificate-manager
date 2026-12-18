# 0.2.1

Nieuwe .p12-bestanden zijn weer te importeren op macOS en iOS (fout OSStatus -26276). De export gebruikt nu 3DES met een SHA-1-MAC in plaats van AES-256 met een SHA-256-MAC. Eerder uitgegeven .p12-bestanden blijven ongewijzigd.

Het versienummer in de kop van het paneel komt nu uit de appconfiguratie. Eerder bleef daar 0.2.0 staan.

# 0.2.0

Automatische NPM-publicatie, gecontroleerde herstart, HTTPS-controle met versiemarkering, versleutelde herstelkopieën en automatische HA-meldingen. Nieuwe rechten voor appconfiguraties, Supervisor en Home Assistant Core. Vervang de vier eerdere regels door de include in DOCS.md.

# 0.1.0

Eerste testversie voor Home Assistant OS. Beheer via Ingress met lokale CA, eenmalige .p12-export, intrekken, vervanging, NGINX-export, versleutelde back-up, logboek en optionele MQTT Discovery.
