# Instellen en testen

Deze app is bedoeld voor beheer via Home Assistant Ingress door beheerders. Er zijn geen externe beheerpoorten. Gebruik een vertrouwde HTTPS-verbinding om wachtwoorden of sleutelbestanden te verwerken. Laat Home Assistant-MFA ingeschakeld.

## Voor je begint

- Test directe lokale toegang tot Home Assistant en tot de NGINX Proxy Manager-beheerpagina, gewoonlijk op poort 81. Die beheerpoort hoort alleen toegankelijk te zijn voor vertrouwde beheerapparaten. Bewaar de huidige NGINX-instellingen en een actuele back-up.
- Controleer de bestaande HA-route, inclusief domein, interne poort en Websockets Support. De interne poort kan 8123 zijn. Verander de werkende upstream niet. Controleer dat geen tweede host, wildcard, IPv6-regel of andere portforward toegang tot HA geeft zonder dezelfde controle.
- Zorg voor een vertrouwde lokale herstelroute. Gebruik eventueel je bestaande WireGuard-verbinding voor beheer als je buitenshuis bent. Voor dagelijks gebruik is geen VPN nodig.
- Webhooks en andere clients die rechtstreeks je externe host aanroepen hebben een clientcertificaat nodig. Inventariseer deze eerst. Open geen algemene uitzondering voor /api of /auth.

## 1. Maak de CA of herstel een back-up

Kies **CA aanmaken** en bewaar een uniek hoofdwachtwoord van minimaal 16 tekens in een wachtwoordmanager. De CA is 3.650 dagen geldig. De CA-sleutel is versleuteld op de Pi opgeslagen en wordt bij ondertekening tijdelijk in het geheugen ontsleuteld. Bij verlies van het wachtwoord heb je een nieuwe CA en nieuwe certificaten nodig. Gebruik **Back-up herstellen** uitsluitend in een lege installatie met de nieuwste .mtls-export.

## 2. Geef één certificaat per apparaat uit

Kies **Nieuw certificaat**. Vul naam en eigenaar in, kies 90, 365 of 730 dagen en gebruik een apart, uniek exportwachtwoord van minimaal 16 tekens. De browser ontvangt één versleuteld .p12-bestand. De app bewaart geen apparaatprivésleutels. Controleer je downloadmap. Als de download verloren is gegaan, trek dan het certificaat in en geef een vervangend exemplaar uit.

- Verstuur de .p12 alleen naar het bedoelde apparaat, bijvoorbeeld via AirDrop. Deel het wachtwoord apart.
- Importeer op iOS in de Home Assistant Companion-app bij **Instellingen → Companion-app → jouw server → Clientcertificaat**. Een iOS-profiel alleen kan voor de app onvoldoende zijn. Importeer voor browsergebruik de identiteit ook in de juiste systeem- of browseropslag.
- Op Android kies je het certificaat voor appgebruik via de systeeminstellingen. De Companion-app kan bij de verbinding om selectie vragen.
- Vertrouw de CA niet als algemene systeemroot. Let's Encrypt blijft verantwoordelijk voor het servercertificaat. Gebruik je normale Home Assistant-login en MFA.
- Test bij voorkeur eerst met een afzonderlijke tijdelijke testhost, met mTLS vanaf de eerste ingebruikname, of werk thuis terwijl je lokale toegang open blijft. Beveilig of verwijder daarna elke andere externe HA-route.

## 3. NGINX Proxy Manager koppelen

Open **NGINX** in deze app. Wacht op de melding dat de bestanden klaarstaan of dat de oude configuratie is herkend. Bij een fout los je die eerst op. De app plaatst zelfstandig drie bestanden in de map `mtls` van NGINX Proxy Manager. Je hoeft geen bestanden via Samba te kopiëren.

Open in NGINX Proxy Manager **Hosts → Proxy Hosts → jouw HA-host → Edit → Advanced**. Voeg uitsluitend bij de Home Assistant-host deze regel toe. Als je de vier eerdere regels voor ssl_client_certificate, ssl_verify_client, ssl_verify_depth en ssl_crl al gebruikt, vervang die dan als groep. Laat andere instellingen staan.

```nginx
include /config/mtls/ha-mtls.conf;
```

Sla op. Het configuratiefragment bevat de mTLS-controle en een foutafhandeling voor een ontbrekend clientcertificaat. De app leest de hostnaam uit de bijbehorende gegenereerde NPM-configuratie. Lukt dat niet, stel dan in de appopties `proxy_domain` in op je exacte hostnaam zonder poort, pad of protocol. Dit is ook nodig voor een wildcard. De app gebruikt die naam voor TLS-SNI en het Host-veld. De netwerkverbinding gaat uitsluitend naar de NPM-app via het interne netwerk.

Laat **Force SSL**, het servercertificaat en **Websockets Support** aan. Poort 80 blijft voor HTTP-01 naar NPM wijzen. mTLS werkt alleen op TLS. Test daarom of HTTP uitsluitend naar HTTPS doorverwijst of de ACME-validatie afhandelt en geen verzoeken rechtstreeks aan Home Assistant doorstuurt. Test de certificaatvernieuwing ook in combinatie met eventuele geografische blokkades. Poort 443 gaat naar NPM. Stuur de beheerpoort en de HA-upstream nooit rechtstreeks door vanaf internet.

De CA en intrekkingslijst zijn voor deze ene proxyhost. Andere proxyhosts blijven hun eigen instellingen gebruiken. Stel dezelfde clientcontrole niet nogmaals in bij de HTTP-server van Home Assistant zelf.

## 4. Controleer de toegang

Gebruik nieuwe verbindingen vanaf mobiele data met wifi uit, ook vanaf een apparaat of browser zonder geïnstalleerde clientidentiteit. Een privévenster kan nog altijd certificaten uit de systeemopslag aanbieden.

| Test | Verwacht |
|---|---|
| Geldig certificaat | Dashboard of HA-login en MFA |
| Geen, vreemd of ingetrokken certificaat | Verbindingsfout of NGINX-fout, geen HA-login |
| Thuis met directe interne URL | Blijft bereikbaar voor vertrouwde clients |
| Via mobiele data | Test dashboard, locatie, notificatieacties, widgets en integraties |
| Beheer | Poort 81 en de upstream zijn extern dicht |

In de automatische stand is geen bevestiging nodig. De app verwacht via een nieuwe interne TLS-verbinding zonder clientcertificaat HTTP 403 met een header die overeenkomt met de geplaatste CA en CRL. Dit toetst de geladen configuratie op de gecontroleerde host. Het controleert niet je firewall, andere routes of een specifiek toestel. Test eerst met een tijdelijk apparaatcertificaat en controleer ook na intrekken dat dit via mobiele data wordt geweigerd. Vertrouw bij een gele of rode status niet op de blokkade.

 Bij problemen met de eerste configuratie schakel je eerst de publieke route naar HA uit. Herstel dan lokaal de eerdere NGINX-configuratie, herstel zo nodig de bestanden en controleer de logs. Open de route pas weer als de controles werken.

## 5. Vernieuwen en intrekken

Klik op een apparaatregel. **Vernieuwen** maakt een nieuw sleutelpaar en een apart certificaat. Het oude blijft geldig om de wissel mogelijk te maken. Installeer en test de vervanger, controleer het serienummer en trek daarna het oude certificaat in. Voeg de nieuwe vervaldatumsensor toe aan je meldingen.

**Intrekken** maakt een nieuwe ondertekende intrekkingslijst (CRL). De app publiceert de lijst op de Pi en vraagt Supervisor om NGINX Proxy Manager te herstarten. Alle proxyhosts zijn dan kort onderbroken. Ook je beheerpagina kan tijdelijk de verbinding verliezen. De opdracht staat al in SQLite. Open de pagina opnieuw als dat nodig is en controleer de status. Uitgifte van een nieuw certificaat vereist geen herstart.

Na een mislukte herstartaanvraag probeert de app het opnieuw, met maximaal drie pogingen per lijst. Bij een verloren antwoord controleert hij eerst of de lijst al actief is. Een geaccepteerde herstart wordt gevolgd door HTTPS-controle. Bij aanhoudende fouten blijft de controle lopen. Controleer de Supervisor- en NPM-logboeken. De knop **Opnieuw controleren** kan na drie mislukte pogingen de herstartcyclus opnieuw toestaan. De app activeert nooit automatisch een oudere CRL.

Bij diefstal of verlies trek je ook de Home Assistant-sessies en tokens van het apparaat in. Bij spoed kun je de betreffende publieke route tijdelijk afsluiten totdat de blokkade is getest. Een open WebSocket verdwijnt niet door alleen de lijst te vervangen.

## 6. Back-up en herstel

Na registerwijzigingen bewaart de app de vijf meest recente versleutelde kopieën lokaal. Plan externe Home Assistant-back-ups en bewaar ook een actuele .mtls-export via **Beheer** buiten de Pi. Bewaar het hoofdwachtwoord afzonderlijk. De export bevat de CA-sleutel, het register, intrekkingen en het logboek. Bewaar ook je Home Assistant-back-ups versleuteld.

Herstel in een lege installatie. Controleer dat alle eerdere intrekkingen aanwezig zijn en dat de vingerafdruk van de CA klopt. Een verouderde back-up kan per ongeluk verloren certificaten opnieuw toelaten. Vergelijk met de laatst geïnstalleerde CRL. Herstel genereert een nieuwe lijst. Controleer de synchronisatie en test de blokkade voordat je de publieke route opent. Bij twijfel over ontbrekende intrekkingen houd je externe toegang dicht. Bij een gelekte CA-sleutel moet de CA worden vervangen, inclusief alle clientcertificaten.


## Handmatige terugval

Alleen voor een handmatige installatie kun je `automatic` uitzetten. Bewaar eerst je configuratie en houd een lokale herstelroute open. In deze stand toont het tabblad NGINX de vier losse regels en een ZIP met ca.crt en clients.crl. Kopieer de bestanden in de NPM-configuratiemap `a0d7b954_nginxproxymanager/mtls/` via de share app_configs of addon_configs. Vervang de include door de vier regels. Herstart NPM na elke volgende CRL-wijziging en test voordat je de versie bevestigt. De twee configuratiemethoden mogen niet tegelijk bij een host staan.
