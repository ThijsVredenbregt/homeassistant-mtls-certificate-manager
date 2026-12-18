# Ontwikkeling en teststatus

De app gebruikt Python 3.12, FastAPI, SQLite en cryptography. Het paneel gebruikt React, TypeScript, Material UI en Lucide. De productiecontainer gebruikt de gebundelde bestanden in `mtls/static`. Een build op de Raspberry Pi heeft dus geen Node.js nodig. De versiegebonden Python-wheels zijn vastgelegd met SHA-256 voor CPython 3.12 op Linux amd64 en aarch64 met glibc. Bouw de app op de doelarchitectuur.

## Teststatus van 0.2.0

| Controle | Resultaat |
|---|---|
| Ingress-headers, ontoegankelijke documentatie, CSRF, foutieve wachtwoorden | Geslaagd met gesimuleerde Supervisor |
| Uitgifte en openen van PKCS#12, vernieuwing, CRL, versleutelde back-up en herstel | Geslaagd |
| NGINX 1.26.3 met tijdelijke TLS-server en twee clients | Geldig toegestaan, ontbrekend geweigerd, ingetrokken geweigerd na herstart |
| Kopieerhulp voor CRL | Hogere geldige versie geaccepteerd, andere CA en oude versies geweigerd |
| Lokaal MQTT 3.1.1 met aMQTT en Paho | Publicatie, discovery-onderwerpen en verwijderen gecontroleerd |
| Chromium via gesimuleerde Ingress | Desktop en mobiel, uitgifte, downloaden, intrekken, bevestigen, vernieuwen en back-up geslaagd |
| Eerder ha_mtls.py-register op testmachine | Omgezet en hersteld met behoud van eerdere intrekking |
| Werkelijke Pi, HAOS Supervisor, NPM-app, Apple-apparaten, automatiseringsengine | Nog in de eigen installatie te controleren |

De automatische browserfixture simuleert Supervisor en de statuscontrole. De afzonderlijke NGINX-test start de echte lokale NGINX-server en controleert de statusheader, toegang met een geldige identiteit en weigering na intrekking. De screenshots zijn met tijdelijke testdata gemaakt en bevatten geen echte apparaatidentiteiten. De release is een eerste versie zonder onafhankelijke beveiligingsaudit. De doelomgeving stond niet ter beschikking. Docker en de HAOS-image zijn niet lokaal uitgevoerd.

## Grenzen van de beveiliging

- Ingress is de enige route. De container vertrouwt alleen het Supervisor-peeradres 172.30.32.2 en een door Supervisor ingevulde gebruikers-ID. Het manifest vereist beheerdersrechten voor het paneel. Gebruik een actuele Supervisor die dit afdwingt. Uvicorn verwerkt geen door de afzender opgegeven proxyheaders.
- De app gebruikt geen Docker-socket of externe poorten. De rechten zijn breed. Het manifest vraagt all_app_configs met schrijfrecht, hassio_api met rol manager en homeassistant_api voor meldingen. Het doel van de schrijver, de Supervisor-routes en de NGINX-inhoud staan vast in de code. Gebruik geen rechtstreekse proxy naar de app. Browseracties gebruiken JSON en een extra aanvraagheader. De productiecontainer bevat geen testserver.
- De lokale CA is een directe P-384-root met padlengte 0 en een looptijd van 3.650 dagen. Apparaten krijgen P-256 met alleen clientAuth. Hoofdwachtwoord en een willekeurig zout leveren via scrypt (N=65536, r=8, p=1) een AES-256-GCM-sleutel. Het CA-certificaat is gekoppeld als aanvullende geauthenticeerde data. De export heeft een afzonderlijk zout en nonce. De sleutels zijn niet hardwarematig geïsoleerd. Een overgenomen server kan de invoer onderscheppen.
- De lokale SQLite-database in /data bevat leesbare metadata, openbare certificaten, de CRL en een versleutelde CA-sleutel. Er is één schrijver. De log bewaart de laatste 1.000 geslaagde acties. Deze log is geen fraudebestendig bewijs. Er is een limiet van 500 certificaten inclusief oude exemplaren, met maximaal 4 MiB per aanvraag. Het in-memory wachtwoordlimiet geldt voor de hele app, vijf mislukte ontsleutelingen per minuut.
- Het register ondersteunt één CA per installatie. Houd vroegtijdig rekening met CA-vervanging. De CRL is maximaal geldig tot de CA verloopt. Een verouderde CRL blijft bruikbaar zolang je geen nieuwe installeert. Controleer het versienummer, de intrekkingen en de werkelijke blokkade bij de proxy. Automatische controle gebruikt een nieuwe TLS-sessie met serververificatie en een digest van het CA- en CRL-bestand in de 403-respons. In de handmatige stand bevestigt de beheerder zelf.
- De app gebruikt uitsluitend de bekende NPM-app op het interne netwerk. Hij leest actieve NPM-hostbestanden en schrijft via tijdelijke bestanden, fsync en atomische vervanging per bestand. Er is geen transactie over meerdere bestanden. De CRL wordt vóór het configuratiefragment geplaatst. De herstartopdracht wordt vooraf vastgelegd. De app leest geen NPM-wachtwoord en wijzigt de NPM-database niet.
- De werkelijke CA-sleutel bevindt zich versleuteld in SQLite. Een gecompromitteerde container kan via zijn rechten ook andere apps beïnvloeden. Controleer bij updates de broncode en de Linux- en Supervisor-rechten. Schakelaars in de gebruikersinterface beperken het gedrag, niet het rechtenprofiel.
- De app controleert bij een groen resultaat elke vijf minuten. Tijdens de eerste configuratie controleert hij elke 15 seconden, bij fouten meestal elke 30 seconden. Een niet-bevestigde Supervisor-herstart krijgt maximaal twee extra pogingen, na minimaal 90 en 300 seconden. Bij een geslaagde herstart en een foutieve HTTPS-controle blijft de app de verbinding testen zonder elke keer NPM te herstarten.
- De actuele opslag- en rechtenmodellen staan in de [appconfiguratie](https://contributors.home-assistant.io/apps/reference/configuration/) en de [Supervisor-API](https://contributors.home-assistant.io/apps/supervisor-api/). De optionele domeinnaam bepaalt geen netwerklocatie. De marker is openbaar en geen geheim. De controle gaat uit van een betrouwbare NGINX-container en Supervisor.

## Optionele kopieerhulp voor een Mac

Alleen in de handmatige stand, na de eerste installatie, kun je met het script hieronder de CRL van een nieuwere ZIP installeren. Gebruik Python 3.12 met cryptography, zoals bij de migratie. Vervang beide voorbeelden door de echte paden naar je download en gekoppelde Samba-map. Controleer vooraf de vingerafdruk van de bestaande CA via een vertrouwde route. De controle gaat ervan uit dat deze CA al correct op de share staat.

```bash
.venv/bin/python tools/update_crl.py ~/Downloads/nginx-mtls-2.zip /Volumes/addon_configs/a0d7b954_nginxproxymanager/mtls
```

De hulp controleert de handtekening van de oude en de nieuwe CRL, de CA, het volgnummer, de geldigheid en het behoud van alle intrekkingen. De nieuwe CRL wordt via een tijdelijk bestand in dezelfde map geplaatst. De Samba-server moet hernoemen over het doel toestaan. De hulp herstart de proxy niet. Herstart NGINX Proxy Manager lokaal en controleer het resultaat.

## Lokaal testen op de Pi

Gebruikers installeren de app via de repository. Om een niet-gepubliceerde wijziging op je eigen Pi te testen kun je de map `mtls` via de Samba Share-app naar de share `local_apps` kopiëren, zodat `local_apps/mtls/config.yaml` direct onder de share staat. Kies daarna **Instellingen → Apps → Appwinkel → ⋮ → Controleren op updates** en installeer de app onder lokale apps. Een lokale app heeft een eigen app-ID en eigen opslag. Laat hem nooit tegelijk met de geïnstalleerde repository-app draaien met dezelfde CA. Gebruik een test-CA of stop eerst de andere installatie.

## Broncode bouwen en testen

Node 24 en npm zijn gebruikt voor de frontend.

```bash
cd mtls/frontend
npm ci --ignore-scripts
npm run build
cd ../..
```

Gebruik Linux met Python 3.12, OpenSSL, NGINX en Chromium voor de complete testset. De browser- en brokertests starten uitsluitend lokale testfixtures. Zonder NGINX_BIN wordt de echte NGINX-test overgeslagen.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install --require-hashes --only-binary=:all: -r mtls/requirements.txt
pip install httpx==0.28.1 playwright==1.62.0 amqtt==0.12.2
NGINX_BIN="$(command -v nginx)" python -m unittest discover -s tests -v
CHROMIUM="$(command -v chromium)" python tests/browser.py
python tests/mqtt_local.py
docker build --build-arg BUILD_VERSION=0.2.1 -t local/mtls-manager:0.2.1 mtls
```

Bij gebruik van een beveiligde browseromgeving kan de testfixture worden aangepast aan de lokale sandbox. Gebruik nooit echte certificaten of wachtwoorden voor de fixtures. Lees na API-wijzigingen de [Ingress-documentatie](https://contributors.home-assistant.io/apps/) en [NGINX-documentatie](https://nginx.org/en/docs/http/ngx_http_ssl_module.html).
