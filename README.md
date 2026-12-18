# mTLS Certificate Manager voor Home Assistant

Versie 0.2.1 · Home Assistant OS · Raspberry Pi 5 (aarch64) en amd64

Beheer clientcertificaten via de zijbalk van Home Assistant. De webinterface is in het Nederlands. NGINX Proxy Manager controleert bij een nieuwe verbinding of een apparaat een geldig certificaat heeft. Home Assistant controleert vervolgens de aanmelding en MFA. Je bestaande domein, DDNS en Let's Encrypt blijven in gebruik.

![Voorbeeld met fictieve apparaten](docs/dashboard.png)

## Voor je begint

De standaardinstellingen zijn bedoeld voor de [community-app NGINX Proxy Manager](https://github.com/hassio-addons/app-nginx-proxy-manager) met ID `a0d7b954_nginxproxymanager` op dezelfde Home Assistant OS-machine. Gebruik een actuele Supervisor. De app schrijft de CA, intrekkingslijst en een configuratiefragment automatisch. Je kiest zelf de juiste proxyhost zodat een andere website niet per ongeluk achter mTLS belandt.

**Nieuwe rechten** — De app kan alle gedeelde appconfiguraties lezen en schrijven, heeft de Supervisor-rol `manager` voor de NPM-herstart en heeft voor meldingen beheertoegang tot de Home Assistant Core-API. Dit zijn ruime, vaste rechten van het manifest. De implementatie schrijft binnen de gedeelde configuratiemap uitsluitend in `a0d7b954_nginxproxymanager/mtls`. Er is geen Docker-socket of publieke beheerpoort nodig. Houd de beveiligingsmodus aan. De opties hieronder zetten functies aan en uit, niet de onderliggende rechten.

Bewaar eerst een volledige back-up van Home Assistant en de instellingen van je NGINX-host. Test vanaf een vertrouwde computer dat je zowel HA als NGINX Proxy Manager lokaal kunt openen als je externe URL uitvalt. Gebruik voor het invoeren van wachtwoorden en downloaden van sleutels een vertrouwde HTTPS-verbinding.

## Installeren

[![Repository toevoegen aan Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FThijsVredenbregt%2Fhomeassistant-mtls-certificate-manager)

1. Kies de knop hierboven, of ga naar **Instellingen → Apps → Appwinkel → ⋮ → Repositories** en voeg dit adres toe: `https://github.com/ThijsVredenbregt/homeassistant-mtls-certificate-manager`
2. Vernieuw de appwinkel en open **mTLS Certificate Manager** onder deze repository. Kies **Installeren**. De Pi bouwt de container zelf. Hiervoor zijn internettoegang tot Docker Hub en PyPI en voldoende vrije ruimte nodig. Dit duurt enkele minuten. De frontend is al gebouwd.
3. Start de app, kies **Weergeven in zijbalk** en open **Certificaten** als beheerder. Laat de beveiligingsmodus aan. De app publiceert geen extra poort. MQTT is optioneel en staat standaard uit.
4. Volg [Instellen en testen](mtls/DOCS.md) voordat je iets op de externe host verandert. Kies bij een bestaande CA uit het eerdere script eerst de migratieroute hieronder.

Bij een foutmelding tijdens de installatie is het logboek van Supervisor de eerste controle. Bij een 403 controleer je of je als beheerder via Ingress binnenkomt en of de Supervisor de gebruikersheader doorgeeft. Verwijder de toegangscontrole niet.

## Bijwerken

Home Assistant controleert de repository zelf op nieuwe versies en toont een update bij de app. Zoek je meteen, kies dan **Instellingen → Apps → Appwinkel → ⋮ → Controleren op updates**. Lees de wijzigingen in het updatevenster en download vooraf bij **Beheer** een actuele versleutelde back-up. Bijwerken bouwt de container opnieuw op de Pi, met dezelfde eisen als het installeren. Register, instellingen en herstelkopieën blijven bewaard. Controleer na de update de groene status onder **NGINX**.

## Overstappen van een lokale installatie

Gebruik dit als je de app eerder als lokale app via Samba hebt geïnstalleerd, ook bij versie 0.1.0. De app uit de repository krijgt een andere app-ID en dus eigen, lege opslag. Je verhuist het register daarom met een versleutelde back-up. Gebruik nooit twee actieve installaties met dezelfde CA. Ze kunnen elkaars intrekkingen ongedaan maken.

1. Open de lokale app en download bij **Beheer** een actuele versleutelde back-up. Houd het hoofdwachtwoord beschikbaar en test lokale toegang tot HA en NGINX.
2. Stop de lokale app en zet **Starten bij opstarten** uit. Verwijder hem nog niet.
3. Voeg de repository toe en installeer de app zoals hierboven. Kies in de appwinkel de versie onder deze repository, niet die onder lokale apps. Neem je instellingen zoals `proxy_domain` en `mqtt` over op het tabblad **Configuratie**.
4. Start de nieuwe app, open **Back-up herstellen**, kies de back-up en voer het hoofdwachtwoord in. Controleer de CA-vingerafdruk, alle apparaten en intrekkingen. Maak geen nieuwe CA.
5. Open **NGINX**. Herstellen verhoogt het volgnummer van de intrekkingslijst. De app publiceert die lijst en herstart NGINX Proxy Manager één keer. Kwam je van 0.1.0, vervang dan de vier mTLS-regels in **Advanced** door de ene include-regel uit [de handleiding](mtls/DOCS.md). Wacht op de groene status en test extern.
6. Verwijder daarna de lokale app en de map `mtls` uit de share `local_apps`. Start de oude app niet opnieuw. Hij zou een oudere lijst willen plaatsen en wordt dan geblokkeerd. Bestaande .p12-bestanden en MQTT-sensoren blijven werken, want die horen bij de CA.

## Een bestaande CA van ha_mtls.py meenemen

Sla dit onderdeel over voor een nieuwe installatie. Wie de bestaande CA op de Mac wil houden, kan het eerdere script blijven gebruiken. Migreren plaatst een versleutelde kopie van de ondertekeningssleutel op de Pi. Een gecompromitteerde Pi kan bij het volgende gebruik ook het ingevoerde wachtwoord onderscheppen.

Voer dit lokaal uit op de Mac vanuit een kloon of uitgepakte download van deze repository. Gebruik Python 3.12 en de oorspronkelijke volledige map `~/.ha-mtls`. Het hulpmiddel controleert het register, de ondertekeningen en eerdere intrekkingen en maakt een versleuteld bestand zonder apparaatsleutels.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install 'cryptography==50.0.0'
.venv/bin/python tools/migrate.py
```

Open op het welkomstscherm **Back-up herstellen**, kies `migratie.mtls` en voer het nieuwe hoofdwachtwoord in. Controleer de SHA-256-vingerafdruk, alle apparaten en intrekkingen. De bestaande .p12-bestanden blijven geldig voor dezelfde CA. Controleer de automatische synchronisatie in het NGINX-tabblad. Houd het oude register als beveiligde back-up. Geef daarna uitsluitend via één beheerder certificaten uit. Twee onafhankelijke registers kunnen elkaars intrekkingen ongedaan maken.

## Automatische taken en instellingen

| Optie | Standaard | Functie |
|---|---|---|
| `automatic` | aan | Publicatie, herstart na intrekking en HTTPS-controle |
| `notifications` | aan | Melding in Home Assistant bij problemen en naderende vervaldatums |
| `proxy_domain` | leeg | Automatische herkenning van de gekoppelde host. Zo nodig alleen de domeinnaam invullen, bijvoorbeeld `ha.example.org` |
| `mqtt` | uit | Extra sensoren via de MQTT-service van Supervisor |
| `discovery_prefix` | homeassistant | MQTT-prefix |

Ingebouwde meldingen werken zonder MQTT of blauwdruk. Het dashboard toont de status onder Beheer. De app actualiseert één vaste Home Assistant-melding bij een gewijzigde waarschuwing. Voor apparaten gebruikt hij 30, 14, 7 en 1 dag voor de vervaldatum en de vervaldag zelf. Voor de CA gelden daarnaast 90 en 60 dagen. De melding verdwijnt zodra de controles weer slagen en er geen vervalwaarschuwingen overblijven. Een handmatig weggeklikte melding komt pas bij een gewijzigde waarschuwing terug.

Bij aanmaken, herstellen, uitgeven, vernieuwen en intrekken bewaart de app automatisch een versleutelde herstelkopie in de lokale database. De vijf meest recente staan onder **Beheer → Lokale reservekopieën**. Neem de app op in de geplande back-ups van Home Assistant met een locatie buiten de Pi. De lokale kopieën gaan bij verlies van de Pi ook verloren.

![Interne controle met testgegevens](docs/nginx.png)

## Optionele mobiele meldingen via MQTT

Gebruik dit alleen als je ook specifieke pushmeldingen wilt configureren. Laat bij dubbele meldingen de standaardmeldingen van de app ingeschakeld voor proxyfouten en pas de blauwdruk desgewenst aan.

1. Zorg dat Home Assistant de MQTT-integratie gebruikt en Supervisor een lokale MQTT-service kent, bijvoorbeeld via de Mosquitto-app. Zet `mqtt` aan bij de configuratie van deze app, kies zo nodig een andere discovery-prefix en herstart de app. Deze versie leest de brokergegevens via Supervisor. Een losse externe broker zonder geregistreerde service wordt niet automatisch gevonden.
2. Kijk onder **Instellingen → Apparaten & diensten → MQTT → mTLS Certificate Manager**. De app publiceert binnen vijf minuten en na wijzigingen. Het apparaat heeft sensoren voor aantallen, de CA-vervaldatum, een timestamp per niet-ingetrokken certificaat en een signaal voor een onbevestigde CRL. De sensor voor actieve certificaten telt ook bijna verlopen certificaten mee. De vier dashboardfilters zijn onderling uitsluitend.
3. Kopieer `blueprints/mtls_verloop.yaml` naar `config/blueprints/automation/mtls/mtls_verloop.yaml` in de Home Assistant-configuratiemap. Maak de mappen zo nodig aan. Herlaad automatiseringen en maak via **Instellingen → Automatiseringen en scènes → Blauwdrukken** een automatisering aan. Selecteer de CA en de gewenste vervaldatums. Selecteer nieuwe certificaten ook na vernieuwing. Vervang de standaard entity-ID van de CA niet als je de extra waarschuwing op 90 dagen wilt behouden.
4. De automatisering controleert dagelijks om 09.00 uur lokale tijd en maakt meldingen bij 30, 14, 7, 1 en 0 resterende dagen. Het is een controle op vaste momenten. Als HA dan uit staat kan een herinnering worden gemist. Onder extra acties kun je een mobiele melding toevoegen met de velden `{{ titel }}` en `{{ bericht }}`.

MQTT gebruikt retained configuratieberichten en normale statusberichten met een timeout van 15 minuten. Abonnees kunnen onder meer apparaatnamen en vervaldata zien. De app ontvangt geen opdrachten via de broker. Uitzetten verwijdert reeds geregistreerde discovery-onderwerpen niet automatisch.

## Onderhoud en releases

De branch `main` van deze repository is het releasekanaal. Een nieuwe versie publiceer je door `version` in `mtls/config.yaml` te verhogen, een regel bovenaan `mtls/CHANGELOG.md` toe te voegen en naar `main` te pushen. Zonder hoger versienummer ziet Home Assistant geen update. Bouw de frontend opnieuw als de bron is veranderd. Houd het repositoryadres gelijk, want de app-ID wordt van dat adres afgeleid. Een ander adres of een andere branch betekent een nieuwe installatie met lege opslag.

- [Techniek, tests en beperkingen](DEVELOPMENT.md)
- [Home Assistant over app-repositories](https://contributors.home-assistant.io/apps/guides/repository/)
- [Opslag van de NGINX Proxy Manager-app](https://github.com/hassio-addons/app-nginx-proxy-manager/blob/main/proxy-manager/DOCS.md)
- [NGINX HTTPS-module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [Validatie door Let's Encrypt](https://letsencrypt.org/docs/challenge-types/)
