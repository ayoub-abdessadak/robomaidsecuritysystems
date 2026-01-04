# Installatiehandleiding Nova Intrusion Detector

Deze handleiding beschrijft de stapsgewijze installatie van de Nova Intrusion Detector.

## Vereisten

- Linux systeem (getest op Ubuntu/Debian)
- Root/sudo toegang
- Internetverbinding voor het downloaden van dependencies

## Stap 1: Automatische Installatie

Voer het installatiescript uit als root:

```bash
sudo bash install.sh
```

Dit script voert de volgende acties uit:
- Installeert Python 3 en benodigde packages
- Installeert Logstash
- Maakt de gebruiker `robomaid` aan
- Maakt de benodigde directories aan (`/var/log/robomaidsecurity`, `/etc/robomaidsecurity`)
- Configureert gebruikersgroepen en rechten
- Kopieert applicatiebestanden naar `/home/robomaid/robomaidsecurity`
- Maakt een Python virtual environment aan en installeert dependencies
- Voegt een cronjob toe voor het genereren van fake logs

**Let op:** Tijdens de installatie wordt u gevraagd om een wachtwoord in te stellen voor de `robomaid` gebruiker.

## Stap 2: Handmatige Configuratie

Na de automatische installatie moeten de volgende stappen handmatig worden uitgevoerd:

### 2.1 .env Bestand Aanmaken

Maak een `.env` bestand aan in `/home/robomaid/robomaidsecurity/` met de volgende variabelen:

```bash
sudo -u robomaid nano /home/robomaid/robomaidsecurity/.env
```

Voeg de volgende regels toe (vervang de waarden met uw eigen credentials):

```env
ELASTIC_HOST=https://simple-db-afc663.es.us-central1.gcp.elastic.cloud:443
ELASTIC_API_KEY=uw_elastic_api_key_hier
SENTRY=uw_sentry_dsn_hier
```

**Belangrijk:** Zorg ervoor dat het `.env` bestand alleen leesbaar is voor de robomaid gebruiker:

```bash
sudo chmod 600 /home/robomaid/robomaidsecurity/.env
sudo chown robomaid:robomaid /home/robomaid/robomaidsecurity/.env
```

### 2.2 Crontab Configuratie voor Threat Detection

Voeg een cronjob toe voor het controleren van threats. Log in als de robomaid gebruiker:

```bash
sudo -u robomaid crontab -e
```

Voeg de volgende regel toe (pas de indexnamen aan indien nodig):

```cron
*/5 * * * * cd ~/robomaidsecurity && ~/venv/bin/python3 -m check_threats --logindex robotlogs --detectionindex detections
```

Deze cronjob voert elke 5 minuten een threat check uit.

### 2.3 Logstash Configuratie

Kopieer het Logstash configuratiebestand naar de Logstash configuratie directory:

```bash
sudo cp /home/robomaid/robomaidsecurity/logstash/robologs.conf /etc/logstash/conf.d/robologs.conf
```

Open het configuratiebestand en voeg uw Elasticsearch API key toe:

```bash
sudo nano /etc/logstash/conf.d/robologs.conf
```

Vervang de lege `api_key => ""` regel met uw API key:

```ruby
api_key => "uw_elastic_api_key_hier"
```

**Let op:** Zorg ervoor dat de API key overeenkomt met de key in het `.env` bestand.

### 2.4 Logstash Configuratie Testen (Optioneel)

Test de Logstash configuratie voordat u de service start:

```bash
sudo /usr/share/logstash/bin/logstash --config.test_and_exit --path.settings=/etc/logstash
```

Als er geen fouten worden getoond, is de configuratie geldig.

### 2.5 Logstash als Service Starten

Start en activeer de Logstash service:

```bash
sudo systemctl start logstash
sudo systemctl enable logstash
```

Controleer de status van de service:

```bash
sudo systemctl status logstash
```

## Stap 3: Verificatie en Checks

Voer de volgende checks uit om te verifiëren dat alles correct werkt:

### 3.1 Cronjob voor Fake Logs

Controleer of de cronjob voor het maken van fake logs werkt:

```bash
sudo -u robomaid crontab -l
```

U zou een regel moeten zien die begint met `*/1 * * * *` en verwijst naar `populator.fake_logs`.

Wacht een minuut en controleer of er logs worden aangemaakt:

```bash
ls -la /var/log/robomaidsecurity/robots/
```

### 3.2 Rechten op Log Directory

Controleer de rechten op de log directory:

```bash
ls -ld /var/log/robomaidsecurity
```

De output zou moeten tonen: `drwxrwx---` met eigenaar `root` en groep `robomaidsecurity`.

### 3.3 Robots en Logs Directory

Controleer of de subdirectories bestaan en logs bevatten:

```bash
ls -la /var/log/robomaidsecurity/robots/
ls -la /var/log/robomaidsecurity/detection/
```

### 3.4 Logs worden Constant Aangemaakt

Monitor of er nieuwe logs worden aangemaakt:

```bash
watch -n 5 'ls -lt /var/log/robomaidsecurity/robots/ | head -10'
```

U zou moeten zien dat er regelmatig nieuwe CSV bestanden worden aangemaakt.

### 3.5 Logstash Leest Logs

Controleer de Logstash logs om te zien of het logs leest:

```bash
sudo journalctl -u logstash -f
```

U zou berichten moeten zien over het lezen van CSV bestanden.

### 3.6 Elasticsearch Connectiviteit

Controleer of Logstash succesvol verbinding maakt met Elasticsearch. In de Logstash logs zou u geen verbindingsfouten moeten zien.

## Stap 4: Installatie Checklist

Gebruik deze checklist om te verifiëren dat alle componenten correct zijn geïnstalleerd:

- [ ] Er zijn fake logs aanwezig in `/var/log/robomaidsecurity/robots/`
- [ ] Logstash leest alle CSV bestanden en verstuurt ze naar Elasticsearch
- [ ] Cronjob voegt nieuwe logs toe (controleer na enkele minuten)
- [ ] Cronjob checkt threats en verstuurt ze naar Elasticsearch (controleer na 5 minuten)
- [ ] Logstash en robomaid hebben toegang tot de logs (rechten zijn correct ingesteld)

## Troubleshooting

### Logstash start niet

- Controleer de configuratie: `sudo /usr/share/logstash/bin/logstash --config.test_and_exit --path.settings=/etc/logstash`
- Controleer de logs: `sudo journalctl -u logstash -n 50`

### Geen logs worden aangemaakt

- Controleer of de cronjob actief is: `sudo -u robomaid crontab -l`
- Controleer de rechten op `/var/log/robomaidsecurity/`
- Test handmatig: `sudo -u robomaid ~/venv/bin/python3 -m populator.fake_logs --fill n`

### Elasticsearch verbindingsfouten

- Controleer of de API key correct is in `/etc/logstash/conf.d/robologs.conf`
- Controleer of de Elasticsearch host bereikbaar is
- Controleer of de API key geldig is en de juiste rechten heeft

### Rechten problemen

- Zorg ervoor dat `robomaid` en `logstash` in de groep `robomaidsecurity` zitten: `groups robomaid logstash`
- Controleer de rechten: `ls -ld /var/log/robomaidsecurity`

## Installatie Voltooien

Na het voltooien van alle stappen en het doorlopen van de checklist, is de Nova Intrusion Detector succesvol geïnstalleerd en operationeel.


