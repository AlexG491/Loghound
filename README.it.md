# LogHound

Log analyzer e threat detector da riga di comando, scritto in Python. Legge i log di autenticazione SSH (`auth.log`), analizza ogni riga con le espressioni regolari, salva gli eventi in un database MySQL/MariaDB e segnala gli indirizzi IP che sembrano attacchi di forza bruta.

🇬🇧 English version: [README.md](README.md)

## Funzionalità

- Trasforma le righe SSH `Failed password` e `Accepted password` in dati strutturati: IP, data e ora, porta, nome utente, esito
- Salva ogni evento di login in una tabella del database
- Rileva i comportamenti da forza bruta con una regola scritta in SQL
- Stampa un alert leggibile per ogni IP sospetto
- Tiene le credenziali del database fuori dal codice, in un file `.env`

## Come funziona

1. **Parsing**: una regex trasforma ogni riga di log in una tupla di valori puliti (il mese in lettere diventa un numero, l'esito diventa `failed` o `success`, viene aggiunto l'anno che nel log manca).
2. **Salvataggio**: ogni evento viene inserito nella tabella `login_attempts` con query parametrizzate.
3. **Rilevamento**: una query SQL raggruppa i tentativi falliti per IP e segnala quelli che rispettano la regola qui sotto.

## Regola di rilevamento

Un IP viene segnalato quando ha **almeno 5 tentativi di login falliti** e il tempo tra il **primo e l'ultimo tentativo fallito è al massimo di 10 minuti**. Gli accessi riusciti vengono salvati ma non contati.

Le soglie si trovano nella query dentro `find_suspicious_ips()`:

```sql
SELECT ip,
       COUNT(*) AS failed_attempts,
       MIN(event_time) AS first_attempt,
       MAX(event_time) AS last_attempt
FROM login_attempts
WHERE event_type = 'failed'
GROUP BY ip
HAVING failed_attempts >= 5
   AND TIMESTAMPDIFF(MINUTE, MIN(event_time), MAX(event_time)) <= 10
ORDER BY failed_attempts DESC;
```

## Requisiti

- Python 3
- MySQL o MariaDB
- Pacchetti Python: `mysql-connector-python` e `python-dotenv`

## Installazione

1. Clona il repository:

   ```bash
   git clone https://github.com/<tuo-username>/loghound.git
   cd loghound
   ```

2. Installa le dipendenze:

   ```bash
   pip install mysql-connector-python python-dotenv
   ```

3. Crea il database e la tabella (una sola volta):

   ```bash
   mysql -u <tuo-utente> -p < schema.sql
   ```

4. Crea il file di configurazione dal modello e inserisci i tuoi valori:

   ```bash
   cp .env.example .env
   ```

   (Su Windows: `copy .env.example .env`.) Il file contiene:

   ```
   DB_HOST=localhost
   DB_USER=il_tuo_utente
   DB_PASSWORD=la_tua_password
   DB_NAME=loghound
   ```

## Utilizzo

Passa il percorso del file di log da analizzare:

```bash
python loghound.py sample_auth.log
```

Per vedere l'aiuto:

```bash
python loghound.py -h
```

## Esempio di output

```
Connected
ALERT: 192.0.2.99 - 5 failed attempts between 2026-11-18 03:12:01 and 2026-11-18 03:12:13
```

Se nessun IP rispetta la regola, il programma stampa `No suspicious IPs found`.

`sample_auth.log` contiene dati inventati (IP presi dagli intervalli riservati alla documentazione), così puoi provare il programma senza usare log reali.

## Schema del database

Tabella `login_attempts`:

| Colonna | Tipo | Descrizione |
|---|---|---|
| `id` | `INT`, auto increment | Chiave primaria |
| `ip` | `VARCHAR(100)` | Indirizzo IP di origine |
| `event_time` | `DATETIME` | Data e ora dell'evento |
| `port` | `INT` | Porta di origine |
| `user_name` | `VARCHAR(100)` | Nome utente usato nel tentativo |
| `event_type` | `VARCHAR(100)` | `failed` oppure `success` |

## Struttura del progetto

```
loghound/
├── loghound.py        # parsing, inserimento nel database, rilevamento, CLI
├── schema.sql         # creazione di database e tabella
├── sample_auth.log    # log finto per le prove
├── .env.example       # modello per le credenziali
├── .gitignore
├── README.md
└── README.it.md
```

## Limiti noti

- Le righe di log non contengono l'anno, quindi viene usato **l'anno corrente**. Analizzando un file di log vecchio le date risultano sbagliate.
- Sono supportati solo il formato SSH `auth.log` e gli indirizzi IPv4.
- Se lanci il programma due volte sullo stesso file, gli stessi eventi vengono inseriti di nuovo (non c'è un controllo sui duplicati). Per ripartire da zero: `TRUNCATE TABLE login_attempts;`
- Le soglie (5 tentativi, 10 minuti) sono scritte nella query e non si possono cambiare da riga di comando.
- La regola confronta il primo e l'ultimo tentativo fallito di ogni IP, non usa una finestra mobile.

## Sviluppi futuri

- Supporto ai log di Apache
- Anno come argomento da riga di comando
- Soglie configurabili
- Rilevamento di molti tentativi falliti seguiti da un accesso riuscito dallo stesso IP
- Una tabella per salvare gli alert generati
- Test automatici

## Note di sicurezza

- Non caricare mai il file `.env`: è elencato in `.gitignore`.
- Non pubblicare mai log reali di server: contengono indirizzi IP e dati di persone vere. Per le prove usa log finti.
