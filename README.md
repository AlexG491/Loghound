# LogHound

Command-line log analyzer and threat detector written in Python. It reads SSH authentication logs (`auth.log`), parses every line with regular expressions, stores the events in a MySQL/MariaDB database and reports the IP addresses that look like brute-force attacks.

🇮🇹 Versione italiana: [README.it.md](README.it.md)

## Features

- Parses SSH `Failed password` and `Accepted password` lines into structured data: IP, timestamp, port, username, outcome
- Stores every login event in a database table
- Detects brute-force behavior with a rule written in SQL
- Prints a readable alert for each suspicious IP
- Keeps database credentials out of the code, in a `.env` file

## How it works

1. **Parse**: a regular expression turns each log line into a tuple of clean values (the month name becomes a number, the outcome becomes `failed` or `success`, the missing year is added).
2. **Store**: each event is inserted into the `login_attempts` table using parameterized queries.
3. **Detect**: a SQL query groups the failed attempts by IP and flags the ones that match the rule below.

## Detection rule

An IP is reported when it has **at least 5 failed login attempts** and the time between its **first and last failed attempt is at most 10 minutes**. Successful logins are stored but not counted.

The thresholds live in the query inside `find_suspicious_ips()`:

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

## Requirements

- Python 3
- MySQL or MariaDB
- Python packages: `mysql-connector-python` and `python-dotenv`

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/<your-username>/loghound.git
   cd loghound
   ```

2. Install the dependencies:

   ```bash
   pip install mysql-connector-python python-dotenv
   ```

3. Create the database and the table (run it once):

   ```bash
   mysql -u <your-user> -p < schema.sql
   ```

4. Create your configuration file from the template and fill in your values:

   ```bash
   cp .env.example .env
   ```

   (On Windows: `copy .env.example .env`.) The file contains:

   ```
   DB_HOST=localhost
   DB_USER=your_user
   DB_PASSWORD=your_password
   DB_NAME=loghound
   ```

## Usage

Pass the path of the log file to analyze:

```bash
python loghound.py sample_auth.log
```

Show the help:

```bash
python loghound.py -h
```

## Example output

```
Connected
ALERT: 192.0.2.99 - 5 failed attempts between 2026-11-18 03:12:01 and 2026-11-18 03:12:13
```

If no IP matches the rule, the program prints `No suspicious IPs found`.

`sample_auth.log` contains made-up data (IP addresses from the documentation ranges), so you can try the tool without any real log.

## Database schema

Table `login_attempts`:

| Column | Type | Description |
|---|---|---|
| `id` | `INT`, auto increment | Primary key |
| `ip` | `VARCHAR(100)` | Source IP address |
| `event_time` | `DATETIME` | Date and time of the event |
| `port` | `INT` | Source port |
| `user_name` | `VARCHAR(100)` | Username used in the attempt |
| `event_type` | `VARCHAR(100)` | `failed` or `success` |

## Project structure

```
loghound/
├── loghound.py        # parser, database insertion, detection, CLI
├── schema.sql         # database and table creation
├── sample_auth.log    # fake log for testing
├── .env.example       # template for the credentials
├── .gitignore
├── README.md
└── README.it.md
```

## Known limitations

- Log lines contain no year, so the **current year** is assumed. Analyzing an old log file gives wrong dates.
- Only the SSH `auth.log` format and IPv4 addresses are supported.
- Running the program twice on the same file inserts the same events again (there is no duplicate check). To start clean: `TRUNCATE TABLE login_attempts;`
- The thresholds (5 attempts, 10 minutes) are written in the query, not configurable from the command line.
- The rule compares the first and the last failed attempt of each IP, it is not a sliding window.

## Roadmap

- Apache log support
- Year as a command-line argument
- Configurable thresholds
- Detection of many failed attempts followed by a successful login from the same IP
- A table to store the generated alerts
- Automated tests

## Security notes

- Never commit your `.env` file: it is listed in `.gitignore`.
- Never publish real server logs: they contain IP addresses and data of real people. Use fake logs for testing.
