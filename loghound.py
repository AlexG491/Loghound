import re
import datetime
import argparse
import mysql.connector
import os
from dotenv import load_dotenv

load_dotenv()

# Collego questo programma con mysql

# I connect this program to MySQL

conn = mysql.connector.connect(

    host=os.getenv("DB_HOST"),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
    database=os.getenv("DB_NAME")

)

cursor = conn.cursor()

print("Connected")

months = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

event_types = {"Failed": "failed", "Accepted": "success"}

pattern = r"(\w+)\s+(\d+) (\d+:\d+:\d+) .+ (Failed|Accepted) .+ (\w+) from (\d+\.\d+\.\d+\.\d+) port (\d+)"   # regex


# parse_line prende una riga di testo del log e la trasforma in dati ordinati, pronti da mettere nel database.

# parse_line takes a log line and transform in sorted data, ready to put in the database

def parse_line(line):

    result = re.search(pattern, line)

    if result:

        month = months[result.group(1)]
        day = int(result.group(2))
        year = datetime.date.today().year
        hour = result.group(3)
        event_type = event_types[result.group(4)]
        user = result.group(5)
        ip = result.group(6)
        port = int(result.group(7))
        date = f"{year}-{month:02d}-{day:02d} {hour}"

        return (ip, date, port, user, event_type)
    

# find_suspicious_ips cerca nel database gli IP che sembrano un attacco di forza bruta e ne stampa un avviso

# find_suspicious_ips find in database the IP's that they seem a brute-force attack and print an alert

def find_suspicious_ips():

    query = """
    SELECT ip, 
            COUNT(*) AS failed_attempts, 
            MIN(event_time) AS first_attempt, 
            MAX(event_time) AS last_attempt 
    FROM login_attempts 
    WHERE event_type = 'failed' 
    GROUP BY ip 
    HAVING failed_attempts >= 5 AND TIMESTAMPDIFF(MINUTE, MIN(event_time), 
    MAX(event_time)) <= 10 ORDER BY failed_attempts DESC;
    """

    cursor.execute(query)
    rows = cursor.fetchall()

    if rows:

        for row in rows:

            ip, failed_attempts, first_attempt, last_attempt = row
            print(f"ALERT: {ip} - {failed_attempts} failed attempts between {first_attempt} and {last_attempt}")

    else:  

        print("No suspicious IPs found")

def main():

    parser = argparse.ArgumentParser(description="A log analyzer that detects suspicious login attempts in server logs.")

    parser.add_argument("logfile", help="Path to the log file to analyze")

    args = parser.parse_args()

    query = "INSERT INTO login_attempts (ip, event_time, port, user_name, event_type) VALUES (%s, %s, %s, %s, %s)"

    with open(args.logfile) as f:
        for line in f:

            event = parse_line(line)

            if event:

                cursor.execute(query, event)

    conn.commit()
    find_suspicious_ips()
    cursor.close()
    conn.close()
    

if __name__ == '__main__':
    main()