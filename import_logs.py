
import os
import csv
import mysql.connector
from getpass import getpass

os.environ["MYSQL_PASSWORD"] = getpass("Enter MySQL root password: ")

from db_config import get_db_connection

connection = get_db_connection()
cursor = connection.cursor()

with open("data/security_logs.csv", "r", newline="") as file:
    reader = csv.DictReader(file)

    for row in reader:
        cursor.execute("""
            INSERT INTO security_logs
            (timestamp, ip_address, event_type, status, severity)
            VALUES (%s, %s, %s, %s, %s)
        """, (
            row["timestamp"],
            row["ip_address"],
            row["event_type"],
            row["status"],
            row["severity"]
        ))

connection.commit()

print("Security logs imported successfully!")

cursor.close()
connection.close()
