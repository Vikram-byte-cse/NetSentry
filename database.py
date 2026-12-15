
import sqlite3
import json
from pathlib import Path
from contextlib import closing


# Database file location
DB_PATH = Path(__file__).resolve().parent / "netsentry.db"


# Create database and table
def initialize_database():

    with closing(sqlite3.connect(DB_PATH)) as connection:

        with connection:

            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scan_date TEXT NOT NULL,
                    findings TEXT NOT NULL,
                    status TEXT NOT NULL
                )
            """)


# Save a scan report
def save_report(scan_type, target, scan_date, findings, status="Completed"):

    with closing(sqlite3.connect(DB_PATH)) as connection:

        with connection:

            cursor = connection.cursor()

            cursor.execute("""
                INSERT INTO scan_reports
                (scan_type, target, scan_date, findings, status)
                VALUES (?, ?, ?, ?, ?)
            """, (
                scan_type,
                target,
                scan_date,
                json.dumps(findings),
                status
            ))


# Retrieve all reports
def get_reports():

    with closing(sqlite3.connect(DB_PATH)) as connection:

        connection.row_factory = sqlite3.Row

        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM scan_reports
            ORDER BY id DESC
        """)

        rows = cursor.fetchall()

        reports = []

        for row in rows:

            report = dict(row)

            report["findings"] = json.loads(report["findings"])

            reports.append(report)

        return reports


# Delete all reports
def clear_reports():

    with closing(sqlite3.connect(DB_PATH)) as connection:

        with connection:

            cursor = connection.cursor()

            cursor.execute("DELETE FROM scan_reports")
