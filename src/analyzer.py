
import csv
from collections import Counter
from pathlib import Path


def load_logs(file_path):
    """Load security events from a CSV file."""

    events = []

    with open(file_path, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        required_columns = {
            "timestamp",
            "username",
            "event_type",
            "status",
            "source"
        }

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError("CSV file is missing required columns")

        for row in reader:
            events.append(row)

    return events


def analyze_logs(events):
    """Analyze login events and summarize activity."""

    total_events = len(events)

    status_counts = Counter(
        event["status"].strip().lower()
        for event in events
    )

    username_failures = Counter(
        event["username"]
        for event in events
        if event["status"].strip().lower() == "failed"
    )

    failed_logins = status_counts["failed"]
    successful_logins = status_counts["success"]

    suspicious_accounts = {
        username: count
        for username, count in username_failures.items()
        if count >= 3
    }

    return {
        "total_events": total_events,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "username_failures": dict(username_failures),
        "accounts_to_review": suspicious_accounts
    }


def generate_report(results):
    """Display the security analysis report."""

    print("\n========== SECURITY LOG REPORT ==========")

    print(f"Total events: {results['total_events']}")
    print(f"Successful logins: {results['successful_logins']}")
    print(f"Failed logins: {results['failed_logins']}")

    print("\nFailed logins by username:")

    for username, count in results["username_failures"].items():
        print(f"{username}: {count}")

    print("\nAccounts requiring review:")

    if results["accounts_to_review"]:
        for username, count in results["accounts_to_review"].items():
            print(f"{username}: {count} failed attempts")
    else:
        print("No accounts met the review threshold.")

    print("=========================================\n")
