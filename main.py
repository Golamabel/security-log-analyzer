
from pathlib import Path

from src.analyzer import load_logs, analyze_logs, generate_report


def main():
    project_folder = Path(__file__).parent
    log_file = project_folder / "data" / "sample_logs.csv"

    try:
        events = load_logs(log_file)

        results = analyze_logs(events)

        generate_report(results)

    except FileNotFoundError:
        print("Error: The sample log file was not found.")

    except ValueError as error:
        print(f"Invalid log file: {error}")


if __name__ == "__main__":
    main()
