
import json
import pandas as pd
from pathlib import Path

from collectors.windows_collector import WindowsLogCollector


BASE_DIR = Path(__file__).resolve().parent

OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(exist_ok=True)


def main():

    print("=" * 55)
    print(" AUTOMATED WINDOWS LOG COLLECTION SYSTEM")
    print("=" * 55)

    collector = WindowsLogCollector()

    # Collect events directly from Windows
    logs = collector.collect_all(max_events=500)

    if not logs:
        print("No events collected.")
        return

    # Save JSON
    json_file = OUTPUT_DIR / "windows_live_logs.json"

    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(logs, file, indent=4, ensure_ascii=False)

    # Save CSV
    csv_file = OUTPUT_DIR / "windows_live_logs.csv"

    pd.DataFrame(logs).to_csv(
        csv_file,
        index=False,
        encoding="utf-8-sig"
    )

    print("\n========== SUMMARY ==========")
    print("Total events:", len(logs))
    print("JSON:", json_file)
    print("CSV:", csv_file)

    print("\nChannel distribution:")

    print(
        pd.DataFrame(logs)["Channel"]
        .value_counts()
    )

    print("\nCollection completed successfully!")


if __name__ == "__main__":
    main()
