import csv
import os
from datetime import datetime


class ResultLogger:
    def __init__(self, file_path="url_log.csv"):
        self.file_path = file_path
        self._initialize_file()

    def _initialize_file(self):
        """Creates the CSV and writes headers if it doesn't already exist."""
        if not os.path.exists(self.file_path):
            with open(self.file_path, mode='w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(["Timestamp", "URL", "Risk_Score", "Findings"])

    def log_result(self, analysis_result):
        """
        Appends the dictionary output from URLAnalyzer to the CSV.
        Expects analysis_result format: {"url": str, "score": int, "findings": list}
        """
        # ISO format timestamps are standard for log parsing (e.g., 2026-03-27T18:30:52)
        timestamp = datetime.now().isoformat(timespec='seconds')

        url = analysis_result.get("url", "Unknown")
        score = analysis_result.get("score", 0)
        findings_list = analysis_result.get("findings", [])

        # Flatten the list of findings into a single pipe-separated string for the CSV cell
        findings_str = " | ".join(findings_list) if findings_list else "Clean"

        with open(self.file_path, mode='a', newline='', encoding='utf-8') as file:
            writer = csv.writer(file)
            writer.writerow([timestamp, url, score, findings_str])

    def export_json_dump(self, results_list, json_path="scan_dump.json"):
        """Optional: Dumps a bulk run of raw dictionaries to JSON."""
        import json
        with open(json_path, mode='w', encoding='utf-8') as file:
            json.dump(results_list, file, indent=4)