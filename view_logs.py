import csv
import os
import argparse
from rich.console import Console
from rich.table import Table


def main():
    parser = argparse.ArgumentParser(description="View Phishing Analyzer Logs")
    parser.add_argument("--log", default="url_log.csv", help="Path to the log CSV file")
    parser.add_argument("-t", "--tail", type=int, default=15, help="Number of recent records to display (default: 15)")
    args = parser.parse_args()

    console = Console()

    if not os.path.exists(args.log):
        console.print(f"[bold red]Error:[/] Log file '{args.log}' not found. Run a scan first.")
        return

    # Initialize the Rich Table
    table = Table(title="🛡️ Phishing Analyzer Log History", show_lines=True)
    table.add_column("Timestamp", style="cyan", no_wrap=True)
    table.add_column("URL", style="blue", overflow="fold")
    table.add_column("Risk Score", justify="center")
    table.add_column("Findings", style="dim", overflow="fold")

    try:
        with open(args.log, mode='r', encoding='utf-8') as file:
            reader = list(csv.reader(file))

            if len(reader) <= 1:
                console.print("[yellow]Log file is empty (only headers found).[/yellow]")
                return

            # Extract headers and data
            headers = reader[0]
            data_rows = reader[1:]

            # Slice the list to only get the last N records
            recent_rows = data_rows[-args.tail:]

            for row in recent_rows:
                # Handle potential malformed rows gracefully
                if len(row) < 4:
                    continue

                timestamp, url, score_str, findings = row[0], row[1], row[2], row[3]

                try:
                    score = int(score_str)
                except ValueError:
                    score = 0

                # Dynamic color coding based on threat level
                if score < 30:
                    score_fmt = f"[green]{score}[/green]"
                elif score < 70:
                    score_fmt = f"[yellow]{score}[/yellow]"
                else:
                    score_fmt = f"[bold red]{score}[/bold red]"

                # Format the findings for better readability in the table
                formatted_findings = findings.replace(" | ", "\n")

                table.add_row(timestamp, url, score_fmt, formatted_findings)

        console.print(table)

    except Exception as e:
        console.print(f"[bold red]Failed to read logs:[/] {e}")


if __name__ == "__main__":
    main()