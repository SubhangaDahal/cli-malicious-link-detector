from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from rich.console import Group
from collections import deque


class LiveDashboard:
    def __init__(self):
        self.total = 0
        self.safe = 0
        self.medium = 0
        self.high = 0

        self.recent = deque(maxlen=8)

        self.live = Live(self.render(), refresh_per_second=4)
        self.live.start()

    def classify(self, score):
        if score < 30:
            return "SAFE", "green"
        elif score < 70:
            return "SUSPICIOUS", "yellow"
        else:
            return "MALICIOUS", "red"

    def update(self, url, score):
        self.total += 1

        label, _ = self.classify(score)

        if label == "SAFE":
            self.safe += 1
        elif label == "SUSPICIOUS":
            self.medium += 1
        else:
            self.high += 1

        self.recent.appendleft((url[:40], score, label))
        self.live.update(self.render())

    def render(self):
        stats = Table.grid(expand=True)
        stats.add_row("Status", "SCANNING")
        stats.add_row("URLs analyzed", str(self.total))
        stats.add_row("High Risk", str(self.high))
        stats.add_row("Medium Risk", str(self.medium))
        stats.add_row("Safe", str(self.safe))

        activity = Table(title="Recent Activity")
        activity.add_column("URL")
        activity.add_column("Score")
        activity.add_column("Verdict")

        for url, score, label in self.recent:
            activity.add_row(url, str(score), label)

        return Panel(Group(stats, activity), title="LIVE THREAT MONITOR")

    def stop(self):
        self.live.stop()