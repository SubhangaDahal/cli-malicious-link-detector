import argparse
from rich.panel import Panel
from rich.markup import escape

# Core analyzers
from analyzers.tracer import URLTracer
from analyzers.sandbox import BrowserSandbox
from analyzers.analyzer import URLAnalyzer

# Mail integration
from gmail.gmail_scraper import GmailClient

# UI + logging
from ui.live_dashboard import LiveDashboard
from logger import ResultLogger
from ui.console import console

# Force the terminal to render colors regardless of import overlaps


# ============================================================
# OUTPUT RENDERING
# ============================================================

def render_output(results):
    score = results["score"]

    color = (
        "green" if score < 30
        else "yellow" if score < 70
        else "red"
    )

    findings = results.get("findings", [])

    # 👉 We use escape(f) here so Rich doesn't confuse [AI Engine] for a color tag!
    findings_str = (
        "\n".join([f"• {escape(f)}" for f in findings])
        if findings else "• Clean (No indicators detected)"
    )

    console.print(Panel(
        f"[bold]Risk Score: [{color}]{score}/100[/{color}][/bold]\n\n"
        f"[bold]Indicators:[/bold]\n{findings_str}",
        title="Analysis Complete",
        border_style=color,
        expand=False
    ))


# ============================================================
# ANALYSIS PIPELINE
# ============================================================

def analyze_url(target_url, args, dashboard, email_body=None):
    """Runs full phishing analysis pipeline."""

    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    console.print(f"\n[bold blue]🔎 Analyzing:[/bold blue] {target_url}")

    # ---------- STEP 1: TRACE ----------
    with console.status("[cyan]Tracing infrastructure..."):
        tracer = URLTracer(target_url)
        trace_data = tracer.trace_redirects()

    # ---------- STEP 2: SANDBOX ----------
    sandbox_data = None
    if not args.fast:
        with console.status("[yellow]Running browser sandbox..."):
            try:
                sandbox = BrowserSandbox(target_url)
                sandbox_data = sandbox.observe()
            except Exception as e:
                console.print(
                    f"[red]Sandbox failed:[/red] {e}"
                )
    else:
        console.print("[dim]⏭ Sandbox skipped (--fast)[/dim]")

    # ---------- STEP 3: HEURISTICS ----------
    with console.status("[magenta]Running heuristic engine..."):
        analyzer = URLAnalyzer(target_url, fast_mode= args.fast)

        if not args.vt:
            analyzer.vt_api_key = None

        # PASS email_body HERE
        results = analyzer.run_all_heuristics(
            sandbox_data=sandbox_data,
            trace_data=trace_data,
            email_body=email_body
        )

    # ---------- STEP 4: LOGGING ----------
    logger = ResultLogger()
    logger.log_result(results)

    # ---------- STEP 5: LIVE UPDATE ----------
    dashboard.update(target_url, results["score"])

    dashboard.stop()

    render_output(results)

    return results["score"]


# ============================================================
# URL MODE
# ============================================================

def run_url_mode(target_url, args):
    console.print(
        f"\n[bold blue]🚀 Starting URL threat analysis[/bold blue]\n"
    )

    dashboard = LiveDashboard()

    analyze_url(target_url, args, dashboard)

    dashboard.stop()
    console.print("\n[dim]💾 Log appended to url_log.csv[/dim]\n")


# ============================================================
# MAIL MODE
# ============================================================

def run_mail_mode(args):
    console.print(
        "\n[bold green]📬 Mail Mode Activated (Gmail Scraper)[/bold green]\n"
    )

    gmail = GmailClient()
    urls = gmail.fetch_links(limit=15)

    if not urls:
        console.print("[yellow]No URLs found in recent emails.[/yellow]")
        return

    dashboard = LiveDashboard()

    console.print(f"[cyan]Found {len(urls)} URLs in mailbox[/cyan]\n")

    for link_data in urls:
        target_url = link_data["url"]
        msg_id = link_data["message_id"]

        try:
            # 👈 Fetch the email body for the LLM if we aren't skipping it
            email_body = None
            if not args.fast:
                email_body = gmail.get_message_body(msg_id)

            # Pass the body down the chain
            score = analyze_url(target_url, args, dashboard, email_body=email_body)

            if score >= 50:
                console.print(f"[bold red]🚨 High risk ({score}/100)! Moving msg {msg_id} to SPAM.[/bold red]")
                gmail.mark_as_spam(msg_id)

        except Exception as e:
            console.print(f"[red]Failed analyzing {target_url} (Msg ID: {msg_id}): {e}[/red]")

    dashboard.stop()
    console.print("\n[bold green]✅ Mail scan complete[/bold green]\n")


# ============================================================
# ENTRYPOINT
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Overengineered Phishing Detection CLI"
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="Target URL (omit to enable Mail Mode)"
    )

    parser.add_argument(
        "--vt",
        action="store_true",
        help="Enable VirusTotal lookup (uses API quota)"
    )

    parser.add_argument(
        "--fast",
        action="store_true",
        help="Skip sandbox browser analysis"
    )

    args = parser.parse_args()

    # Decide operating mode
    if args.url:
        run_url_mode(args.url, args)
    else:
        run_mail_mode(args)


# ============================================================

if __name__ == "__main__":
    main()