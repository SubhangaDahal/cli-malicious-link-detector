import json
import os
import re
import math
import base64
import requests
from urllib.parse import urlparse
import tldextract
from datetime import datetime
import whois
from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()


class URLAnalyzer:

    # ---------------------------
    # Static Reputation Signals
    # ---------------------------

    SHADY_TLDS = {
        'motorcycles': 50, 'icu': 45, 'tk': 40, 'ml': 40,
        'ga': 35, 'cf': 35, 'xyz': 30, 'top': 30, 'zip': 25, 'sbs': 25
    }

    # Step 3 — suspicious hosting providers
    SUSPICIOUS_HOSTING = [
        "M247",
        "DDoS-Guard",
        "Sharktech",
        "Choopa",
        "OVH"
    ]

    def __init__(self, url, fast_mode=False):
        self.url = url  # Ensure consistency: main uses 'target_url', analyzer uses 'url'
        self.fast_mode = fast_mode
        self.parsed = urlparse(url)
        self.extracted = tldextract.extract(url)
        self.risk_score = 0
        self.findings = []
        self.vt_api_key = os.getenv("token")

        # Initialize GenAI Client
        api_key = os.getenv("GEMINI_API_KEY")
        if api_key:
            self.client = genai.Client(api_key=api_key)

    # ---------------------------
    # BASIC HEURISTICS
    # ---------------------------

    def check_ip_in_url(self):
        ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
        if re.match(ip_pattern, self.extracted.domain):
            self.risk_score += 40
            self.findings.append("URL uses raw IP address.")

    @staticmethod
    def calculate_entropy(string):
        if not string:
            return 0
        prob = [string.count(c)/len(string) for c in set(string)]
        return -sum(p * math.log(p, 2) for p in prob)

    def check_subdomains(self):
        subdomains = self.extracted.subdomain.split('.')
        if len(subdomains) > 2:
            self.risk_score += 20
            self.findings.append(
                f"Excessive subdomains detected ({len(subdomains)})."
            )

    def check_keywords(self):
        keywords = ['login', 'verify', 'update', 'secure', 'banking', 'account']
        for word in keywords:
            if word in self.url.lower():
                self.risk_score += 15
                self.findings.append(f"Phishing keyword detected: '{word}'")
                break

    def check_tld_reputation(self):
        tld = self.extracted.suffix
        if tld in self.SHADY_TLDS:
            weight = self.SHADY_TLDS[tld]
            self.risk_score += weight
            self.findings.append(f"High-risk TLD: .{tld} (+{weight})")

    # ---------------------------
    # VIRUSTOTAL CHECK
    # ---------------------------

    def get_vt_report(self):

        if not self.vt_api_key:
            self.findings.append("VirusTotal key missing.")
            return None

        url_id = base64.urlsafe_b64encode(
            self.url.encode()
        ).decode().strip("=")

        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": self.vt_api_key}

        try:
            r = requests.get(endpoint, headers=headers, timeout=10)

            if r.status_code != 200:
                self.findings.append(f"VT error: {r.status_code}")
                return None

            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)

            if malicious:
                weight = min(malicious * 20, 50)
                self.risk_score += weight
                self.findings.append(
                    f"VirusTotal flagged by {malicious} engines (+{weight})"
                )

            return stats

        except requests.RequestException as e:
            self.findings.append(f"VT network error: {e}")
            return None

    # ---------------------------
    # STEP 3 — ASN REPUTATION
    # ---------------------------

    def check_hosting_reputation(self, trace_data):

        if not trace_data:
            return

        infra = trace_data.get("infrastructure", {})
        isp = infra.get("isp")

        if not isp:
            return

        for bad in self.SUSPICIOUS_HOSTING:
            if bad.lower() in isp.lower():
                self.risk_score += 40
                self.findings.append(
                    f"Hosted on suspicious infrastructure: {isp}"
                )
                break

        # ---------------------------
        # WHOIS / DOMAIN AGE CHECK
        # ---------------------------

    def check_domain_age(self):
        """Queries WHOIS to flag domains registered within the last 30 days."""
        # Don't run WHOIS on raw IPs
        if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", self.extracted.domain):
            return

        domain = self.extracted.top_domain_under_public_suffix
        if not domain:
            return

        try:
            # Note: WHOIS queries can take 1-3 seconds
            domain_info = whois.whois(domain)
            creation_date = domain_info.get("creation_date")

            # Some registrars return a list of dates; grab the first one
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                age_in_days = (datetime.now() - creation_date).days

                # Phishing domains are typically burned within 30 days
                if age_in_days < 30:
                    self.risk_score += 25
                    self.findings.append(f"Newly registered domain (Only {age_in_days} days old) (+25)")
                elif age_in_days < 90:
                    self.risk_score += 10
                    self.findings.append(f"Recently registered domain ({age_in_days} days old) (+10)")

        except Exception as e:
            self.findings.append("WHOIS lookup failed (Domain might be hidden or registrar blocked query).")

    # ---------------------------
    # STEP 4 — REDIRECT ANALYSIS
    # ---------------------------

    def analyze_redirect_pattern(self, trace_data):

        if not trace_data:
            return

        hops = trace_data.get("hop_count", 0)

        if hops >= 4:
            self.risk_score += 15
            self.findings.append(
                f"Excessive redirect chain ({hops} hops)"
            )

    # ---------------------------
    # SANDBOX DOMAIN SPREAD
    # ---------------------------

    def check_external_domains(self, sandbox_data):

        if not sandbox_data:
            return

        base = self.extracted.top_domain_under_public_suffix
        external = 0

        for req in sandbox_data.get("requests", []):
            ext = tldextract.extract(req)
            if ext.top_domain_under_public_suffix != base:
                external += 1

        if external > 5:
            self.risk_score += 25
            self.findings.append(
                f"Contacts many external domains ({external})"
            )


    # ---------------------------
    # LLM Heuristics
    # ---------------------------


    def run_llm_heuristics(self, sandbox_data = None, email_body=None, trace_data=None):
        """Uses the unified Gemini SDK to evaluate the attack chain."""
        if self.fast_mode or not hasattr(self, 'client'):
            return

        chain_info = "None"
        if trace_data and trace_data.get("chain"):
            chain_info = json.dumps([
                {"status": hop["status"], "url": hop["url"]}
                for hop in trace_data["chain"]
            ], indent=2)

        prompt = f"""
                You are an advanced cybersecurity phishing analysis engine.
                Evaluate the provided URL, redirect network trace, and email body for phishing indicators.

                Target URL: {self.url}

                Network Trace (Hops):
                {chain_info}

                Email Body (Truncated):
                ---
                {email_body[:8000] if email_body else 'No email body provided.'}
                ---

                CRITICAL EVALUATION RULES:
                1. If a URL shortener is used, check the FINAL destination in the Network Trace. If the final hop is a widely known, trusted domain (e.g., wikipedia.org, google.com, github.com), DO NOT penalize the shortener. 
                2. Only increase the risk score for redirects if they lead to obscure, typo-squatted, or suspicious login pages.

                Return ONLY a raw JSON object with exactly this structure:
                {{
                    "ai_risk_score": <int between 0 and 100>,
                    "ai_findings": ["<short string describing specific red flag 1>"]
                }}
                """

        try:
            # The new syntax routes through client.models and uses the types module for config
            response = self.client.models.generate_content(
                model='gemini-2.5-flash',
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.1
                )
            )

            result = json.loads(response.text)

            ai_score = result.get("ai_risk_score", 0)
            self.risk_score += ai_score

            if ai_score > 0:
                self.findings.append(f"[AI Engine] Base risk increased by {ai_score}/100")

            for finding in result.get("ai_findings", []):
                self.findings.append(f"🤖 {finding}")

        except json.JSONDecodeError:
            self.findings.append("[AI Engine] Error: Failed to parse JSON response.")
        except Exception as e:
            self.findings.append(f"[AI Engine] API Failure: {str(e)[:60]}")

    #--------------------
    # Master Pipeline
    #--------------------
        # --------------------
        # Master Pipeline
        # --------------------
    def run_all_heuristics(self, sandbox_data=None, trace_data=None, email_body=None):
        """
        Main scoring engine.
        Aggregates all heuristic signals into a risk score.
        """

        # ---------------------------------
        # 1. STATIC & REPUTATION CHECKS
        # ---------------------------------
        self.check_ip_in_url()
        self.check_subdomains()
        self.check_keywords()
        self.check_domain_age()
        self.check_tld_reputation()

        if self.calculate_entropy(self.extracted.domain) > 3.5:
            self.risk_score += 15
            self.findings.append("High domain entropy detected.")

        if "@" in self.url:
            self.risk_score += 20
            self.findings.append("URL contains @ symbol")

        if self.url.count("-") >= 3:
            self.risk_score += 10
            self.findings.append("Excessive hyphens in domain")

        if len(self.url) > 75:
            self.risk_score += 10
            self.findings.append("Unusually long URL")

        # ---------------------------------
        # 2. EXTERNAL INTELLIGENCE
        # ---------------------------------
        self.get_vt_report()

        # ---------------------------------
        # 3. TRACE HEURISTICS
        # ---------------------------------
        self.check_hosting_reputation(trace_data)
        self.analyze_redirect_pattern(trace_data)

        if trace_data:
            redirects = trace_data.get("redirect_count", 0)
            if redirects >= 3:
                self.risk_score += 15
                self.findings.append("Long redirect chain detected")

        # ---------------------------------
        # 4. SANDBOX HEURISTICS
        # ---------------------------------
        self.check_external_domains(sandbox_data)

        if sandbox_data:
            # We use .get() here safely in case sandbox_data doesn't have these keys
            if sandbox_data.get("has_password_field"):
                self.risk_score += 25
                self.findings.append("Login/password field detected in sandbox")

            if sandbox_data.get("redirect_count", 0) >= 2:
                self.risk_score += 15
                self.findings.append("Multiple browser redirects observed")

            if sandbox_data.get("external_request_count", 0) > 10:
                self.risk_score += 15
                self.findings.append("High external network activity on load")

            if sandbox_data.get("js_redirect_detected"):
                self.risk_score += 10
                self.findings.append("JavaScript redirect detected")

            keyword_hits = sandbox_data.get("keyword_hits", [])
            if keyword_hits:
                self.risk_score += 10
                self.findings.append(f"On-page phishing keywords: {', '.join(keyword_hits)}")

            for action in sandbox_data.get("form_actions", []):
                if action and not action.startswith("/"):
                    self.risk_score += 15
                    self.findings.append("Form submits to external endpoint")
                    break

        # ---------------------------------
        # 5. EMAIL CONTEXT HEURISTICS
        # ---------------------------------
        if email_body:
            lowered = email_body.lower()
            suspicious_phrases = ["urgent", "verify now", "account suspended", "click here"]
            for phrase in suspicious_phrases:
                if phrase in lowered:
                    self.risk_score += 5
                    self.findings.append(f"Suspicious email phrase: '{phrase}'")

        # ---------------------------------
        # 6. THE LLM ENGINE
        # ---------------------------------
        if not self.fast_mode:
            self.run_llm_heuristics(sandbox_data= sandbox_data,email_body=email_body, trace_data=trace_data)

        # ---------------------------------
        # FINALIZE SCORE
        # ---------------------------------
        self.risk_score = min(self.risk_score, 100)
        final_url = self.url
        if trace_data and trace_data.get("chain"):
            final_url = trace_data["chain"][-1]["url"]

        return {
            "url": self.url,
            "final_url": final_url,
            "score": self.risk_score,
            "findings": self.findings
        }