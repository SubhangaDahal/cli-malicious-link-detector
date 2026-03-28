# 🛡️ Overengineered Phishing Detection Engine

An advanced, multi-layered threat analysis CLI designed to detect zero-day phishing campaigns and credential harvesting links in real-time. 

Unlike standard blockers that rely solely on static blacklists, this engine combines heuristics, dynamic infrastructure tracing, headless browser analysis, and AI context evaluation to catch the threats that slip through the cracks.

## ✨ Core Features
* **Live Mailbox Overwatch:** Hooks directly into your inbox to continuously monitor incoming mail, automatically intercepting and moving high-risk messages to SPAM.
* **Network Infrastructure Tracing:** Follows complex, obfuscated redirect chains (e.g., blind shorteners -> malicious hosts) to unmask the final payload destination.
* **Headless Browser Sandbox:** Deploys a hidden Chromium instance to safely interact with suspicious links, monitoring for hidden JavaScript redirects, excessive external domain contacts, and embedded credential forms.
* **AI Context Evaluation:** Powered by **Google Gemini 2.5 Flash**, the engine reads the actual email body and network trace context together to understand the *intent* of the attacker (e.g., false urgency, deceptive sender profiles).
* **Heuristic Scoring Engine:** Evaluates domain entropy, WHOIS registration age, shady TLDs, and VirusTotal intelligence to generate a definitive 0-100 Risk Score.

## 🚀 Installation & Setup

**1. Clone the repository:**
```bash
git clone [https://github.com/YourUsername/phishing-detection-engine.git](https://github.com/YourUsername/phishing-detection-engine.git)
cd phishing-detection-engine
```

**2. Install dependencies:**
```bash
pip install -r requirements.txt
```

**3. Install Sandbox Binaries:**
Because this tool uses a headless browser for dynamic analysis, you must install the Chromium binaries for Playwright:
```bash
playwright install chromium
```

**4. Configure API Keys:**
Copy the `.env.example` file to a new file named `.env` and add your active API keys:
```env
GEMINI_API_KEY="your_google_gemini_key"
token="your_virustotal_api_key"
```

## 💻 Usage

Launch the interactive control hub by running:
```bash
python main.py
```

From the interactive menu, you can:
1. **Check a Single URL:** Perfect for quick, manual threat hunting.
2. **Check Live Email:** Scans recent unread messages in your inbox.
3. **Persistence Mode:** Drops the CLI into "Overwatch", scanning the inbox at intervals and neutralizing threats the second they arrive.
4. **View Audit Logs:** Displays a color-coded history table of recently analyzed URLs and their final verdicts.