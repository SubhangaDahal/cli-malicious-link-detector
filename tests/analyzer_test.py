from analyzers.analyzer import URLAnalyzer

test_urls = [
    "https://www.google.com",  # Benign
    "http://192.168.1.1/login.php",  # IP-based (High Risk)
    "https://secure.billing.paypal.com.auth-update.com/login/verify.php",  # Subdomain stuffing (High Risk)
]

print(f"{'URL':<50} | {'Score':<5} | {'Findings'}")
print("-" * 100)

for url in test_urls:
    analyzer = URLAnalyzer(url)
    results = analyzer.run_all_heuristics()

    findings_str = ", ".join(results['findings']) if results['findings'] else "Clean"
    print(f"{results['url']:<50} | {results['score']:<5} | {findings_str}")