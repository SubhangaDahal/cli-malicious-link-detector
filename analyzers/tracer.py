from urllib.parse import urlparse

import requests


class URLTracer:
    # Common shortening services and TLDs used for redirection kits
    SHORTENER_DOMAINS = {
        'bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'is.gd',
        'buff.ly', 'adf.ly', 't.ly', 'rb.gy', 'linktr.ee'
    }
    def __init__(self, start):
        self.start_url = start
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }

    def trace_redirects(self):
        trace_data = {
            "original_url": self.start_url,
            "final_url": self.start_url,
            "is_shortened": False,
            "hop_count": 0,
            "chain": [],
            "error": None
        }

        try:
            # We use stream=True to grab headers before downloading the full body (efficiency)
            response = requests.get(
                self.start_url,
                headers=self.headers,
                allow_redirects=True,
                timeout=10,
                stream=True
            )

            trace_data["final_url"] = response.url
            trace_data["hop_count"] = len(response.history)

            for resp in response.history:
                domain = urlparse(resp.url).netloc.lower()

                # Logic: If any hop is in our list, or if it's a 301/302 to a different root domain
                if domain in self.SHORTENER_DOMAINS or len(domain) < 8:
                    trace_data["is_shortened"] = True

                trace_data["chain"].append({
                    "url": resp.url,
                    "status": resp.status_code,
                    "domain": domain
                })

            # Final check: If start and end domains differ significantly, mark as redirected
            if urlparse(self.start_url).netloc != urlparse(response.url).netloc:
                trace_data["is_shortened"] = True

        except requests.RequestException as e:
            trace_data["error"] = f"Network trace failed: {str(e)}"

        return trace_data

    def print_summary(self):
        data = self.trace_redirects()

        print(f"\n[?] Input URL: {data['original_url']}")

        if data["is_shortened"]:
            print(f"[-] REDIRECT DETECTED ({data['hop_count']} hops)")
            for i, hop in enumerate(data['chain'], 1):
                print(f"    {i}. {hop['status']} -> {hop['url']}")
            print(f"[!] FINAL DESTINATION: {data['final_url']}")
        else:
            print("[+] No shorteners or cross-domain redirects detected.")
            print(f"[*] Path: {data['final_url']}")
#
# def manual_input(link):
#     tracer_object = URLTracer(link)
#     return tracer_object.trace_redirects()
# print(manual_input(input()))