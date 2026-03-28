from playwright.sync_api import sync_playwright
from urllib.parse import urlparse


class BrowserSandbox:
    def __init__(self, url):
        self.url = url

    def observe(self):
        requests_seen = []
        responses_seen = []
        redirect_chain = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            # -----------------------------
            # NETWORK OBSERVATION
            # -----------------------------
            page.on(
                "request",
                lambda req: requests_seen.append(req.url)
            )

            page.on(
                "response",
                lambda res: responses_seen.append(res.url)
            )

            page.on(
                "framenavigated",
                lambda frame: redirect_chain.append(frame.url)
            )

            # -----------------------------
            # LOAD PAGE
            # -----------------------------
            initial_url = self.url

            page.goto(
                self.url,
                wait_until="networkidle",
                timeout=15000
            )

            final_url = page.url

            # -----------------------------
            # DOM ANALYSIS
            # -----------------------------
            password_fields = page.locator(
                "input[type='password']"
            ).count()

            forms = page.locator("form").all()
            form_actions = []

            for form in forms:
                try:
                    action = form.get_attribute("action")
                    form_actions.append(action)
                except Exception:
                    pass

            # -----------------------------
            # PAGE TEXT SIGNALS
            # -----------------------------
            try:
                page_text = page.inner_text("body").lower()
            except Exception:
                page_text = ""

            login_keywords = [
                "login",
                "sign in",
                "verify your account",
                "confirm identity",
                "password",
                "secure your account",
            ]

            keyword_hits = [
                k for k in login_keywords if k in page_text
            ]

            # -----------------------------
            # DOMAIN ANALYSIS
            # -----------------------------
            base_domain = urlparse(initial_url).netloc

            external_requests = [
                r for r in requests_seen
                if urlparse(r).netloc
                and urlparse(r).netloc != base_domain
            ]

            browser.close()

        # -----------------------------
        # RETURN SECURITY SIGNALS
        # -----------------------------
        return {
            "redirect_chain": redirect_chain,
            "redirect_count": max(0, len(redirect_chain) - 1),

            "has_password_field": password_fields > 0,
            "form_actions": form_actions,

            "external_requests": external_requests,
            "external_request_count": len(external_requests),

            "js_redirect_detected": initial_url != final_url,

            "keyword_hits": keyword_hits,
        }