import base64
import re
import os

from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build  # 👈 Added import

SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify"
]


class GmailClient:
    def __init__(self):
        self.creds = None
        self.service = None

        if os.path.exists("token.json"):
            self.creds = Credentials.from_authorized_user_file(
                "token.json", SCOPES
            )

        if not self.creds or not self.creds.valid:
            if self.creds and self.creds.expired and self.creds.refresh_token:
                self.creds.refresh(Request())
            else:
                flow = InstalledAppFlow.from_client_secrets_file(
                    "gmail/gmail_api_client.json",
                    SCOPES
                )
                self.creds = flow.run_local_server(port=0)

            with open("token.json", "w") as token:
                token.write(self.creds.to_json())

        # 👈 Initialize the actual service object
        self.service = build('gmail', 'v1', credentials=self.creds)

    def fetch_links(self, limit=10):
        """
        Fetch emails → extract URLs → return structured data
        """
        messages = self.fetch_messages(limit)
        collected_links = []

        for msg in messages:
            msg_id = msg["id"]

            try:
                body = self.get_message_body(msg_id)
                urls = self.extract_urls(body)

                for url in urls:
                    collected_links.append({
                        "message_id": msg_id,
                        "url": url
                    })

            except Exception as e:
                print(f"[Gmail] Failed parsing message {msg_id}: {e}")

        return collected_links

    def extract_urls(self, text):
        # Matches optional http/https -> valid domain structures -> optional paths
        # Uses non-capturing groups (?:) so findall returns the full URL string
        pattern = r'(?:https?://)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>"\']*)?'

        # Extract matches
        raw_links = re.findall(pattern, text)

        # Filter out empty strings or accidental trailing punctuation just in case
        clean_links = [link.rstrip('.,!?') for link in raw_links if link]

        return clean_links


    def fetch_messages(self, limit=5):
        results = self.service.users().messages().list(
            userId="me",
            labelIds=["INBOX"],
            maxResults=limit
        ).execute()

        return results.get("messages", [])

    def get_message_body(self, msg_id):
        msg = self.service.users().messages().get(
            userId="me",
            id=msg_id,
            format="full"
        ).execute()

        payload = msg["payload"]

        # 👈 Handle simple (non-multipart) plain text emails
        if "data" in payload.get("body", {}):
            data = payload["body"]["data"]
            return base64.urlsafe_b64decode(data).decode()

        # Handle multipart emails
        parts = payload.get("parts", [])
        for part in parts:
            if part["mimeType"] == "text/plain":
                data = part["body"]["data"]
                return base64.urlsafe_b64decode(data).decode()

        return ""

    def mark_as_spam(self, msg_id):
        self.service.users().messages().modify(
            userId="me",
            id=msg_id,
            body={
                "addLabelIds": ["SPAM"],
                "removeLabelIds": ["INBOX"]
            }
        ).execute()