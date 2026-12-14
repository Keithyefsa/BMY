"""Brevo transactional email helper for BMY."""
import json
import os
import urllib.error
import urllib.request

BREVO_URL = "https://api.brevo.com/v3/smtp/email"


def send_email(to_email, subject, html_content, text_content=None):
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    sender_email = os.getenv("BREVO_SENDER_EMAIL", "admin@yefsatech.online").strip()
    sender_name = os.getenv("BREVO_SENDER_NAME", "BMY").strip()
    if not api_key:
        return {"sent": False, "error": "Brevo is not configured on the server."}
    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "htmlContent": html_content,
    }
    if text_content:
        payload["textContent"] = text_content
    req = urllib.request.Request(
        BREVO_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"accept": "application/json", "api-key": api_key,
                 "content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            data = json.loads(response.read().decode("utf-8") or "{}")
            return {"sent": 200 <= response.status < 300, "message_id": data.get("messageId")}
    except urllib.error.HTTPError as exc:
        # Do not expose provider response details or API credentials to clients.
        return {"sent": False, "error": "Brevo rejected the email (HTTP %s)." % exc.code}
    except Exception:
        return {"sent": False, "error": "Could not connect to Brevo."}
