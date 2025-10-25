import os
import hmac
import hashlib
import json
from flask import Flask, request, jsonify
from dotenv import load_dotenv
import requests

load_dotenv()

app = Flask(__name__)

ACCESS_TOKEN = os.getenv("WHATSAPP_TOKEN")
PHONE_NUMBER_ID = os.getenv("WHATSAPP_PHONE_ID")
APP_SECRET = os.getenv("APP_SECRET", "")
VERIFY_TOKEN = os.getenv("VERIFY_TOKEN", "change-me")

GRAPH_BASE = "https://graph.facebook.com/v21.0"


def send_text(to: str, body: str):
    url = f"{GRAPH_BASE}/{PHONE_NUMBER_ID}/messages"
    headers = {
        "Authorization": f"Bearer {ACCESS_TOKEN}",
        "Content-Type": "application/json"
    }
    payload = {
        "messaging_product": "whatsapp",
        "to": to,
        "type": "text",
        "text": {"body": body}
    }
    r = requests.post(url, headers=headers, json=payload, timeout=15)
    if r.status_code >= 400:
        app.logger.error("send_text error %s | %s", r.status_code, r.text)
    return r


def send_buttons(to: str):
    """Send an interactive button message (WhatsApp 'interactive' message)."""
    url = f"{GRAPH_BASE}/{PHONE_NUMBER_ID}/messages"
    headers = {
        "Authorization": f"Bearer {ACCESS_TOKEN}",
        "Content-Type": "application/json"
    }
    payload = {
        "messaging_product": "whatsapp",
        "to": to,
        "type": "interactive",
        "interactive": {
            "type": "button",
            "body": {
                "text": (
                    "Thanks for contacting Smart Road Assist.\n"
                    "Please choose an option below:"
                )
            },
            "action": {
                "buttons": [
                    {"type": "reply", "reply": {
                        "id": "report_pothole", "title": "🕳 Report Pothole"}},
                    {"type": "reply", "reply": {"id": "register_complaint",
                                                "title": "📝 Register Complaint"}},
                    {"type": "reply", "reply": {
                        "id": "check_status", "title": "📊 Check Status"}}
                ]
            }
        }
    }
    r = requests.post(url, headers=headers, json=payload, timeout=15)
    if r.status_code >= 400:
        app.logger.error("send_buttons error %s | %s", r.status_code, r.text)
    return r


def handle_button_click(to: str, btn_id: str, btn_title: str):
    if btn_id == "report_pothole":
        msg = "Please report potholes using: https://smartroads.gov/report"
    elif btn_id == "register_complaint":
        msg = "You can register complaints here: https://smartroads.gov/complaints"
    elif btn_id == "check_status":
        msg = "Track your issue here: https://smartroads.gov/status"
    else:
        # fallback on title check
        if "Report" in btn_title:
            msg = "Please report potholes using: https://smartroads.gov/report"
        elif "Register" in btn_title:
            msg = "You can register complaints here: https://smartroads.gov/complaints"
        elif "Status" in btn_title:
            msg = "Track your issue here: https://smartroads.gov/status"
        else:
            msg = "Please select a valid option."
    send_text(to, msg)


def verify_signature(raw_body: bytes, signature_header: str) -> bool:
    """Optional: verify webhook signatures from Meta (recommended)."""
    if not APP_SECRET or not signature_header:
        return True  # skip if not configured
    try:
        algo, sig = signature_header.split("=", 1)
        if algo.lower() != "sha256":
            return False
        expected = hmac.new(APP_SECRET.encode("utf-8"),
                            raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig)
    except Exception:
        return False


@app.get("/webhook")
def verify_webhook():
    """Meta will call this once to verify the webhook."""
    mode = request.args.get("hub.mode")
    token = request.args.get("hub.verify_token")
    challenge = request.args.get("hub.challenge")

    if mode == "subscribe" and token == VERIFY_TOKEN:
        return challenge, 200
    return "Verification failed", 403


@app.post("/webhook")
def receive_webhook():
    # signature verification (optional but good)
    if not verify_signature(request.get_data(), request.headers.get("X-Hub-Signature-256", "")):
        app.logger.warning("Invalid webhook signature")
        return "Invalid signature", 403

    data = request.get_json(silent=True) or {}
    app.logger.debug("Incoming webhook: %s", json.dumps(data))

    try:
        entries = data.get("entry", [])
        for entry in entries:
            changes = entry.get("changes", [])
            for change in changes:
                value = change.get("value", {})
                messages = value.get("messages", [])
                if not messages:
                    continue

                message = messages[0]
                wa_from = message.get("from")  # user phone in WhatsApp format

                # text message branch
                text_body = (message.get("text") or {}).get("body", "")
                if text_body:
                    if text_body.strip().lower() in ("hi", "hello", "hey"):
                        send_buttons(wa_from)
                    else:
                        send_text(
                            wa_from, "Type 'hi' to see options or tap a button.")
                    continue

                # interactive reply branch (button or list)
                interactive = message.get("interactive")
                if interactive:
                    # Button reply: interactive.button_reply.id/title
                    if "button_reply" in interactive:
                        btn = interactive["button_reply"]
                        handle_button_click(wa_from, btn.get(
                            "id", ""), btn.get("title", ""))
                        continue

                    # List reply: interactive.list_reply.id/title
                    if "list_reply" in interactive:
                        lr = interactive["list_reply"]
                        send_text(
                            wa_from, f"You picked: {lr.get('title','(unknown)')}")
                        continue

                # legacy 'button' object (older examples)
                button = message.get("button")
                if button:
                    handle_button_click(wa_from, button.get(
                        "payload", ""), button.get("text", ""))
                    continue

                # fallthrough
                send_text(wa_from, "Unsupported message type. Try saying 'hi'.")
    except Exception as e:
        app.logger.exception("Error handling webhook: %s", e)

    # Always return 200 within 10s
    return "ok", 200


@app.get("/")
def health():
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    # For local dev only. In production, use gunicorn/uvicorn behind a reverse proxy.
    app.run(host="0.0.0.0", port=5000, debug=True)
