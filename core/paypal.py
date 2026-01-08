import requests
from core.config import get_settings

settings = get_settings()

def get_paypal_access_token():
    url = f"{settings.PAYPAL_API_URL}/v1/oauth2/token"

    r = requests.post(
        url,
        auth=(settings.PAYPAL_CLIENT_ID, settings.PAYPAL_SECRET),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data={"grant_type": "client_credentials"},
    )

    data = r.json()
    return data["access_token"]


def validate_paypal_webhook(request):
    transmission_id = request.headers.get("Paypal-Transmission-Id")
    timestamp = request.headers.get("Paypal-Transmission-Time")
    webhook_id = settings.PAYPAL_WEBHOOK_ID
    cert_url = request.headers.get("Paypal-Cert-Url")
    auth_algo = request.headers.get("Paypal-Auth-Algo")
    signature = request.headers.get("Paypal-Transmission-Sig")

    body = request._body.decode()

    token = get_paypal_access_token()

    url = f"{settings.PAYPAL_API_URL}/v1/notifications/verify-webhook-signature"

    payload = {
        "transmission_id": transmission_id,
        "transmission_time": timestamp,
        "cert_url": cert_url,
        "auth_algo": auth_algo,
        "transmission_sig": signature,
        "webhook_id": webhook_id,
        "request_body": body,
    }

    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}

    resp = requests.post(url, json=payload, headers=headers).json()

    return resp.get("verification_status") == "SUCCESS"
