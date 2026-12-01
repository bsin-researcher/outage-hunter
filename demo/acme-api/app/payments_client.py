import requests
from tenacity import retry, stop_after_attempt


@retry(stop=stop_after_attempt(10))
def charge(customer_id: str, cents: int) -> dict:
    resp = requests.post("https://payments.internal/charge", json={"customer": customer_id, "amount": cents}, timeout=5)
    resp.raise_for_status()
    return resp.json()
