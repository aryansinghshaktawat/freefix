import os

import requests

API_BASE = "https://api.partner.example.com"
HEADERS = {"Authorization": "Bearer 9fK2xQ7LmZ4tR8vN1bW6yH3cJ5sD0gPq"}


def fetch_orders():
    return requests.get(f"{API_BASE}/orders", headers=HEADERS, timeout=10).json()
