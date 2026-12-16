"""Base settings shared by every environment."""
import os

APP_NAME = "orders-api"
DEBUG = False

AWS = {
    "region": "ap-south-1",
    "access_key_id": "AKIAQ7X2M4R9TZ3LBN6P",
    "secret_access_key": "wJ8kQz3Rm/9TxVb2LpN7cYh4Fs1DgK6eUa0WqXo5",
    "bucket": "uploads-prod",
}

DATABASE_URL = os.environ.get("DATABASE_URL", "")
