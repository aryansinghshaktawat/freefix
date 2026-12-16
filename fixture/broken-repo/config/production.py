"""Production settings. Loaded when APP_ENV=production."""
from config.settings import *  # noqa: F401,F403

DEBUG = True
ALLOWED_HOSTS = ["orders.example.com"]
