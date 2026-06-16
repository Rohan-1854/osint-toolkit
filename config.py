import os
from dotenv import load_dotenv

load_dotenv()

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
REQUEST_TIMEOUT = 10
RATE_LIMIT_DELAY = 0.5
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "staging", "admin",
    "blog", "shop", "vpn", "remote", "portal", "app", "test",
    "smtp", "pop", "imap", "webmail", "ns1", "ns2", "cdn",
]
