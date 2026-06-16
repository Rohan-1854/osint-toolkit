import hashlib
import re

WORDLISTS = [
    "password","123456","12345678","qwerty","abc123","monkey","1234567","letmein",
    "trustno1","dragon","baseball","iloveyou","master","sunshine","ashley","bailey",
    "passw0rd","shadow","123123","654321","superman","qazwsx","michael","football",
    "admin","welcome","login","pass","test","guest","hello","charlie","donald",
    "password1","password2","qwerty123","iloveyou1","princess","rockyou","696969",
    "mustang","access","shadow","master","michael","superman","batman","starwars",
    "hello123","freedom","whatever","qwerty1","123qwe","zxcvbn","password123",
]

HASH_PATTERNS = {
    "MD5":    (r"^[a-f0-9]{32}$",  lambda s: hashlib.md5(s.encode()).hexdigest()),
    "SHA1":   (r"^[a-f0-9]{40}$",  lambda s: hashlib.sha1(s.encode()).hexdigest()),
    "SHA256": (r"^[a-f0-9]{64}$",  lambda s: hashlib.sha256(s.encode()).hexdigest()),
    "SHA512": (r"^[a-f0-9]{128}$", lambda s: hashlib.sha512(s.encode()).hexdigest()),
}

def detect_type(hash_str: str) -> str:
    h = hash_str.strip().lower()
    for name, (pattern, _) in HASH_PATTERNS.items():
        if re.match(pattern, h):
            return name
    return "Unknown"

def crack(hash_str: str, custom_words: list = None) -> dict:
    result = {
        "module": "hash_cracker",
        "hash":   hash_str,
        "status": "success",
        "data": {
            "hash_type":  detect_type(hash_str),
            "cracked":    False,
            "plaintext":  None,
            "attempts":   0,
            "wordlist_size": 0
        }
    }
    h = hash_str.strip().lower()
    wordlist = WORDLISTS + (custom_words or [])
    extras = []
    for w in wordlist[:]:
        extras += [w.capitalize(), w.upper(), w+"1", w+"123", w+"!", w+"@", "1"+w, w+"2024", w+"2025"]
    wordlist = list(dict.fromkeys(wordlist + extras))
    result["data"]["wordlist_size"] = len(wordlist)
    hash_type = result["data"]["hash_type"]
    if hash_type not in HASH_PATTERNS:
        result["data"]["note"] = "Hash type not supported"
        return result
    _, hash_fn = HASH_PATTERNS[hash_type]
    for word in wordlist:
        result["data"]["attempts"] += 1
        if hash_fn(word) == h:
            result["data"]["cracked"]   = True
            result["data"]["plaintext"] = word
            break
    return result
