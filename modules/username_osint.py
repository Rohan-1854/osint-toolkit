import requests
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

PLATFORMS = {
    "GitHub":      "https://github.com/{}",
    "Twitter":     "https://twitter.com/{}",
    "Instagram":   "https://instagram.com/{}",
    "Reddit":      "https://reddit.com/u/{}",
    "TikTok":      "https://tiktok.com/@{}",
    "YouTube":     "https://youtube.com/@{}",
    "LinkedIn":    "https://linkedin.com/in/{}",
    "Pinterest":   "https://pinterest.com/{}",
    "Twitch":      "https://twitch.tv/{}",
    "Steam":       "https://steamcommunity.com/id/{}",
    "Gitlab":      "https://gitlab.com/{}",
    "Medium":      "https://medium.com/@{}",
    "Dev.to":      "https://dev.to/{}",
    "Behance":     "https://behance.net/{}",
    "Dribbble":    "https://dribbble.com/{}",
    "HackerNews":  "https://news.ycombinator.com/user?id={}",
    "ProductHunt": "https://producthunt.com/@{}",
    "Keybase":     "https://keybase.io/{}",
    "Pastebin":    "https://pastebin.com/u/{}",
    "Replit":      "https://replit.com/@{}",
    "Codepen":     "https://codepen.io/{}",
    "Kaggle":      "https://kaggle.com/{}",
    "Npmjs":       "https://npmjs.com/~{}",
    "Pypi":        "https://pypi.org/user/{}",
    "Gravatar":    "https://gravatar.com/{}",
    "About.me":    "https://about.me/{}",
    "Linktree":    "https://linktr.ee/{}",
}

def check_platform(username, platform, url_template):
    url = url_template.format(username)
    try:
        resp = requests.get(url, timeout=8, allow_redirects=True,
                            headers={"User-Agent": "Mozilla/5.0"})
        found = resp.status_code == 200 and "not found" not in resp.text.lower()[:500]
        return {"platform": platform, "url": url, "found": found, "status": resp.status_code}
    except Exception:
        return {"platform": platform, "url": url, "found": False, "status": 0}

def run(username: str) -> dict:
    result = {
        "module":   "username_osint",
        "username": username,
        "status":   "success",
        "data": {"found": [], "not_found": [], "total_checked": 0, "total_found": 0}
    }
    with ThreadPoolExecutor(max_workers=10) as ex:
        futures = {ex.submit(check_platform, username, p, u): p for p, u in PLATFORMS.items()}
        for future in as_completed(futures):
            r = future.result()
            result["data"]["total_checked"] += 1
            if r["found"]:
                result["data"]["found"].append(r)
            else:
                result["data"]["not_found"].append(r)
    result["data"]["total_found"] = len(result["data"]["found"])
    result["data"]["found"].sort(key=lambda x: x["platform"])
    return result
