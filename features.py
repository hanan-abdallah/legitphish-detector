import re

def extract_url_features(url):
    return {
        "length": len(url),
        "has_ip": bool(re.search(r'(\d{1,3}\.){3}\d{1,3}', url)),
        "has_https": url.startswith("https"),
        "suspicious_keywords": any(word in url.lower() for word in ["login", "verify", "update", "free", "urgent"])
    }
