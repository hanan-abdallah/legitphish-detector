import tkinter as tk
from detection import detect_phishing, detect_phishing_ml
from database import log_result, init_db

def run_gui():
    init_db()
    root = tk.Tk()
    root.title("LegitPhish Detector")

    # Label
    tk.Label(root, text="Enter URL:").pack()

    # Entry field
    entry = tk.Entry(root, width=50)
    entry.pack()

    # Result label
    result_label = tk.Label(root, text="")
    result_label.pack()

    # Rule-based detection
    def check_rule_based():
        url = entry.get()
        result = detect_phishing(url)
        result_label.config(text=f"Rule-Based Result: {result}")
        log_result(url, result)

    # ML detection
    def check_ml():
        url = entry.get()
        # For ML, you need to extract the same features your dataset used.
        # Example: url_length, has_ip_address, etc.
        features_dict = {
            "url_length": len(url),
            "has_ip_address": 1 if any(char.isdigit() for char in url.split("/")[2]) else 0,
            "dot_count": url.count("."),
            "https_flag": 1 if url.startswith("https") else 0,
            "url_entropy": 0, 
            "token_count": len(url.split("/")),
            "subdomain_count": url.split(".")[0].count("."),
            "query_param_count": url.count("?"),
            "tld_length": len(url.split(".")[-1]),
            "path_length": len(url.split("/")[-1]),
            "has_hyphen_in_domain": 1 if "-" in url.split("/")[2] else 0,
            "number_of_digits": sum(c.isdigit() for c in url),
            "tld_popularity": 1, 
            "suspicious_file_extension": 0, 
            "domain_name_length": len(url.split("/")[2]),
            "percentage_numeric_chars": sum(c.isdigit() for c in url) / len(url) * 100
        }
        result = detect_phishing_ml(features_dict)
        result_label.config(text=f"ML Result: {result}")
        log_result(url, result)

    # Buttons
    tk.Button(root, text="Check (Rule-Based)", command=check_rule_based).pack()
    tk.Button(root, text="Check (ML-Based)", command=check_ml).pack()

    root.mainloop()
