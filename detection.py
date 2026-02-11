import joblib
import pandas as pd
from features import extract_url_features

model = joblib.load("phishing_model.pkl")

def detect_phishing(url):
    features = extract_url_features(url)
    score = 0
    if features["length"] > 100: score += 1
    if features["has_ip"]: score += 3
    if not features["has_https"]: score += 2
    if features["suspicious_keywords"]: score += 2
    return "Phishing" if score >= 4 else "Safe"


def detect_phishing_ml(features_dict):
    """
    features_dict should match the columns in legitphish.csv (except URL and ClassLabel).
    Example keys: url_length, has_ip_address, dot_count, https_flag, url_entropy, token_count, subdomain_count,
                  query_param_count, tld_length, path_length, has_hyphen_in_domain, number_of_digits,
                  tld_popularity, suspicious_file_extension, domain_name_length, percentage_numeric_chars
    """

    #Build DataFrame with the same columns used in training
    x = pd.DataFrame([features_dict])
    prediction = model.predict(x)[0]
    return "Phishing" if prediction == 1 else "Safe"
