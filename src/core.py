import math
import pandas as pd
import tldextract
from collections import Counter

class HuntingEngine:
    @staticmethod
    def calculate_entropy(text):
        if not text: return 0
        probs = [n_x / len(text) for n_x in Counter(text).values()]
        return -sum(p * math.log2(p) for p in probs)

    def analyze_dns(self, log_df, entropy_threshold=3.8):
        """Detects DGA patterns in DNS queries."""
        results = []
        for domain in log_df['query'].unique():
            ext = tldextract.extract(domain)
            entropy = self.calculate_entropy(ext.domain)
            if entropy > entropy_threshold:
                results.append({"indicator": domain, "type": "DGA_SUSPECT", "score": round(entropy, 2)})
        return results

    def analyze_http_ua(self, log_df, threshold=0.05):
        """Detects rare User-Agents using frequency analysis."""
        counts = log_df['user_agent'].value_counts(normalize=True)
        rare_uas = counts[counts < threshold].index.tolist()
        return [{"indicator": ua, "type": "RARE_UA", "score": counts[ua]} for ua in rare_uas]