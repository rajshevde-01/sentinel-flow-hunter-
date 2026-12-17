import requests

class IntelEnricher:
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = "https://otx.alienvault.com/api/v1/indicators/"

    def check_indicator(self, indicator_type, indicator):
        """Check AlienVault OTX for known maliciousness."""
        if not self.api_key: return {"status": "no_key"}
        
        headers = {"X-OTX-API-KEY": self.api_key}
        endpoint = f"{self.base_url}{indicator_type}/{indicator}/general"
        
        try:
            resp = requests.get(endpoint, headers=headers, timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "pulse_count": data.get("pulse_info", {}).get("count", 0),
                    "tags": data.get("tags", [])
                }
        except Exception as e:
            return {"error": str(e)}
        return {"status": "unknown"}