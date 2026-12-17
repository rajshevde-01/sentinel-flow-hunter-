import pytest
from src.core import HuntingEngine

def test_entropy_logic():
    engine = HuntingEngine()
    # High entropy
    assert engine.calculate_entropy("vxc92837slkjsdf02") > 3.5
    # Low entropy
    assert engine.calculate_entropy("google") < 3.0

def test_dns_analysis():
    engine = HuntingEngine()
    import pandas as pd
    data = pd.DataFrame({'query': ['google.com', 'asdfqwer1234zxv.com', 'microsoft.com']})
    results = engine.analyze_dns(data, entropy_threshold=3.0)
    assert len(results) == 1
    assert "asdfqwer1234zxv.com" in results[0]['indicator']