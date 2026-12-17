import click
import yaml
import pandas as pd
import json
from core import HuntingEngine
from intel import IntelEnricher

@click.group()
def cli():
    pass

@cli.command()
@click.option('--file', required=True, help='Path to JSON/CSV logs')
@click.option('--config', default='config.example.yaml', help='Path to config')
def hunt(file, config):
    with open(config, 'r') as f:
        cfg = yaml.safe_load(f)
    
    df = pd.read_json(file) if file.endswith('json') else pd.read_csv(file)
    engine = HuntingEngine()
    enricher = IntelEnricher(cfg['intel_providers']['otx_api_key'])
    
    findings = []
    if 'query' in df.columns:
        findings.extend(engine.analyze_dns(df, cfg['thresholds']['entropy_limit']))
    
    if 'user_agent' in df.columns:
        findings.extend(engine.analyze_http_ua(df, cfg['thresholds']['ua_frequency_percentile']))

    # Enrich findings
    for f in findings:
        intel = enricher.check_indicator('domain' if f['type'] == 'DGA_SUSPECT' else 'url', f['indicator'])
        f['intel'] = intel

    print(json.dumps(findings, indent=2))

if __name__ == '__main__':
    cli()