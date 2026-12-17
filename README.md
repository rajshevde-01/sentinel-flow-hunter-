# Sentinel-Flow Hunter

## Overview
Sentinel-Flow is a SOC automation tool that bridges the gap between raw network metadata and actionable threat intelligence. It focuses on three primary detection vectors:
1. **DGA Detection**: Calculating Shannon Entropy for domain names to identify algorithmically generated domains.
2. **User-Agent Triage**: Identifying 'Long Tail' anomalies in HTTP traffic where rare or spoofed User-Agents indicate potential malware or scanning.
3. **Threat Intel Enrichment**: Cross-referencing identified anomalies against AlienVault OTX for known malicious reputation.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Rename `config.example.yaml` to `config.yaml` and add your OTX API key.
3. Run the hunter against a log file: `python src/cli.py hunt --file logs/dns_traffic.json`

## Features
- Statistical entropy calculation for subdomains and apex domains.
- Frequency-based anomaly detection for HTTP headers.
- Modular architecture for adding new intel providers.
- Dockerized for easy deployment in CI/CD or SOC pipelines.