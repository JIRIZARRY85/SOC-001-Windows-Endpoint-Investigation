# SOC-001 | Windows Endpoint Security Monitoring & Investigation

**Author:** Joseph F. Irizarry III  
**Project Date:** October 2026  
**Category:** Defensive Cybersecurity | SOC Analysis | SIEM | Security Analytics  
**Environment:** Independent, controlled security lab

## Project Overview

This hands-on cybersecurity project demonstrates the investigation of potentially suspicious PowerShell activity using Windows Sysmon telemetry and Splunk Enterprise.

The objective was to simulate a security operations center (SOC) investigation workflow, from initial event detection through contextual analysis, payload inspection, event deduplication, and final disposition.

## Tools and Technologies

- Microsoft Windows
- Microsoft Sysinternals Sysmon
- Splunk Enterprise (SIEM)
- Splunk Search Processing Language (SPL)
- Windows PowerShell
- Regular expressions (Regex)
- Base64 encoding and decoding

## Project Objectives

- Collect and analyze Windows endpoint telemetry.
- Identify potentially suspicious PowerShell execution.
- Extract relevant fields from raw security events.
- Examine command-line arguments and parent-process context.
- Decode and evaluate encoded PowerShell payloads.
- Identify and eliminate duplicate event records.
- Distinguish suspicious execution techniques from confirmed malicious activity.

## Investigation Workflow

### 1. Endpoint Telemetry Collection

Windows Sysmon telemetry was ingested into Splunk Enterprise using a dedicated `soc_lab` index for endpoint security monitoring and analysis.

### 2. Controlled Activity Simulation

A benign PowerShell command was encoded using Base64 and executed within the controlled lab environment to simulate a technique that may warrant security investigation.

### 3. Initial Detection

Splunk searches were used to identify events containing the `EncodedCommand` parameter.

Relevant fields were extracted from raw event data using regular expressions, including:

- Event timestamp
- Executable image
- Command line
- Parent process image
- User context

### 4. Payload Analysis

The encoded PowerShell payload was decoded and inspected to determine its actual behavior.

The decoded command was:

```powershell
Write-Output "SOC-LAB-TEST-001"
```

The command was confirmed to be benign within the context of the controlled simulation.

### 5. Event Deduplication

Initial search results contained repeated event records that could inflate the apparent number of suspicious executions.

The investigation query was refined to deduplicate records using:

- Host
- Source
- EventRecordID

The refined search isolated one unique matching event.

### 6. Final Disposition

| Finding | Result |
|---|---|
| Detection | Encoded PowerShell execution |
| EventRecordID | 89849 |
| Unique matching events | 1 |
| Payload behavior | Benign text output |
| Classification | Benign controlled test activity |
| Escalation required | No, within the lab scenario |

The investigation demonstrates why suspicious execution characteristics alone are insufficient to establish malicious intent.

## MITRE ATT&CK Context

The simulated activity is relevant to the following techniques:

- T1059.001 — Command and Scripting Interpreter: PowerShell
- T1027 — Obfuscated Files or Information

These references describe relevant execution and encoding techniques, not confirmation of an actual attack.

## Skills Demonstrated

- Security event triage
- SIEM search and analysis
- Endpoint telemetry interpretation
- Suspicious command-line investigation
- Payload analysis
- Structured field extraction
- Data quality and event deduplication
- Evidence-based security classification
- Analytical troubleshooting
- Technical documentation

## Limitations

This project was conducted in a controlled personal lab using intentionally benign activity. It does not represent a production security incident or an investigation of actual malware.

## Professional Development

This project was independently undertaken as part of my ongoing cybersecurity professional development, complementing my CompTIA Security+ certification and undergraduate information technology and cybersecurity education.

My long-term professional focus includes security operations, threat detection, incident response, and security data analytics.
