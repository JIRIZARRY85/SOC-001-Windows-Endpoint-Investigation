# SOC-001 | Investigation report

**Analyst:** Joseph F. Irizarry III  
**Lab date:** October 23, 2026  
**Environment:** Controlled personal Windows endpoint lab  
**Disposition:** Benign test activity

## Executive summary

A controlled encoded PowerShell command was investigated using Sysmon telemetry in Splunk Enterprise. Initial searches returned repeated records. Field extraction, payload decoding and deduplication isolated one unique matching event in the final search. The decoded command produced benign text output. No escalation was warranted within this test scenario.

## Evidence and investigation

### 1. Detection

The `soc_lab` index was searched for `EncodedCommand`. Regular expressions extracted executable image, command line, parent image and user fields from raw XML. The one-hour search returned four records; the two-hour search returned seven. Visible records share the same timestamp and command line. Counts alone do not establish separate executions.

[Initial detection query](queries/encoded-powershell.spl) (reconstructed from the one-hour search; use a historical time range when reviewing archived data).

![One-hour search](screenshots/SOC-001-Encoded-PowerShell-Detection.webp)

![Two-hour search](screenshots/SOC-001-Detection.webp)

### 2. Payload analysis

The controlled test used Base64 encoding of a UTF-16LE PowerShell command. Decoding revealed:

```powershell
Write-Output "SOC-LAB-TEST-001"
```

The command prints a test marker. Encoding alone is not proof of malicious behavior. The screenshot also shows an earlier Sysmon Event ID 11 check returning zero records; that check is not evidence of file creation or of a logging failure.

[Reconstructed benign test script](scripts/payload-analysis.ps1)

![Payload analysis](screenshots/SOC-001-Payload-Analysis.webp)

### 3. Deduplication

The final all-time search extracted EventRecordID and applied `dedup host source EventRecordID`. It returned one matching record, EventRecordID **89849**, at the displayed local timestamp **2026-10-23 22:53:31.977**. The executable was Windows PowerShell. This demonstrates search-result deduplication, not a proven correction of the underlying ingestion pipeline.

[Final detection query](queries/deduplicated-detection.spl)

![Final deduplicated search](screenshots/SOC-001-PowerShell-Detection.webp)

## Disposition and lessons

- Classify the known controlled test as benign; do not equate encoded execution with malicious intent.
- Examine payload content and execution context before escalation.
- Distinguish repeated telemetry records from unique events.
- In a production investigation, corroborate findings with additional process, identity, network and endpoint evidence before closing an alert.

## Evidence limitations

This report and the accompanying queries and script were reconstructed from retained lab screenshots. Raw event exports, full parent-process and user values, original Sysmon configuration and ingestion settings are not included. The underlying cause of repeated records was not established by the retained evidence. No actual malware or production incident is claimed. The reconstructed files have not been rerun as part of this documentation exercise.
