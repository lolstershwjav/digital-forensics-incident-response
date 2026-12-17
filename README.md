# Digital Forensics & Incident Response Casebook

**Evidence integrity · Multi-source timeline reconstruction · Incident analysis · Executive reporting**

A reproducible defensive investigation lab for turning incident artifacts into a timestamp-normalized, evidence-linked casebook. Each case preserves SHA-256 manifests, distinguishes observations from hypotheses, and documents evidence gaps and proposed response.

[![Evidence integrity and timeline regression](https://github.com/lolstershwjav/digital-forensics-incident-response/actions/workflows/ci.yml/badge.svg)](https://github.com/lolstershwjav/digital-forensics-incident-response/actions/workflows/ci.yml)

## Verified results

| Cases | SHA-256 verified evidence files | Reconstructed timeline events | Automated tests |
|---:|---:|---:|---:|
| 5 | 11 | 31 | 13 |

All evidence is fictional. These are reproducible analysis outputs, not actual corporate incidents.

## Investigation portfolio

| Case | Investigation | Key analytical skill |
|---|---|---|
| IR-001 | Suspected account compromise | Authentication correlation |
| IR-002 | Suspicious PowerShell | Process lineage and network context |
| IR-003 | Unauthorized privilege change | Identity and integrity evidence |
| IR-004 | Suspected transfer | Flow evidence and scope assessment |
| IR-005 | Suspicious email | Inert email parsing and indicator review |

[Read all five investigation reports](docs/investigations.md) · [Evidence methodology](docs/evidence-methodology.md)

## Workflow

```mermaid
flowchart LR
  A[Authorized fictional artifacts] --> B[SHA-256 and size validation]
  B --> C[Parse endpoint, auth, flow and email evidence]
  C --> D[UTC timeline and evidence references]
  D --> E[Scope and candidate indicators]
  E --> F[Investigation and response recommendations]
```

## Quick start

Python 3.10+ with no additional packages.

```bash
git clone https://github.com/lolstershwjav/digital-forensics-incident-response.git
cd digital-forensics-incident-response
python -m unittest discover -s tests -v
python -m dfir
```

Open `out/dashboard.html`; JSON reports contain case timelines and evidence references. Reproduce the fictional corpus using `python cases/generate.py` only for the provided fixture folder, never real evidence.

## Technical highlights

- SHA-256 and file-size verification before parsing
- Rejects modified evidence, nonexistent files, duplicate references and paths escaping case folders
- Normalizes explicit timezone offsets to UTC and preserves source references
- Parses email as text without executing attachments or following links
- Extracts indicator candidates without labeling them malicious
- Distinguishes evidence-based findings from hypothesis and missing evidence

## Limitations

No live incident, malware, actual evidence acquisition, memory/disk analysis, Wireshark PCAP inspection, Autopsy or Volatility execution occurred. Network data is fictional flow-summary telemetry. The manifest is an integrity reference, not independently authenticated legal chain of custody. The provided documentation explains how authorized lab evidence can be incorporated.

**Portfolio:** Abhijoy Sarkar · Cybersecurity and AI, Purdue University
