# Incident investigation casebook

Each investigation uses fictional artifacts. Report references: E01 is the first collected JSONL, E02 the follow-up JSONL, E03 the email when available. Line positions refer to original artifacts, not sorted output. Recommendations are not actions performed on live systems.

## IR-001 — Suspected compromised account
**Disposition:** suspicious; compromise not confirmed. **Potential severity:** high. Alex on win-01 experienced failures and successful authentication from the same IP; E01:3 and E01:2 record the sequence. E02:1 records an unrecognized source, but MFA status is unknown (E02:3). Scope currently one host/account; related accounts must be checked. Request authentication-provider verification, review sessions, preserve nearby endpoint data, and restrict access only through approved identity workflows. Recovery: confirm legitimate access and monitor anomalous sessions. Detection improvement: join repeated failures with successful authentication and authentication context.

## IR-002 — Suspicious PowerShell
**Disposition:** suspicious process behavior; execution intent unconfirmed. **Potential severity:** high. The Office child observation (E01:3) and network connection (E01:1) warrant investigation. Script content is unavailable (E01:2); no approved change was found in the scenario (E02:2). Scope is win-02 and casey. Preserve process lineage, script records and file hashes; review destination ownership and isolate if the incident owner confirms risk. Recovery: verify software integrity and activity baseline. Improve Office-child and script-logging coverage.

## IR-003 — Unapproved privilege change
**Disposition:** unauthorized change suspected. **Potential severity:** high. E01:2 records sudo group addition and E01:1 records a group-file change; E02:3 observes privileged use. E02:2 says authorization is missing. E02:1 is a fictional membership-removal record, not an independently verified recovery. Scope linux-01 and jordan. Obtain account ownership and approved-change evidence; verify current membership and review privileged actions before closing. Improve privilege change and file integrity correlation.

## IR-004 — Suspected unauthorized transfer
**Disposition:** suspected transfer; contents and authorization unknown. **Potential severity:** high. E01:3 records a fictional report read; E02:3 records 125000 outbound bytes with no payload. E02:2 notes unknown destination ownership. Scope linux-02 and riley. No conclusion about exfiltrated contents is supported by byte counts alone. Request authorized endpoint/DLP and network records, preserve available flow logs, and verify destination identity and business purpose. Improve correlation of file access and approved transfer destinations.

## IR-005 — Suspicious email
**Disposition:** suspicious message; no verified credential submission. **Potential severity:** medium. E03 holds an inert training message from an invalid domain with a fictional URL. E01:2 records employee reporting; E02:1 states submission is unverified. Sender identity and domain reputation are not established by the header alone. Scope one recipient in the dataset; request mail trace and authorized user follow-up, review similar messages, and quarantine only as authorized. Improve mail reporting and identity event correlation.

## Executive summary
Five fictional cases were reconstructed from 11 hash-verified evidence files and 31 normalized events. Each investigation differentiates observation, hypothesis, scope, evidence gaps, and recommended next steps. No actual compromise, endpoint isolation, credential reset, packet examination, or recovered production incident is claimed.
