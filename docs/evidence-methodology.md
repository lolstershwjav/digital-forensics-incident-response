# Evidence handling and response methodology

Inspired by [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) and [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final). This is an educational demonstration, not legal or law-enforcement forensic procedure.

1. Collect authorized evidence and document acquisition source, actor, UTC time, scope and storage location.
2. Establish SHA-256 and size at acquisition. Preserve originals, use working copies, and store the acquisition manifest securely. A mutable manifest alone does not prove authentic custody.
3. Verify hashes before parsing. Reject missing, modified, duplicate or path-escaping evidence. Parse JSONL and email as inert text without visiting links.
4. Normalize explicit offsets to UTC, sort stable evidence references and distinguish observations from hypotheses. Clock drift and source timestamp reliability need separate validation.
5. Identify scope and indicator candidates. An IP or domain alone is not evidence of compromise.
6. Recommend approved response and recovery; verify actual outcomes and record lessons learned.

## Custody record template
| Evidence ID | Collected by | UTC acquisition | Source | SHA-256 | Storage/transfer | Receiver | Verification |
|---|---|---|---|---|---|---|---|
| | | | | | | | |

The manifests in this project contain fictional collection context, hashes and sizes. They are not independent signed chain-of-custody records.

## Integration follow-up
Use sanitized JSONL exports or converted event data from Wazuh, Sysmon and Windows logs. In a real authorized investigation, Wireshark can be used to collect and inspect permitted packet captures, and Autopsy/Volatility can be evaluated against suitable disk/memory images. Those tools, chain-of-custody operations, PCAP payload analysis and disk/memory acquisition were not executed here. Log exports may contain private data; keep raw files in ignored local directories and obtain approval before sharing.
