# SOC Home Lab — Offline Simulation

A self-contained SOC triage exercise using synthetic security events. This is a guided, AI-assisted educational simulation, **not a deployed Wazuh/SIEM environment**.

## Lab architecture

Synthetic authentication alert + synthetic file integrity alert
→ JSON Lines event ingestion → host/time correlation → incident report → analyst triage.

## Run the lab

Python 3.12; standard library only. No servers, virtual machines, subscriptions, or paid APIs are needed for this stage.

    python3 soc_lab.py sample_events.jsonl

The included sample has three events. It produces one correlated, high-priority training incident for host `lab-vm`, linking `AUTH-001` and `FIM-001` within ten minutes. See `sample_report.json` for the actual example output.

## Analyst exercise

1. Review the source event records and confirm their timestamps and host identifiers.
2. Examine the referenced evidence IDs and explain why the rule grouped them.
3. Record the initial priority and consider benign alternatives such as authorized changes.
4. Document what additional authorized evidence would validate or dismiss the incident.
5. Escalate to the appropriate security team for review; do not automatically isolate or modify systems.

See `incident-analysis.md` for a completed example using the fictional dataset.

## Tests

    python3 -m unittest -v

8 tests passed: matching host and window, reverse event order, different hosts, expiry, routine events, duplicates, malformed records and invalid window settings.

## Future extension: real local lab

A future hands-on extension could use an isolated Linux virtual machine and the open-source self-hosted Wazuh components. Install them only on hardware you own or are authorized to administer, follow the official installation instructions, and collect harmless lab telemetry. Compare real alert outputs with this simulation. No VM or Wazuh instance was deployed or tested as part of this project.

## Limitations

The correlation rule is intentionally simple and does not establish compromise. The simulated events are not raw telemetry, the report is not a real incident, and the lab does not perform automated response.

## Skills demonstrated

SOC workflow, event correlation, triage, evidence mapping, incident documentation, and test-driven validation.
