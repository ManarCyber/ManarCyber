# Training Incident Report

- **Case:** SIM-001
- **Environment:** Fictional lab VM
- **Status:** Simulated; needs analyst validation in a real environment
- **Initial priority:** High (training rule)
- **Host:** lab-vm
- **Evidence:** AUTH-001, FIM-001

## Timeline (synthetic UTC)

| Time | Evidence | Event |
|---|---|---|
| 12:00 | AUTH-001 | Authentication alert |
| 12:04 | FIM-001 | File integrity alert |

Both alerts reference the same invented host within four minutes. A correlated alert warrants review but does not prove compromise.

## Investigation questions

- Were the authentication failures associated with authorized maintenance?
- Which file changed, and was the change expected?
- Can authorized host and identity records associate the two events?

## Response recommendation

Preserve relevant authorized evidence and document the findings. Escalate for review. In a real incident, apply containment only through an approved incident-response process. No actual endpoint or account was accessed or modified in this exercise.
