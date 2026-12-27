[Português](README.md) · **English** · [🇪🇸 Español](README.es.md)

# SOC-Style Log Analysis

Defensive investigation of authentication logs, simulating the routine of a SOC L1 analyst: triage, event correlation, timeline, indicators of compromise, and containment recommendations.

## Reports

| # | Case | Summary |
|---|---|---|
| 01 | [SSH brute force with compromise](reports/01-ssh-brute-force-investigation.md) | 214 attempts from an external IP, `deploy` account compromised, `/etc/shadow` read, and payload download |

## Data

The analyzed log (`dados/auth.log`, 377 lines) is a synthetic scenario created for study, with realistic patterns of legitimate traffic and attack traffic.

## Techniques used

- Counting and grouping events with `grep`, `sort`, and `uniq`
- Failure → success correlation to confirm compromise
- Reading `sudo` events to map post-exploitation
- A legitimate-traffic baseline to separate noise from attack
