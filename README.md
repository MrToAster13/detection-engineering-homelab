# Detection Engineering Homelab

Documentation of a self-hosted **Elastic Stack SOC homelab** and the detection
work I've done in it — authoring SIEM detection rules, analyzing real attack
telemetry, and triaging alerts end to end.

<!-- network-map:start -->
## Network map

Documents a self-hosted Elastic Stack lab. Lab hosts ship logs through Elastic Agent to Elasticsearch, where threshold rules run and raise alerts in Kibana Security. A GitHub Actions workflow checks the repo's Python and rule files.

```mermaid
flowchart LR
  subgraph h_lab["Self-hosted Elastic Stack lab"]
    n_targets["Linux and Windows lab hosts that log failed logins"]
    n_agent["Elastic Agent, Fleet-managed, on each lab host"]
    n_es[("Elasticsearch index of security events")]
    n_rules[/"Threshold detection rules, RDP rule runs every minute"/]
    n_kibana["Kibana Security alerts"]
  end
  subgraph h_github["GitHub Actions runner"]
    n_ci[/"Tests workflow: Python syntax and rule file checks"/]
  end
  n_attackers(["Internet sources of brute-force attempts"])
  n_attackers -->|"brute force"| n_targets
  n_targets -->|"logs"| n_agent
  n_agent -->|"writes"| n_es
  n_rules -->|"reads"| n_es
  n_kibana -->|"reads"| n_es
  classDef process fill:#e8f1ff,stroke:#3567b5,color:#10233f
  classDef job fill:#fff4dd,stroke:#b07a12,color:#3a2700
  classDef client fill:#eefbea,stroke:#3b8a2e,color:#12300c
  classDef store fill:#f3ecff,stroke:#6a46b0,color:#24133f
  classDef external fill:#f4f4f4,stroke:#777,color:#222,stroke-dasharray: 4 3
  class n_targets,n_agent,n_kibana process
  class n_rules,n_ci job
  class n_es store
  class n_attackers external
```

Boxes are lab processes, slanted boxes are scheduled or CI jobs, double boxes are clients, cylinders are data stores, and dashed rounded boxes are outside services. Each outer box is a host boundary. The map was drawn from the files in this repo at commit `8897e1d`.
<!-- network-map:end -->

This is not a tutorial collection. The lab hosts were genuinely exposed to the
public internet and genuinely attacked; every number in these writeups comes from
real captured data, not simulation.

> **Scope & honesty.** The lab was built following the MyDFIR SOC challenge as a
> learning scaffold. The detection rules, log analysis, and triage conclusions
> are my own work against my own captured data. Each project states its own
> limitations.

## Lab architecture

```mermaid
flowchart LR
    subgraph Internet
        BOT["Botnet sources"]
    end
    subgraph Targets["Exposed hosts"]
        LIN["Linux-Ubuntu24-ssh<br/>(SSH)"]
        WIN["Win10-2022-SOC<br/>(RDP)"]
    end
    subgraph SOC["SOC stack"]
        AGENT["Elastic Agent<br/>(Fleet-managed)"]
        ES["Elasticsearch"]
        KB["Kibana / Security"]
        RULES["Threshold detection rules"]
    end

    BOT -->|brute force| LIN
    BOT -->|brute force| WIN
    LIN --> AGENT
    WIN --> AGENT
    AGENT --> ES --> RULES
    KB --- ES
```

Linux and Windows targets ship telemetry to a self-hosted Elastic Stack via
Fleet-managed Elastic Agent; threshold rules run against the indexed events and
raise alerts in Kibana Security.

## Projects

| Project | What it shows | Status |
|---|---|---|
| [**ssh-bruteforce-detection**](ssh-bruteforce-detection/) | Threshold rule for SSH brute-force against `root`; analysis of 47,212 failed attempts from 82 IPs; triage of the one successful login in the capture (judged benign admin; its source IP is redacted). | ✅ Complete |
| [**rdp-bruteforce-detection**](rdp-bruteforce-detection/) | Threshold rule for RDP brute-force against `Administrator`; analysis of 4,558 failed attempts from 176 IPs; a real case-sensitivity gap found in the rule. | 🚧 Draft (data real, prose pending) |

Each project folder is self-contained:

```
detection/   exported Elastic rule (.ndjson) + plain-English breakdown
evidence/    real captured logs/exports, an analysis summary, and IOC list
scripts/     a small parser that regenerates the summary from the raw data
```

## Skills demonstrated

Elastic Stack · Elastic Security / SIEM · detection engineering · threshold rules ·
KQL · Elastic Agent / Fleet · log analysis · alert triage (true/false positive) ·
IOC extraction · Linux & Windows host telemetry.

## A note on redaction

Attacking source IPs are retained as indicators of compromise. The administrator's
own source IP is redacted, and the SOC server's management URL is redacted to
`<SOC-IP>` in the exported rules. Nothing here exposes live management infrastructure.
