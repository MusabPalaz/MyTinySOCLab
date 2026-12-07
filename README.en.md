# MyTinySOCLab

[Türkçe](README.md) | **English**

**A small SOC lab built with open source tools**

This repo is the story of a security monitoring lab that I built from scratch
on a single computer, and that works end to end. I wanted to learn what goes on
behind a Security Operations Center (SOC) by building one with my own hands.
Where do logs come from? How are they normalized into one format? How is an
attack caught, and how does the alert reach the right person?

Every infrastructure tool I used is open source. I never needed a commercial
license.

![SOC Overview dashboard](docs/img/soc-overview.png)

> The dashboards, code comments and detailed guides in this repo are in
> Turkish, so you will see some Turkish labels in the screenshots.

## What is in this lab?

| | |
|---|---|
| Search and storage | Elasticsearch 8.17 and Kibana |
| Log pipeline | Apache Kafka, Logstash, Fluent Bit |
| Log sources | 9 separate sources, each in its own index |
| Detection | 25 detection rules, 42 MITRE ATT&CK techniques, 11 tactics |
| Dashboards | 7 dashboards, 70 panels in total |
| Identity | Single Sign-On (SSO) with Keycloak and 6 RBAC roles |
| WAF | nginx, ModSecurity and the OWASP Core Rule Set |
| Case management | [BlackTicket](https://github.com/MusabPalaz/BlackTicket) (my own product) integration and digest emails |
| Log generation | Synthetic logs and attack scenarios with BlackEngine (my own product) |

I did not stop at installing things, I **measured** at every step. Every number
you see in this document was taken from the running system.

## My own tools in the lab

Two tools that I developed myself sit at the two ends of the lab. One generates
the logs, the other turns alerts into cases.

**[BlackTicket](https://github.com/MusabPalaz/BlackTicket)** is a SOC case
management and IOC correlation platform. Analysts record the incidents they
work on as cases. Every observable they enter (IP, hash, domain, email) is
stored only once, and the moment the same indicator shows up in another case,
the two cases are linked automatically. The design goal is to offer the useful
core of TheHive without the installation and usage overhead. In this lab, every
alert the SIEM produces lands in the BlackTicket Alert Queue, and the analyst
opens the case from there. Analysts sign in to BlackTicket with SSO through
Keycloak. I show how it works with screenshots in
[From alert to case](#from-alert-to-case-investigating-in-blackticket) below.

**BlackEngine** is my log engine that generates realistic synthetic logs and
attack scenarios. The FortiGate, Windows and Sysmon, Linux, DNS and Squid logs
are its output. Every attack scenario comes with a ground truth record that
shows which events belong to the attack. This let me measure what a detection
rule catches and what it misses, instead of guessing.

## The goals I set at the start

Before I started building, I asked myself a few questions and turned each one
into a goal:

1. **Collect logs safely.** No log should be lost, even if a server restarts.
2. **Translate everything into a common language.** Firewall, Windows and DNS
   logs should use the same field names.
3. **Separate the sources.** Every log type should live in its own index, with
   its own retention period.
4. **Make logs meaningful.** I should see which country and which company an IP
   address comes from.
5. **Catch attacks.** I should write detection rules that recognize real attack
   techniques.
6. **See what is going on.** I should build dashboards that an analyst
   understands at first glance.
7. **Get the alert to the right person.** An alert should not be forgotten on a
   screen. A case should be opened and an email should go out.
8. **Decide who sees what.** Not everyone should see everything.
9. **Protect the web application.** I should put a real WAF in front of it and
   measure how well it protects.
10. **Lose nothing.** I should take regular backups and prove that I can
    restore them.

## Architecture

This is the path a log follows from its source to the analyst's screen:

![MyTinySOCLab architecture](docs/img/architecture.en.png)

The source of the diagram is
[docs/architecture.en.drawio](docs/architecture.en.drawio). You can open and
edit it with draw.io.

**Why did I put Kafka in between?** Feeding Logstash directly was also
possible. But whenever Logstash went down for maintenance, incoming logs would
be lost. Kafka is a buffer, it works like a waiting room. Logs wait there for
their turn, and when Logstash comes back it continues where it left off.

## What I did, goal by goal

### 1. Collect logs safely

All logs are written to Kafka first. Logstash reads them from there and
processes them. Logstash has two safeguards of its own: a persisted queue
written to disk, and a dead letter queue (DLQ) for logs that cannot be
processed. Even a broken log is not lost and can be examined later.

### 2. Translate everything into a common language

What FortiGate calls "srcip" has a different name in Windows and yet another in
the DNS server. I normalized all of them to the Elastic Common Schema (ECS).
You no longer need to know the format of the source to search for an IP
address: `source.ip` means the same thing everywhere.

### 3. Separate the sources

Splunk users are used to writing `index="fortigate"`. I set up the same
structure. At first all logs lived in one place, then I moved every source to
its own data stream.

![Data streams separated by source](docs/img/data-streams.png)

Adding a new log source starts with writing one line in a single file:
`elasticsearch/config/sources.conf`. A script generates everything else from
that file (index template, ILM policy, permissions). I also left an alias that
covers all of them, so that old queries keep working.

**Retention by source.** Not every log is equally sensitive. I set different
retention periods with data protection law in mind (KVKK, the Turkish
counterpart of GDPR):

| Retention | Source | Why? |
|---|---|---|
| 30 days | Squid, DNS | Browsing history, the most sensitive personal data |
| 90 days | FortiGate, WAF, platform | Security events |
| 180 days | Windows, Linux, Keycloak | Traces needed for forensic investigation |

### 4. Make logs meaningful

An IP address does not say much on its own. Before it is stored in
Elasticsearch, every log is enriched with the following:

* **GeoIP:** Which country and which city does the address come from?
* **ASN:** Which company owns the address? Traffic from a hosting company is
  judged differently from traffic from a residential connection.
* **Network direction:** Is the traffic inbound or outbound?

### 5. Catch attacks

I wrote 25 detection rules. Together they cover 42 techniques and 11 tactics of
the MITRE ATT&CK framework. A few examples:

* LSASS Memory Dump (Credential Access)
* Ransomware: Shadow Copy Deletion
* Brute Force and Password Spraying
* Data Exfiltration with DNS Tunneling
* Multi-Vector Web Attack (several attack types from a single source)

![Detection rules](docs/img/detection-rules.png)

A rule is more than just a query. Each one contains a small triage guide for
the analyst who receives the alert. Which queries should they run? Which
situations can be a false positive? If the alert is a true positive, what is
the next step? The first person who sees the alert can move forward without
asking anyone.

![Alerts screen](docs/img/alerts.png)

I set the rule thresholds by measuring, not by guessing. If you write "5 per
minute" without seeing what normal traffic produces, the rule drowns in noise.
The ground truth records of BlackEngine helped me a lot here. When a rule
fired, I could see whether it had caught the attack or just normal traffic.

### 6. See what is going on

**Search.** Everything starts with search. I use two languages in Kibana. KQL
is ideal for filtering documents and examining them one by one:

![Searching for failed logins with KQL](docs/img/search-kql.png)

ES|QL works as a piped query language. You can filter, group and count, and get
a table in one go. The query below groups failed logins by source IP and shows
how many different accounts each address has tried. The detection rule that
catches password spraying uses exactly the same logic:

```
FROM logs-*
| WHERE event.category == "authentication" AND event.outcome == "failure"
| STATS attempts = COUNT(*), accounts = COUNT_DISTINCT(user.name) BY source.ip
| SORT attempts DESC
```

In the screenshot, `deneme` means attempts and `hesap` means accounts:

![Grouped search with ES|QL](docs/img/search-esql.png)

I collected the queries I use often in
[docs/ESQL-CheatSheet.md](docs/ESQL-CheatSheet.md) (in Turkish).

**Dashboards.** I built seven dashboards with 70 panels in total. All of them
are written in ES|QL and generated from code. A script runs the query of every
panel against Elasticsearch to validate it, so a broken panel query does not go
unnoticed.

| Dashboard | What does it tell? |
|---|---|
| SOC Overview | Alerts, severity distribution, hosts with the most alerts |
| Network Traffic | Blocked traffic, port scan candidates, top talkers |
| Authentication | Failed logins, password spraying candidates |
| SIEM Performance (EPS) | How many events per second, are the feeds alive? |
| Network Flow | Traffic volume, protocols, IP pairs talking to each other |
| Ingest Health | When did each source last send a log? |
| WAF | Blocked attacks and rule tuning |

![Authentication dashboard](docs/img/authentication.png)

![Network Traffic dashboard](docs/img/network.png)

**Why does EPS matter?** Events per second is the pulse of a SIEM. License
sizing is based on it, and when one of the feeds stops, this is where you
notice it first.

![EPS dashboard](docs/img/eps.png)

![Network Flow dashboard](docs/img/flow.png)

### 7. Get the alert to the right person

An alert that stays on a screen is useless. I set up two paths:

* **BlackTicket:** Every alert lands in the BlackTicket Alert Queue
  automatically. MITRE tags and the related IP, host and user information are
  carried along. Even if the same alert arrives twice, it does not enter the
  queue a second time (deduplication).
* **Email:** Alerts with high and critical severity go out in a digest email.

I made two decisions about email. First, only alerts with high severity or
above are emailed. Sending an email for everything leads to alert fatigue, and
in the end nobody reads them. Second, if 99 alerts arrive at once, a single
digest grouped by rule goes out instead of 99 separate emails.

![Digest alert email](docs/img/mailhog-digest.png)

I did not use a real mailbox in the lab. A tool called MailHog catches every
email and shows it in the browser, so no email ever leaves the machine.

**A note on licensing.** The built-in email and webhook connectors of Kibana
require a paid license. But the alert data is also accessible with the free
license, so I read the alerts and send them myself. The result is the same, the
work is just done by a small Python script instead of Kibana.

#### From alert to case: investigating in BlackTicket

Every alert that Elastic produces lands on the Alert Queue screen of
BlackTicket. For each alert, the analyst picks one of three options: open a new
case (Open case), add the alert to an existing case (Merge), or dismiss it
(Ignore).

![BlackTicket Alert Queue](docs/img/blackticket-alerts.png)

These are cases opened from Elastic alerts. Each one carries the name of the
detection rule that produced it:

![Cases opened from Elastic alerts](docs/img/blackticket-cases.png)

Let me show how a case is investigated step by step, using the Password
Spraying case.

**Overview.** When the case is opened, the summary of the alert comes along
automatically: the source IP that exceeded the threshold, the number of events,
the risk score and a link to the alert in Kibana. The MITRE mapping (T1110
Brute Force and T1110.003 Password Spraying) is carried over from Elastic too.

![Case overview](docs/img/blackticket-case-overview.png)

**Tasks.** The IR playbook that matches the case is added as tasks. Each task
asks the analyst a question. Which logs were reviewed? Is the alert a true
positive or a false positive? Which other hosts or accounts are affected? The
answers stay under the task, together with who wrote them and when.

![Playbook tasks](docs/img/blackticket-case-tasks.png)

**Observables.** The IP addresses and usernames in the case are kept as
observables. You can see right away that `185.220.101.4` appeared in 4
different cases, and BlackTicket links those cases automatically. You can also
paste a mail header or a SIEM row. Indicators are extracted automatically, even
if they are written defanged.

![Observables](docs/img/blackticket-case-observables.png)

**Attack Map.** This case and its linked cases appear together on the MITRE
ATT&CK kill chain. You can see on one screen how far the attack has progressed
and which techniques may come next.

![Attack Map](docs/img/blackticket-attack-map.png)

**Timeline.** Everything done on the case is recorded in order: opening the
case, adding tasks, assignment, linked cases and the answers given.

![Timeline](docs/img/blackticket-timeline.png)

**Writing a case.** A case does not have to start from an alert, an analyst can
also record an incident by hand. I filled in the form below with example data:
a multi-vector scan caught by the WAF. As soon as an IP is typed into the
description, Case Radar on the right kicks in. It reports that this address was
already seen in the Password Spraying case and flags a "possible duplicate"
before the case is even opened. The analyst is warned before opening a second
case for the same incident.

![New case form and Case Radar](docs/img/blackticket-new-case.png)

### 8. Decide who sees what

**Single Sign-On.** I set up Keycloak as the Identity Provider (IdP). Users
sign in to BlackTicket through Keycloak. The login and admin events of Keycloak
also flow into the SIEM, so it is possible to track who signed in and when.

![Keycloak login screen](docs/img/keycloak-sso.png)

**RBAC.** I defined six roles that mirror the separation of duties in a real
SOC:

| Role | Who is it for? |
|---|---|
| `soc_l1` | Tier 1 analyst who receives the alert first |
| `soc_l2` | Tier 2 analyst who does the deep dive |
| `soc_l3` | Threat hunter and detection engineer |
| `siem_admin` | Platform admin |
| `soc_manager` | SOC manager, reports and dashboards |
| `kvkk_denetim` | Auditor, only retention and access logs |

![RBAC roles](docs/img/roles.png)

What each role can see, and why, is documented in `siem-lab/rbac/ROLLER.md` (in
Turkish). An automated test checks that the roles really work as intended. It
creates a temporary API key for each role and tries allowed and forbidden
operations one by one.

### 9. Protect the web application

I placed a real WAF in front of a web application: nginx, ModSecurity 3 and the
OWASP Core Rule Set. The WAF stands in front as a reverse proxy. The
application is closed to the outside, and the WAF is the only way in.

```mermaid
flowchart LR
    C["Request"] --> W{"ModSecurity<br/>anomaly score"}
    W -->|"score below 5"| B["Web application"]
    W -->|"score 5 or above"| X["403, request blocked"]
    W -.->|"audit log"| F["Sent to the SIEM"]
```

The WAF does not judge a request by a single rule, it uses anomaly scoring.
Every suspicious sign adds to the score, and the request is blocked when the
total reaches the threshold. This way a single odd character does not block a
legitimate user.

![WAF dashboard](docs/img/waf.png)

**How well does it protect?** I measured it instead of guessing. I sent 873
real web attack payloads to the WAF and broke down the result by category:

| Attack type | Block rate |
|---|---|
| XSS, SQL Injection, LFI, XXE | 99% to 100% |
| Command Injection | 84% |
| SSRF, HTTP Header Injection | 50% to 55% |
| NoSQL Injection | 23% |
| **Overall** | **82%** |

This table shows me where WAF tuning should focus. The tuning lives in the
exclusion file that OWASP CRS reserves for this purpose. The rule files are not
touched, so no setting is lost when CRS is updated.

There is also a rule on the detection side. If a single source tries three or
more different attack types in a short time, it is treated as a scanner and an
alert is raised.

### 10. Lose nothing

I planned the backups in three tiers. This is the Elasticsearch counterpart of
the classic GFS (Grandfather, Father, Son) scheme:

| Tier | When? | Retention |
|---|---|---|
| Daily | Every night at 01:30 | 7 days |
| Weekly | Sunday at 02:30 | 35 days |
| Monthly | 1st of the month at 03:30 | 365 days |

I learned a nice detail here. Elasticsearch does not have separate "full
backup" and "incremental backup" types. Every snapshot is already incremental
and writes only new data. The only difference between the tiers is how long
each recovery point lives.

**A backup must not break retention.** Squid and DNS logs are kept for 30 days.
If a snapshot that lives for a year carried them, browsing history that should
be deleted on day 30 would live on in the snapshot for up to another year. That
is why the long tiers leave these sources out.

**Restore drill.** Saying "I take backups" proves nothing. A script restores an
index from the snapshot under a different name and compares the document
counts. This is its output, translated:

```
source        : .ds-logs-squid-default-2026.09.07-000001
live          : 2840 documents
restored      : 2840 documents
duration      : 0.2 seconds
RESULT: SUCCESS
```

## Everything is kept as code

I tried not to leave any setting that was made by hand and could not be brought
back if lost (Infrastructure as Code). The definitions live in files and can be
loaded again with scripts:

| What? | Where? |
|---|---|
| Log source list and retention | `siem-lab/elasticsearch/config/sources.conf` |
| Detection rules | `siem-lab/detection/` |
| Dashboards | Generated by `siem-lab/scripts/build-dashboards.py` |
| RBAC roles | `siem-lab/rbac/roles/` |
| Snapshot policies | `siem-lab/elasticsearch/config/slm/` |
| WAF tuning | `siem-lab/waf/tuning.conf` |
| All services | `siem-lab/docker-compose.yml` |

## What I learned along the way

These are situations I really ran into during the build and solved by
measuring. What they have in common is that they fail silently, without an
error.

* **An unauthorized query does not fail, it returns nothing.** When a user
  without permission runs a wildcard query, they get zero results instead of
  "access denied". So "no data" and "no permission" look the same. That is why
  I wrote my RBAC tests with exact index names.
* **The measuring tool can be wrong too.** In my WAF test some requests were
  never sent, but the report counted them as "missed by the WAF". Once I
  counted unsent requests separately, the result changed.
* **A check that is always red hides the real problem.** At first the restore
  drill picked a write index that was still receiving data. Because of the logs
  that arrived after the snapshot, it reported a mismatch every time. Now it
  picks an index that has already rolled over, and the comparison is exact.
* **The retention clock starts at rollover, not at the age of the log.** If you
  want 30 days of retention, writing 30 days in the ILM policy is not enough.
* **Some settings are silently ignored.** When I sent `enabled: false` to a
  snapshot policy, Elasticsearch did not return an error, but it did not save
  the flag either. So I disable a policy by not registering it at all.
* **Scheduled tasks can stop silently.** When the computer went to sleep, some
  tasks became disabled and no error showed up anywhere. I added a status
  command that shows when a feed last ran.

## Quick start

On a Windows machine with Docker Desktop installed:

```bash
cd siem-lab
cp .env.example .env          # fill in the CHANGEME values
docker compose up -d          # starts all services
python scripts/split-indices.py --setup    # indices, retention and permissions
python scripts/import-roles.py             # 6 RBAC roles
powershell -File scripts/import-rules.ps1  # 25 detection rules
python scripts/build-dashboards.py --load  # loads the dashboards into Kibana
python scripts/waf-attack.py --demo        # sends sample requests to the WAF
python scripts/waf-feed.py                 # sends WAF audit logs to the SIEM
```

Then open these in your browser:

| Address | What is there? |
|---|---|
| http://localhost:5601 | Kibana |
| http://localhost:8025 | MailHog, the alert emails that were sent |
| http://localhost:8080 | Keycloak |
| http://localhost:8090 | Sample web application behind the WAF |

All the details of the setup are in `siem-lab/README.md` (in Turkish).

## Directory structure

```
siem-lab/
├── docker-compose.yml        all services
├── .env.example              config template
├── README.md                 detailed setup and operations guide (Turkish)
├── KURALLAR.md               detection rule catalog (Turkish)
├── elasticsearch/config/     templates, enrichment, snapshot policies
├── logstash/                 ECS normalization pipeline
├── fluent-bit/               endpoint agent example
├── detection/                25 detection rules
├── dashboards/               7 dashboards
├── rbac/                     RBAC roles and their explanations
├── waf/                      WAF tuning and attack payloads
├── scripts/                  feeds, alert forwarding, backup
└── tools/                    data preparation helpers
docs/
├── architecture.en.drawio    source of the architecture diagram
├── architecture.drawio       Turkish version of the diagram
├── ESQL-CheatSheet.md        ES|QL cheat sheet (Turkish)
├── Elastic_ESQL_SOC_Rehberi.md   ES|QL guide for SOC analysts (Turkish)
└── img/                      screenshots on this page
```

## Credits and resources

* I compiled most of the attack payloads used in the WAF tests from the
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
  project (MIT license).
* [OWASP Core Rule Set](https://coreruleset.org/) and
  [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity)
* [Elastic Stack](https://www.elastic.co/), [Apache Kafka](https://kafka.apache.org/),
  [Keycloak](https://www.keycloak.org/), [MailHog](https://github.com/mailhog/MailHog)
* [MITRE ATT&CK](https://attack.mitre.org/)

## License

Released under the MIT license. See [LICENSE](LICENSE) for details.

I built this lab to learn. The logs in it are synthetic, and the addresses and
users are made up.
