# SOC Investigation: SSH Brute Force & Post-Compromise Surveillance Detection
### Splunk BOTS v3 Dataset | Pranav Dagay

---

## Overview

| Field | Details |
|---|---|
| **Dataset** | Splunk Boss of the SOC (BOTS) v3 |
| **Analyst** | Pranav Dagay |
| **Investigation Type** | Threat Detection & Incident Analysis |
| **Tools Used** | Splunk Enterprise, SPL |
| **Sourcetypes** | `stream:dns`, `linux_secure`, `bash_history` |
| **Target Host** | `172.16.0.178` / `gacrux.i-0920036c8ca91e501` |
| **Incident Date** | 2018-08-20 |
| **Severity** | High |
| **Disposition** | Confirmed Breach — Escalate Immediately |

---

During routine monitoring of DNS traffic in the BOTS v3 environment, multiple AWS instance hostnames for `gacrux` and `mars` servers were observed returning NXDomain responses across several internal machines. Further investigation identified `172.16.0.178` as the gacrux server itself — a Linux-based AWS EC2 instance running Apache and MySQL, also identified as the vBulletin forum server targeted in a prior investigation. Analysis of `linux_secure` and `bash_history` logs revealed a coordinated SSH brute force attack from multiple external IPs, a successful login as `ec2-user`, and post-compromise surveillance commands checking whether Splunk monitoring was active.

---

## Investigation Steps

**Step 1 — Identify top DNS source IPs and extract domain names**
```spl
index=botsv3 earliest=0 sourcetype=stream:dns
| stats count by src_ip
| sort -count
| head 10
```
```spl
index=botsv3 earliest=0 sourcetype=stream:dns
| mvexpand query{}
| rename query{} as domain
| stats count by domain, reply_code
| sort -count
| head 20
```
All top DNS talkers were internal RFC1918 addresses — expected behaviour. Domain extraction revealed `gacrux.i-XXXXXXXX` and `mars.i-XXXXXXXX` hostnames repeatedly returning NXDomain responses — unusual for legitimate traffic and indicative of machines attempting to reach AWS infrastructure that no longer exists.

---

**Step 2 — Identify which internal machines are querying gacrux domains**
```spl
index=botsv3 earliest=0 sourcetype=stream:dns
| mvexpand query{}
| rename query{} as domain
| search domain="*gacrux*"
| stats count by src_ip, domain
| sort -count
```
Four internal machines were found querying gacrux domains: `172.16.0.178`, `172.16.0.145`, `172.16.0.127`, and `172.16.0.13`. Crucially, `172.16.0.178` itself resolved to hostname `gacrux.i-0920036c8ca91e501` — meaning the gacrux server was the machine being queried, and other internal hosts were attempting to reach different gacrux instances that did not exist.

---

**Step 3 — Profile the gacrux host across all sourcetypes**
```spl
index=botsv3 earliest=0 host=gacrux.i-0920036c8ca91e501
| stats count by sourcetype
| sort -count
```
The gacrux host had 34 sourcetypes and 175,345 events. Key sourcetypes identified: `stream:mysql` (28,057 events), `stream:http` (5,353), `access_combined` (2,772 Apache logs), `linux_secure` (67 authentication events), `apache_error` (37), and critically — `bash_history` (2 events). This confirmed the host was a Linux-based AWS EC2 instance running an Apache web server and MySQL database.

---

**Step 4 — Review bash_history for post-compromise activity**
```spl
index=botsv3 earliest=0 host=gacrux.i-0920036c8ca91e501 sourcetype=bash_history
| table _time, _raw
```
Two commands were executed on the server at `2018-08-20 16:02:59`:
- `ps -ef | grep spl` — listing all processes and filtering for Splunk
- `ps -ef | grep stre` — listing all processes and filtering for Splunk Stream

This is **surveillance detection behaviour** — an attacker checking whether monitoring tools were active before taking further action on the compromised host.

---

**Step 5 — Review linux_secure logs for authentication activity**
```spl
index=botsv3 earliest=0 host=gacrux.i-0920036c8ca91e501 sourcetype=linux_secure
| table _time, _raw
```
67 authentication events revealed two critical findings:

**SSH Brute Force:** Multiple external IPs (`5.101.40.81`, `113.162.80.84`, `119.249.54.217`, `122.226.181.165`, `122.226.181.166`, `122.226.181.167`) attempted SSH logins using invalid usernames including `default`, `cron`, `camera`, and `admin` — all returning `[preauth]` failures. The volume and variety of source IPs confirms a **coordinated SSH brute force attack**.

**Successful Login:** At `16:02:59`, a successful SSH session was recorded and closed for user `ec2-user` — the default administrative account on AWS EC2 instances. This timestamp matches exactly with the bash_history commands, confirming the attacker successfully authenticated and immediately ran surveillance detection commands.

---

## Pivot Points

The investigation began as a DNS anomaly — NXDomain responses for AWS-style hostnames. The pivot occurred when `172.16.0.178` was identified as the gacrux server itself, shifting the investigation from DNS analysis to full endpoint review. A second pivot occurred when `bash_history` revealed only 2 events — a small number that warranted immediate inspection, leading to the discovery of post-compromise surveillance commands and the confirmed breach.

---

## IOC Summary

| Indicator | Type | Context |
|---|---|---|
| `5.101.40.81` | IP Address | SSH brute force source |
| `113.162.80.84` | IP Address | SSH brute force source |
| `119.249.54.217` | IP Address | SSH brute force source |
| `122.226.181.164/165/166/167` | IP Range | SSH brute force sources |
| `172.16.0.178` | IP Address | Victim — compromised gacrux server |
| `ec2-user` | Username | Successfully compromised account |
| `ps -ef \| grep spl` | Command | Post-compromise surveillance detection |
| `ps -ef \| grep stre` | Command | Post-compromise surveillance detection |

---

## Conclusion & Disposition

**Verdict: CONFIRMED BREACH — Escalate Immediately**

A coordinated SSH brute force attack against the gacrux server (`172.16.0.178`) resulted in a successful login as `ec2-user` at `16:02:59`. Following the successful login, the attacker executed surveillance detection commands to determine whether Splunk monitoring was active — a clear indicator of deliberate, post-compromise activity.

This server is also the vBulletin forum target from a prior investigation involving web reconnaissance and username enumeration, suggesting it may be part of a broader, coordinated attack campaign against the frothly.com environment.

**Recommended Actions:**
1. Isolate `172.16.0.178` from the network immediately
2. Revoke and rotate `ec2-user` credentials
3. Review MySQL database logs for unauthorised queries
4. Check Apache access logs for follow-on web exploitation
5. Correlate with prior vBulletin investigation IOCs
6. Preserve all logs for forensic review

---

## Analyst Notes

DNS NXDomain responses for AWS-style hostnames appeared benign initially — similar patterns can result from legitimate AWS auto-scaling where instances are terminated. The key differentiator was the volume and consistency of failed lookups combined with the presence of `bash_history` data, which is rare and always worth examining. In future investigations, `bash_history` should be checked early when investigating Linux hosts — even two events can contain critical evidence. Cross-referencing findings with prior investigations also proved valuable, as the target server appeared in an earlier case, suggesting a coordinated attack campaign.

---

## Key SPL Techniques Demonstrated

| Technique | Purpose |
|---|---|
| `mvexpand query{}` | Extract multi-value DNS fields |
| `search domain="*gacrux*"` | Wildcard field filtering |
| `stats count by sourcetype` | Host profiling across data sources |
| `table _time, _raw` | Read raw event content |
| Cross-sourcetype investigation | DNS → endpoint → auth log correlation |

---

## Relationship to Prior Investigations

This investigation is directly linked to the [BOTS v3 Web Recon Investigation](https://github.com/pranav-dagay/bots-v3-web-recon-investigation) — `172.16.0.178` was the vBulletin forum server targeted in that case. The username enumeration attack documented there may represent an earlier stage of the same attack campaign that ultimately resulted in this confirmed server compromise.

---

## Tools & Environment

- **Splunk Enterprise 10.2.1** (local install)
- **Dataset:** Splunk BOTS v3 (~2.08M events, 107 sourcetypes)
- **Primary Sourcetypes:** `stream:dns`, `linux_secure`, `bash_history`
- **Investigation Duration:** ~75 minutes

---

*Part of my SOC portfolio — [github.com/pranav-dagay](https://github.com/pranav-dagay)*
