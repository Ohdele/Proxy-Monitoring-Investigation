# Proxy Monitoring & Investigation

## Objective
Implement centralized proxy monitoring to control web access and investigate client activity and denied destinations.

## Scope & Assumptions
Implemented in a VirtualBox lab using an Ubuntu Squid proxy, Kali Linux and Windows 10 clients, and an existing local Splunk SIEM instance.

## Skills
- **Proxy Deployment & Access Control:** Installed Squid and configured ACLs to authorize Kali and WS01 while denying other clients.
- **SIEM Integration:** Configured Splunk Universal Forwarder to monitor Squid access logs and forward events to Splunk over TCP 9997.
- **Threat Investigation:** Analysed client IPs, destinations, HTTP methods and response statuses using Splunk searches.
- **Log Analysis:** Used Splunk `rex` to extract timestamps, client IPs, methods, statuses and URLs at search time.
- **Security Monitoring:** Configured User-Agent logging and investigated denied HTTPS CONNECT requests.

## Tools
- **Squid:** Forward proxy enforcement and HTTP/HTTPS access logging.
- **Splunk Universal Forwarder:** Proxy log collection and transport.
- **Splunk Enterprise:** Centralized SIEM indexing and search.
- **Ubuntu Server:** Proxy hosting platform.
- **Kali Linux / Windows 10 (WS01):** Test client endpoints.
- **VirtualBox:** Virtual machine hosting and network isolation.

## Implementation Steps

### 1. Proxy Deployment & Access Control
Deployed Ubuntu Server at `192.168.56.140`, installed Squid, and configured authorized access for Kali (`192.168.56.101`) and WS01 (`192.168.56.102`).

![Proxy Architecture](Screenshots/proxy-architecture.png)

### 2. Client Traffic Validation
Configured both clients to use Squid and verified successful HTTP/HTTPS requests and HTTPS CONNECT tunnels.

![Proxy Traffic Verification](Screenshots/Proxy_Traffic_Verification_Kali_WS01.png)

### 3. Centralized SIEM Logging
Configured Splunk Universal Forwarder to monitor `/var/log/squid/access.log` and forward events to Splunk at `192.168.56.130:9997`, using `index=splunk_soc` and `sourcetype=squid:access`.

### 4. Proxy Traffic Investigation
Used Splunk searches and `rex` extraction to examine client activity, requested destinations, HTTP methods and response statuses.

![Proxy Request Analysis](Screenshots/Proxy_Request_Analysis.png)

![Proxy Destination Analysis](Screenshots/Proxy_Destination_Analysis.png)

![Client Activity Analysis](Screenshots/Client_Activity_Analysis.png)

### 5. Denied Request Investigation
Confirmed that Kali's HTTPS CONNECT request to `example.com:8443` was denied with `TCP_DENIED/403` and recorded in Splunk.

![Denied Proxy Request Analysis](Screenshots/Proxy_Denied_Request_Analysis.png)

### 6. User-Agent Monitoring
Configured a custom Squid log format and verified that the test User-Agent `SOC-UA-Test/1.0` was captured in Squid logs and ingested into Splunk.

![User-Agent Analysis](Screenshots/Proxy_User_Agent_Analysis.png)

## Challenges & Troubleshooting
Squid initially denied client requests under its default access policy, so the ACL configuration was corrected to authorize Kali and WS01 before the default deny rule. Splunk Universal Forwarder initially lacked permission to read the Squid access log, so `splunkfwd` was added to the `proxy` group and log access was verified.

## Investigation

**Evidence Sources:** Squid access logs (`/var/log/squid/access.log`) collected in Splunk under `index=splunk_soc` and `sourcetype=squid:access`.

**Detection Strategy:** Reviewed client IPs, timestamps, HTTP methods, requested destinations, response statuses and User-Agent values; specifically examined denied HTTPS CONNECT requests.

**Search Query:**
```spl
index=splunk_soc sourcetype=squid:access
| rex "^(?<timestamp>\S+)\s+(?<duration>\d+)\s+(?<client_ip>\S+)\s+(?<result>\S+)\s+(?<bytes>\d+)\s+(?<method>\S+)\s+(?<url>\S+)"
| table timestamp client_ip method result url
```

### Investigation Timeline

| Timestamp (WAT) | Client | Activity | Result |
|---|---|---|---|
| 2026-11-26 06:27:11.878 | Kali (`192.168.56.101`) | HTTP HEAD | `TCP_REFRESH_MODIFIED/200` |
| 2026-11-26 06:40:07.366 | WS01 (`192.168.56.102`) | HTTP HEAD | `TCP_REFRESH_UNMODIFIED/200` |
| 2026-11-26 07:09:59.273 | Kali (`192.168.56.101`) | HTTPS CONNECT to `example.com:8443` | `TCP_DENIED/403` |
| 2026-11-26 07:37:23.921 | Kali (`192.168.56.101`) | HTTP HEAD with `SOC-UA-Test/1.0` | `TCP_REFRESH_UNMODIFIED/200` |

### Event Metrics

![Status Counts](Screenshots/Proxy_Status_Count.png)

The reviewed Splunk search returned 13 events: 11 successful `/200` responses and 2 denied `/403` requests.

| Proxy Status | Counts |
|---|---:|
| `TCP_TUNNEL/200` | 5 |
| `TCP_MEM_HIT/200` | 2 |
| `TCP_MISS/200` | 1 |
| `TCP_REFRESH_MODIFIED/200` | 1 |
| `TCP_REFRESH_UNMODIFIED/200` | 2 |
| `TCP_DENIED/403` | 2 |
| **Total** | **13** |

**Findings:** Proxy activity from Kali and WS01 was successfully ingested and searchable in Splunk. Two denied requests were recorded; the available evidence confirms access denial but does not establish malicious intent.

**MITRE ATT&CK:** No technique assigned; the documented tests demonstrate proxy access control and monitoring, not confirmed adversary behaviour.

**Recommendations:** Review denied requests and destination activity, retain centralized proxy logging, and consider correlating proxy events with firewall and DNS telemetry to improve investigation coverage.

## Operational Impact
Centralized proxy monitoring provided searchable, timestamped visibility into client web activity to support security investigations and review of denied destinations.