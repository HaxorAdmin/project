# ConnWatch Network 3.1 — advanced assessment

Developed by ZakirUllah

## Device inventory and observation time

Scan the intended private subnet, open **Devices**, select an address and choose **Inspect device**. First/last observed timestamps are shown in the inventory and device dialog. The dialog also shows a sampled direct-response span and observation count.

This span uses responses recorded no more than five minutes apart. A no-response result, cached-neighbor-only observation, identity change or longer gap resets the window. A result older than five minutes is not treated as a recent response. These are samples, not continuous uptime or proof that a device stayed connected between scans. Existing addresses from a 3.0 workspace acquire response-window evidence on subsequent scans; earlier connection times are not invented.

Actual network join events require evidence from the router. A MAC prefix, hostname or service cannot establish the device's owner, exact model, firmware version or connection time.

## Identify services and reported versions

1. Install Nmap separately from https://nmap.org/download.html if you want active service identification. It is not bundled with ConnWatch.
2. Confirm `nmap --version` works in a newly opened terminal, then restart ConnWatch.
3. Choose a discovered address and click **Service review**, or open **Security review** and enter a private IPv4 host in the selected scope.
4. Confirm that you own or are permitted to assess the selected device. Choose up to 64 TCP ports.
5. Click **Identify services**. The background task uses a TCP-connect scan and light service probes on that one host. Discovery and service identification do not overlap.
6. Inspect the saved service evidence and review findings. **Inspect device → Service versions** distinguishes reported product/version details from port-based service hints.

The fixed command uses `-sT -sV --version-light -Pn -n`, a 90-second host timeout and a rate bound. No NSE scripts, OS fingerprinting, credential attempts or exploitation are run. Service probes still generate traffic and can affect fragile equipment; select appropriate targets and ports. Coverage is the selected ports, not all possible TCP/UDP services. Nmap rate controls do not constitute a strict global packet-per-second cap for service-version exchanges.

**Import Nmap XML** accepts an authorized private-scope report without requiring Nmap installation. Every imported IPv4 host must be inside the selected subnet. The import is limited to 8 MiB, 4,094 hosts and 512 port records per host. It reads TCP service/product/version/CPE evidence, not scripts or arbitrary commands. Imported scan timestamps and import time are separate fields. They do not become new connection events.

## Vulnerability candidates and remediation

The initial offline rules cover Apache HTTP Server CVE-2021-41773 / CVE-2021-42013 and the portable OpenSSH 8.5p1–9.7p1 candidate range for CVE-2024-6387. These are version-evidence candidates; the bundled advisory severity follows the supplier classification and is separate from confidence in applicability. Platform, configuration, distribution backports and the authenticity of a reported banner remain unverified. The coverage is intentionally stated; it is not a complete vulnerability database.

For broader coverage, use **Import CVE catalog** with an NVD 2.0 JSON subset. Up to 2,000 vulnerability records / 10 MiB can be imported at once, with a workspace limit of 5,000 distinct imported advisories. Supported application CPE names, literal versions and numeric version bounds are matched against reported service CPEs. Unsupported escaped CPE forms, nonnumeric version bounds, hardware-only and OS-only criteria are not matched. Full platform/configuration Boolean applicability is not evaluated. Even a matching CPE is a candidate requiring local package/configuration review.

No match does not mean a device is secure. Imported data is not automatically updated; record its provenance and refresh it deliberately. ConnWatch does not send your addresses, banners or device inventory to a cloud CVE service.

Each finding shows evidence, limitations, reference links and a recommended action. Record **Investigating**, **Remediated**, **Accepted risk** or **False positive** with notes. These are your review decisions, not automatic proof of remediation. The review journal is retained. Candidate and service evidence is included separately from scan-time observations in JSON and assessment reports.


### Obtain a small NVD catalog file

For example, retrieve the first 200 matching public advisories for Apache HTTP Server, then select the saved JSON in **Import CVE catalog**. This is a keyword example, not a complete catalog or a query containing your network inventory.

Kali/Linux:

```bash
curl --fail --get 'https://services.nvd.nist.gov/rest/json/cves/2.0' --data-urlencode 'keywordSearch=Apache HTTP Server' --data 'resultsPerPage=200' --output apache-cves.json
```

Windows PowerShell:

```powershell
Invoke-WebRequest -Uri 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Apache%20HTTP%20Server&resultsPerPage=200' -OutFile apache-cves.json
```

NVD can rate-limit requests. `totalResults` may exceed this page; retrieve later pages deliberately with `startIndex=200`, `400`, etc. Imported advisories are deduplicated by CVE ID. Lower the page size if a response exceeds the import byte limit. Records without supported application-CPE/version criteria do not create matches.

## Router / DHCP event CSV

Open **Security review → Router event CSV**, confirm subnet permission and select an export normalized to:

```csv
ip,mac,event,time,source,hostname
192.168.50.5,00:11:22:33:44:55,router_connected,2026-12-22T12:00:00+00:00,router-log-export,example-device
```

Supported events: `router_connected`, `router_disconnected`, `dhcp_lease`. Each timestamp needs an explicit timezone; it is normalized to UTC. Source and a valid MAC are required. Imports are limited to 2 MiB / 10,000 rows and the selected private scope; duplicate events are ignored. This is a normalized import format, not a claim of automatic compatibility with every router vendor.

View events under **Inspect device → Router events**. Compare the event MAC with the observed identity before attribution, because IPs may be reassigned. A DHCP lease timestamp is not a connection timestamp. Router events reflect the supplied log, not authenticated truth or proof of a current continuous connection.

## Nearby radio awareness

Open **Nearby awareness**, enable use of your local adapters, then explicitly choose:

- **List Wi-Fi access points:** Windows WLAN BSSID listing or a cached NetworkManager listing on Linux. On Linux no fresh rescan is forced. Windows output parsing currently targets English field names. The rows describe access points, not all nearby Wi-Fi clients.
- **Observe Bluetooth LE · 8s:** Listen for discoverable BLE advertisements with Bleak. Active scan requests may be sent, but there is no pairing, GATT connection or device control. Advertised names, identifiers, RSSI and service UUIDs are recorded. Manufacturer payload bytes are not retained.

Windows may require location/Bluetooth permission and a compatible radio. Kali needs a supported adapter, Bluetooth enabled and a working BlueZ/D-Bus session. VMs often require USB adapter passthrough; an ordinary virtual Ethernet adapter provides no wireless radio. Unsupported hardware or permissions produce an unavailable message rather than invented detections.

Addresses can be randomized, names can be misleading and RSSI is not a reliable distance measurement. Silent devices, non-networked appliances and non-advertising cars/cameras cannot be detected merely because they are powered. Radio observations are not automatically correlated with LAN identities.

Observation batches are stored separately, up to the latest 500, and follow configured age retention. Review saved batches through **Saved observations**. There is no automatic background radio scan.

## Compatibility and validation

Version 3.1 adds SQLite tables without deleting the existing scan, annotation or workstation tables. Close earlier ConnWatch copies before installing the new Windows build. The per-user workspace location stays the same.

Linux controlled tests, Windows CI tests and the bundled-runtime startup check are tracked in the build workflow. They do not validate real LAN discovery, physical Bluetooth reception, every router format or interactive installation on your own machine. The release remains unsigned.

Reference formats and advisory sources:

- https://nmap.org/book/output-formats-xml-output.html
- https://nmap.org/book/output-formats-cpe.html
- https://bleak.readthedocs.io/en/stable/api/scanner.html
- https://nvd.nist.gov/developers/vulnerabilities
- https://httpd.apache.org/security/vulnerabilities_24.html
- https://www.openssh.org/releasenotes.html
