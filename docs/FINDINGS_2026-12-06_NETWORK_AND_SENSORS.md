# Findings — 6 December 2026

Scope: network outage root cause, Windows Doctor sensor defect, AutoPatch Cloud
reachability, and the four user-mode crash dumps. Every claim below is tied to a
command output captured on JPARRISDESKTOP during this session.

## 1. Root cause of the intermittent internet failure

**Verdict: a Covenant Eyes client defect, not the ISP, router or Wi-Fi.**

Covenant Eyes installs a DNS proxy on loopback (`127.0.0.2`/`.3`/`.4`, one per
adapter) plus a Winsock LSP, and forces every adapter's resolver to its proxy.

Evidence:

| Observation | Measurement |
|---|---|
| Gateway ICMP | 20/20 replies, ~6 ms |
| Public ICMP (8.8.8.8) | 20/20 replies, ~17 ms |
| TCP 443 to 8.8.8.8 | 20/20, ~20 ms |
| TCP 443 to `216.239.38.119` (CE-mapped Google) | failed 13 consecutive attempts, 21 s timeout each |
| DNS via `127.0.0.3` | 210–500 ms, with outright timeouts |
| DNS for a fresh host while adapter DNS pointed at the router | **11.4 s** |

The CE communication-service log repeats:

```
CRIT|DnsProxyRequest::handleDnsTimeout|Failed to receive response from
fec0:0:0:ffff::1, fec0:0:0:ffff::2, fec0:0:0:ffff::3 DNS User server(s)
for A:www.google.com Request #553 - timed out
```

`fec0:0:0:ffff::1-3` are Windows' *placeholder* IPv6 DNS values. They are not
resolvers. The client captured them because the Ethernet adapter had no IPv6 DNS
configured, and it uses them as its upstream.

Consequences:

1. Every cache miss waits for an upstream timeout (seconds), so browsers and
   apps with short HTTP timeouts fail with `ERR_CONNECTION_TIMED_OUT`.
2. The proxy then answers from stale cache. For Google/YouTube that cache holds
   the SafeSearch/Restricted-Mode endpoints `216.239.38.119` / `.120`, which this
   connection cannot reach. Chrome therefore times out on exactly those sites
   while `curl` (different timeout behaviour) sometimes succeeds.
3. Because the LSP sits in the Winsock path, changing the adapter DNS server
   does **not** fix it — resolution was still 11.4 s with the router configured.

Covenant Eyes re-asserts `127.0.0.3` on a timer
(`DNS Proxy Monitor adapters | Removing DNS servers`). Any manual DNS change is
therefore temporary.

### What cannot be fixed from outside

`CovenantEyesCommService` is tamper-protected:

```
Restart-Service: Service 'Victory Shield Communication Service' cannot be stopped
```

The phantom upstream lives in the client's stored configuration, so it cannot be
re-captured without a Covenant Eyes repair/reinstall or vendor support. This is
the remaining blocker for a permanent fix, and it is by design (the product
prevents exactly this kind of interference).

### Secondary defect removed

Three leftover firewall rules were enabled in the ActiveStore — an outbound
Block for any program, any profile, any protocol, covering every address except
loopback:

```
codex_sandbox_offline_block_outbound
codex_sandbox_offline_block_loopback_tcp
codex_sandbox_offline_block_loopback_udp
```

They were inert only because the CE filter driver overrode them. Uninstalling or
updating CE would have taken the machine completely offline. They have been
removed; the original full firewall export and a re-creation script are stored
alongside this document's evidence folder (`NetworkWatch/backup`).

## 2. CPU temperature reported 6.9 °C

`SystemMetricsService` converted `MSAcpi_ThermalZoneTemperature.CurrentTemperature`
from deciKelvin with no plausibility check. This machine's zone reports `2801`,
which decodes to `280.1 K` = `6.9 °C`.

Fixed in `Services/SystemMetricsService.cs`:

- the PowerShell probe now returns the raw value (`CpuRaw`) instead of a
  pre-converted temperature;
- `ConvertThermalZoneToCelsius` accepts a deciKelvin reading only when the result
  lands in 15–115 °C, tolerates firmware that reports tenths of Celsius, and
  otherwise returns `null`;
- `null` renders as `—`, which is honest, instead of a misleading number.

Verified in a locally built binary: the dashboard now shows `CPU temperature —`
while `SSD temperature 32 °C` still reads normally.

## 3. AutoPatch Cloud "Could not reach AutoPatch Cloud"

**The service is up.** Verified directly:

```
https://autopatch-cloud-enrolment.parris-neathaustralia.workers.dev/
http=200  dns=11.422847s  connect=11.434788s  total=11.809655s
```

The failure is the 11.4 s DNS stall above. The client's request completes only
after the timeout window has already elapsed. No worker-side outage exists and
no credentials are at fault.

Recommended hardening (not yet implemented): raise the enrolment HTTP timeout
above the observed DNS stall, retry once, and surface "slow DNS" as the cause
rather than a generic connectivity message.

## 4. "Registered" but "device is not enrolled"

These are two different states and the UI conflates them.

- Cloud registration (`CLOUD_REGISTERED_UNVERIFIED`) means a credential was
  stored and the device was recorded by the worker.
- Enrolment for patching is a separate gate that also requires a maintenance
  window, a verified backup/restore point and a rollback plan.

The scan output is correct: registered, unverified, not enrolled. The wording
should distinguish the two rather than presenting them as contradictory.

## 5. Four crash dumps

All four are user-mode application crashes. There is **no** kernel crash
evidence: `C:\Windows\Minidump` is empty and no `MEMORY.DMP` exists.

| Dump | Application | Size | Date |
|---|---|---|---|
| `RuneScape.exe.8448.dmp` | RuneScape | 2.22 MB | 10 Nov 2026 |
| `SearchHost.exe.18428.dmp` | Windows Search host | 0.63 MB | 31 Oct 2026 |
| `msedgewebview2.exe.11760.dmp` | Edge WebView2 runtime | 7.92 MB | 31 Oct 2026 |
| `SnippingTool.exe.20632.dmp` | Snipping Tool | 35.93 MB | 7 Oct 2026 |

Four unrelated applications over five weeks is not a systemic fault signature.
The single plausible common thread is hibernation/Fast Startup, which the
dashboard already flags as a known A/B condition. No thermal or storage cause is
supported: the SSD reliability counters show no errors and SSD temperature is
32 °C.

## 6. Dashboard overlapping text

Not reproduced. The app was built and run; the System Dashboard renders cleanly
at the default window size (see the captured screenshot). This needs the window
size and tab where the overlap was seen before it can be fixed rather than
guessed at.

## Status

| Item | Status |
|---|---|
| Internet root cause | Identified with evidence |
| Leftover firewall kill-switch | **Fixed** (backed up, reversible) |
| CPU temperature 6.9 °C | **Fixed** and verified in a running build |
| AutoPatch Cloud | Diagnosed — service healthy, DNS stall is the cause |
| Registered vs enrolled | Diagnosed — wording/state conflation |
| Four crash dumps | Identified — four unrelated user-mode crashes, no kernel faults |
| Dashboard overlap | Not reproduced |
| CE phantom DNS upstream | **Blocked** — tamper-protected client, needs vendor repair |

## 7. Sustained verification (15 minutes, 62 samples)

Recorded 14:06:40–14:21:39 on JPARRISDESKTOP at 10 s intervals while Covenant Eyes
was the active resolver.

| Metric | Result |
|---|---|
| DNS failures | 4/62 (6.5 %) |
| DNS median / p90 / max | 244 ms / 272 ms / 1120 ms |
| TCP 443 to the CE-mapped Google frontend, failures | **15/62 (24.2 %)** |
| TCP 443 median when it succeeded | 13 ms |
| HTTPS `www.youtube.com` non-200 | **17/62 (27 %)** |
| Longest consecutive TCP failure run | 7 samples (~2.5 min) from 14:07:35 |

Two distinct outage shapes appear in the trace, which matters for diagnosis:

- **14:06:40–14:12:43** — DNS answers in a normal-looking 220–300 ms, but TLS
  never completes. This is stale-IP blackholing: resolution "works", the address
  is unreachable.
- **14:13:27–14:15:04** — DNS itself fails (`-1`) before recovering at 14:15:17.
  This is the phantom-upstream timeout.

So the same underlying defect produces both symptoms depending on whether the
stale answer is still in cache — which is why it looked intermittent and why
"DNS works when I test it" was true and still misleading.

Note on the recorder: its gateway/public-ICMP columns are blank because
`Test-Connection` under PowerShell 7 returned objects without `ResponseTime`.
Independent `.NET Ping` measurements in section 1 show 20/20 gateway and 20/20
public replies, so the blank columns are a recorder defect, not an outage.
