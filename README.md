# SLT Traffic Observatory

A Windows-based Python network measurement application for investigating destination-dependent HTTP/HTTPS throughput and latency behavior on an SLT-Mobitel Fibre connection.

> **Research Notice:** This project strictly observes, measures, and documents network behavior using standard HTTP/HTTPS requests and DNS queries. It does not implement or support restriction-bypass mechanisms (no VPNs, header spoofing, SNI spoofing, DNS tunnelling, or proxy chaining).

---

## Setup (Windows / Python 3.12+)

```powershell
cd SLT-Traffic-Observatory
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## Phase 1 CLI Usage

### Measure a single URL
```powershell
python main.py measure --url https://speed.cloudflare.com/__down?bytes=3000000 --name cloudflare_3mb --category "Cloud infrastructure"
```

### Run the curated target catalog
```powershell
python main.py run --config config/targets.yaml
```

Filter by category:
```powershell
python main.py run --category "CDN providers"
```

### View measurement history
```powershell
python main.py history --limit 20
```

### Export results to CSV
```powershell
python main.py export --out results/measurements.csv
```

---

## Measurement Methodology (Phase 1)

1. **Isolated Probes:** Each target probe uses `Connection: close` and `Accept-Encoding: identity` so compression cannot inflate wire throughput and connection pooling does not mask TCP/TLS handshake times.
2. **Layer-by-Layer Timing:**
   - **DNS resolution (`dnspython`):** Measures A/AAAA lookup latency, TTL, CNAME chain, and candidate IPs.
   - **TCP connect, TLS handshake, TTFB (`httpx`/`httpcore` trace hooks):** Captures handshake timings and the actual connected peer IP (`getpeername()`).
   - **Explicit Redirect Tracking:** Logs up to 5 redirect hops without silently masking cross-host redirects.
3. **Burst-Filtered Throughput:** Records timestamped byte progress and computes both `overall_mbps` and `steady_state_mbps` (excluding the first 2.0 s warm-up window when the transfer runs at least 4.0 s).
4. **Conservative Single-Run Classification (Ref = 1.0 Mbps):**
   - `NETWORK_ERROR`: DNS, TCP, TLS, or HTTP transport failure.
   - `SERVER_LIMITED`: HTTP `4xx` / `5xx` response.
   - `INCONCLUSIVE`: Transfer too small/short, high throughput seen only inside a < 4 s burst window, or throughput inside the `1.15–1.25 Mbps` margin band.
   - `ABOVE_LIMIT`: Sustained throughput `>= 1.25 Mbps` (requires multi-session verification in Phase 3 before drawing ISP-policy conclusions).
   - `AT_OR_BELOW_LIMIT`: Throughput `<= 1.15 Mbps`.

---

## Phase 2 & Sri Lanka Local Destination Discovery

### Manage & Pre-Flight Validate Targets
```powershell
python main.py targets list
python main.py targets list --group "Sri Lanka"
python main.py targets validate --endpoint-type independent_speedtest
```

### Discover & Validate Sri Lankan Seed Domains
Inspects DNS (`A`/`AAAA`/`CNAME`), peer IP, Team Cymru ASN, PTR, TLS certificate, CDN headers, and publicly linked static files (`1–3 MB` preferred, respecting `robots.txt`; never brute-forces admin/private paths):
```powershell
python main.py srilanka discover --promote --max-links 6 --timeout 6.0
```

### Run Sequential Bounded Measurements (`concurrency=1`)
```powershell
python main.py run --group "Sri Lanka" --repeats 3 --round-delay 10
```

### Generate Reports
```powershell
python main.py report --out results/ranked_candidates.csv --min-repeats 3
python main.py srilanka report --out results/sri_lanka_candidates.csv --min-repeats 3
```

---

## International Destination Discovery & Comparative Analysis

### Discover & Validate International Candidates
Covers all 5 catalog groups (`International Cloud Infrastructure`, `International CDN Infrastructure`, `Software Repositories`, `International Educational Platforms`, `International General Platforms`) using offline Public Suffix List (`tldextract`) parsing, CDN edge PoP extraction (`cf-ray`, `x-amz-cf-pop`, `x-served-by`, `BunnyCDN`, `x-akamai-*`), and resource lifecycle tracking (`DISCOVERED -> VALIDATED -> PROMOTED -> MEASURED -> VERIFIED`):
```powershell
python main.py international discover --promote --timeout 6.0
```

### Run Sequential Bounded Measurements
```powershell
python main.py run --group "International CDN Infrastructure" --repeats 3 --round-delay 10
```

### International, Combined, & Comparative Reports
```powershell
python main.py international report --out results/international_candidates.csv
python main.py combined-report --out results/combined_report.csv --cdn Cloudflare
python main.py compare --db results/observatory.db --matched-out results/matched_comparisons.csv
```

Supported report filters across `srilanka report`, `international report`, and `combined-report`: `--country`, `--asn`, `--provider`, `--cdn`, `--category`, `--group`, `--status`.

### Methodological Distinctions (Local & International Domains)
A domain's TLD or CDN edge PoP does **not** establish physical origin hosting or exemption from SLT throttling:
- **PSL Domain Registration (`domain_registration_country`):** Generic TLDs (`.com`, `.org`, `.edu`) and repurposed ccTLDs (`.io`, `.ai`) are labeled `GENERIC_TLD` / `GENERIC_REPURPOSED_CCTLD`.
- **ASN Registration vs. Estimated Hosting Country:** When CDN fronting is detected (`CDN_FRONTED`), `estimated_hosting_country` is `UNKNOWN_BEHIND_CDN`—even if a Colombo PoP (`CMB`) is observed.
- **Matched Cohort Comparisons:** Compares `LK_DOMAIN_LOCAL_HOSTING`, `LK_DOMAIN_INTL_HOSTING`, `INTL_OR_CDN_LOCAL_CMB_POP`, and `INTL_DOMAIN_OVERSEAS` within matched `(protocol, size_bucket, duration_bucket, time_window_utc)` strata.

---

## Roadmap

- **Phase 1 (Implemented):** CLI measurement engine, DNS/HTTP timing, burst-filtered classification, SQLite storage, CSV export.
- **Phase 2 + Sri Lanka Extension (Implemented):** Target manager, pre-flight validation, automated sequential runner, ranked candidate CSV, and Sri Lanka seed infrastructure/resource discovery.
- **Phase 3:** Cross-session verification engine, statistical rankings, outlier detection, and time-of-day comparisons.
- **Phase 4:** Streamlit dashboard and Matplotlib visualizations.
- **Phase 5:** Technical methodology, limitations, and findings report.
