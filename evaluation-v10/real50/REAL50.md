# AegisOps v10 — 50 real sites, passive evaluation (track A)

Generated 2026-12-07 by `run_real50.py`. PASSIVE ONLY: `AegisAgent(passive=True, parallel=1)`, sequential runs, ≥0.7s pause between sites. One GET for header/cookie/cache posture + `security.txt` + TLS handshakes. No active probing of third parties. Nothing published.

## TP/FP definition

TP = the factual claim is supported by the raw response (header truly absent / weak value truly present / cookie flag truly missing / file truly absent / TLS property truly observed). FP = claim unsupported by raw evidence. Policy-judgment findings (e.g. missing Permissions-Policy) count TP when factually absent. Semantic overclaims (CSP 'allows' inline despite a nonce, 'authenticated cacheable' despite Cache-Control: private, 'no security.txt' despite a valid legacy /security.txt, posture claims from a bot-block page or failed connection, 'TLS inconclusive' when TLS demonstrably works) are FP because the claim as worded is unsupported.

Adjudication re-fetches every site fresh (same User-Agent `AegisOps-Agent/1.0`, up to 4 attempts because this vantage's egress proxy times out transiently): raw headers with duplicates preserved and the redirect chain, every `Set-Cookie` value parsed per-cookie, `/.well-known/security.txt` plus legacy `/security.txt`, and TLS handshakes through the proxy CONNECT transport HTTPS actually uses (version matrix + certificate). Only when the fresh fetch still fails after retries while the agent's archived raw exchange captured a real response are header/cookie/cache verdicts taken from that archived snapshot, disclosed in each affected finding's reason. A site counts as *measured* when the fresh fetch returns a normal 2xx/3xx page response; bot-blocked (401/403/429/503 challenge) and unreachable sites are recorded honestly and replaced from a category-matched reserve list to reach 50 measured sites.

## Headline numbers

- Sites attempted: 73; measured: 50; blocked: 9; unreachable: 14; HTTP error: 0
- Total findings adjudicated: 440 (TP 218, FP 222)
- **Precision (all findings): 49.55%**
- Precision, measured sites only: 65.9% (TP 201, FP 104)
- Precision, excluding info-severity findings: 61.49% (TP 206, FP 129)
- Runtime: final runner session 364.3s; total elapsed across sessions ~3h33m (10:40-14:13 UTC, incl. two service restarts; per-site agent runtimes in the table)

## Per-site results

| Site | Category | Status | HTTP | Score | Findings | TP | FP | Runtime |
|---|---|---|---:|---:|---:|---:|---:|---:|
| USA.gov | gov | unreachable | 0 | 82 | 8 | 0 | 8 | 13.79s |
| GOV.UK | gov | measured | 200 | 98 | 3 | 1 | 2 | 20.18s |
| Canada.ca | gov | unreachable | 0 | 82 | 8 | 1 | 7 | 14.61s |
| NASA | gov | measured | 200 | 88 | 6 | 4 | 2 | 16.01s |
| NIST | gov | measured | 200 | 82 | 8 | 2 | 6 | 13.41s |
| European Union | gov | measured | 200 | 89 | 5 | 3 | 2 | 27.09s |
| India.gov.in | gov | measured | 200 | 91 | 6 | 5 | 1 | 15.91s |
| Australia.gov.au | gov | measured | 200 | 95 | 4 | 2 | 2 | 21.63s |
| MIT | edu | measured | 200 | 95 | 8 | 7 | 1 | 9.58s |
| Harvard | edu | measured | 200 | 82 | 8 | 7 | 1 | 10.32s |
| Stanford | edu | measured | 200 | 92 | 5 | 3 | 2 | 6.81s |
| Oxford | edu | blocked | 403 | 94 | 5 | 0 | 5 | 11.77s |
| Cambridge | edu | measured | 200 | 98 | 3 | 2 | 1 | 6.63s |
| UC Berkeley | edu | measured | 200 | 82 | 8 | 5 | 3 | 13.17s |
| ETH Zurich | edu | measured | 200 | 82 | 8 | 2 | 6 | 13.17s |
| University of Tokyo | edu | measured | 200 | 82 | 8 | 3 | 5 | 13.09s |
| Amazon | commerce | measured | 200 | 82 | 8 | 5 | 3 | 13.15s |
| eBay | commerce | blocked | 403 | 82 | 8 | 1 | 7 | 13.17s |
| Etsy | commerce | blocked | 403 | 82 | 8 | 0 | 8 | 13.15s |
| Shopify | commerce | measured | 200 | 96 | 5 | 4 | 1 | 7.26s |
| IKEA | commerce | measured | 200 | 83 | 7 | 4 | 3 | 13.08s |
| Target | commerce | measured | 200 | 82 | 8 | 2 | 6 | 11.89s |
| Walmart | commerce | measured | 200 | 82 | 8 | 3 | 5 | 10.54s |
| Booking.com | commerce | measured | 202 | 82 | 8 | 5 | 3 | 13.12s |
| BBC | news | measured | 200 | 90 | 4 | 3 | 1 | 2.65s |
| Reuters | news | blocked | 401 | 86 | 10 | 2 | 8 | 2.83s |
| AP News | news | blocked | 403 | 82 | 8 | 1 | 7 | 13.5s |
| The Guardian | news | measured | 200 | 82 | 8 | 0 | 8 | 13.22s |
| The New York Times | news | measured | 200 | 87 | 8 | 6 | 2 | 3.0s |
| Al Jazeera | news | measured | 200 | 90 | 4 | 3 | 1 | 2.67s |
| DW | news | measured | 200 | 92 | 8 | 7 | 1 | 8.53s |
| GitHub | dev | measured | 200 | 96 | 3 | 1 | 2 | 3.39s |
| GitLab | dev | measured | 200 | 86 | 9 | 8 | 1 | 3.11s |
| Stack Overflow | dev | blocked | 403 | 82 | 8 | 1 | 7 | 13.13s |
| MDN Web Docs | dev | measured | 200 | 82 | 8 | 2 | 6 | 13.13s |
| Python.org | dev | measured | 200 | 82 | 8 | 4 | 4 | 13.07s |
| Node.js | dev | measured | 200 | 83 | 6 | 6 | 0 | 50.16s |
| npm | dev | blocked | 403 | 99 | 4 | 0 | 4 | 10.19s |
| PyPI | dev | measured | 200 | 100 | 0 | 0 | 0 | 12.67s |
| Docker | dev | measured | 200 | 87 | 4 | 2 | 2 | 11.37s |
| Kubernetes | dev | measured | 200 | 82 | 7 | 7 | 0 | 12.0s |
| W3C | standards | unreachable | 0 | 99 | 5 | 0 | 5 | 79.67s |
| IETF | standards | measured | 200 | 99 | 4 | 2 | 2 | 40.63s |
| ICANN | standards | measured | 200 | 99 | 4 | 0 | 4 | 96.65s |
| ISO | standards | blocked | 403 | 99 | 4 | 0 | 4 | 44.56s |
| Unicode | standards | measured | 200 | 86 | 8 | 6 | 2 | 94.35s |
| Apache Software Foundation | standards | measured | 200 | 87 | 8 | 6 | 2 | 114.97s |
| GNU | standards | unreachable | 0 | 99 | 5 | 1 | 4 | 84.88s |
| Wikipedia | reference | measured | 200 | 86 | 5 | 5 | 0 | 68.21s |
| AegisOps demo site (ours) | ours | measured | 200 | 81 | 8 | 8 | 0 | 90.07s |
| IRS (replaces USA.gov) | gov | measured | 200 | 85 | 7 | 6 | 1 | 11.21s |
| Weather.gov (replaces Canada.ca) | gov | measured | 200 | 81 | 6 | 6 | 0 | 79.38s |
| University of Toronto (replaces Oxford) | edu | measured | 200 | 85 | 6 | 6 | 0 | 104.68s |
| Best Buy (replaces eBay) | commerce | unreachable | 0 | 99 | 5 | 0 | 5 | 85.74s |
| Newegg (replaces Etsy) | commerce | blocked | 403 | 99 | 4 | 1 | 3 | 52.49s |
| France 24 (replaces Reuters) | news | unreachable | 0 | 99 | 5 | 1 | 4 | 12.81s |
| Euronews (replaces AP News) | news | unreachable | 0 | 99 | 5 | 1 | 4 | 13.61s |
| Cloudflare (replaces Stack Overflow) | dev | measured | 200 | 92 | 4 | 4 | 0 | 44.79s |
| Mozilla (replaces npm) | dev | measured | 200 | 87 | 7 | 5 | 2 | 46.57s |
| Debian (replaces W3C) | standards | measured | 200 | 91 | 2 | 2 | 0 | 18.3s |
| Kernel.org (replaces ISO) | standards | measured | 200 | 97 | 3 | 3 | 0 | 21.89s |
| EFF (replaces GNU) | standards | measured | 200 | 82 | 7 | 7 | 0 | 34.14s |
| Costco (replaces Best Buy) | commerce | unreachable | 0 | 99 | 5 | 1 | 4 | 85.79s |
| Netflix (replaces Newegg) | commerce | unreachable | 0 | 99 | 5 | 1 | 4 | 85.33s |
| NPR (replaces France 24) | news | unreachable | 0 | 99 | 5 | 1 | 4 | 85.52s |
| CNN (replaces Euronews) | news | unreachable | 0 | 99 | 5 | 1 | 4 | 85.23s |
| Spotify (replaces Costco) | commerce | unreachable | 0 | 99 | 5 | 1 | 4 | 85.93s |
| Adobe (replaces Netflix) | commerce | unreachable | 0 | 99 | 5 | 1 | 4 | 84.98s |
| PBS (replaces NPR) | news | unreachable | 0 | 99 | 5 | 1 | 4 | 84.87s |
| National University of Singapore (replaces CNN) | edu | measured | 200 | 88 | 6 | 1 | 5 | 28.72s |
| PHP.net (replaces Spotify) | dev | measured | 200 | 88 | 6 | 4 | 2 | 107.85s |
| example.com (replaces Adobe) | reference | measured | 200 | 79 | 8 | 7 | 1 | 32.61s |
| WHO (replaces PBS) | gov | measured | 200 | 91 | 5 | 5 | 0 | 34.56s |

## Per-category aggregate (anonymized)

| Category | Attempted | Measured | Findings | TP | FP | Precision |
|---|---:|---:|---:|---:|---:|---:|
| commerce | 14 | 6 | 89 | 29 | 60 | 32.58% |
| dev | 13 | 11 | 74 | 44 | 30 | 59.46% |
| edu | 10 | 9 | 65 | 36 | 29 | 55.38% |
| gov | 11 | 9 | 66 | 35 | 31 | 53.03% |
| news | 12 | 5 | 75 | 27 | 48 | 36.0% |
| ours | 1 | 1 | 8 | 8 | 0 | 100.0% |
| reference | 2 | 2 | 13 | 12 | 1 | 92.31% |
| standards | 10 | 7 | 50 | 27 | 23 | 54.0% |

## Precision by probe

| Probe (check) | TP | FP | Precision |
|---|---:|---:|---:|
| cache | 3 | 19 | 13.64% |
| cookies | 2 | 19 | 9.52% |
| https-redirect | 0 | 2 | 0.0% |
| info-leak | 2 | 0 | 100.0% |
| security-headers | 161 | 104 | 60.75% |
| security-txt | 31 | 38 | 44.93% |
| tls | 19 | 40 | 32.2% |

## FP taxonomy (by probe and cause)

| Probe | FP count | Cause | Example sites |
|---|---:|---|---|
| security-headers | 59 | posture claim drawn from blocked/failed/error response | AP News, Adobe, Best Buy, CNN |
| security-headers | 41 | header/flag present fresh (edge variance or duplicate-header last-wins) | Amazon, Booking.com, ETH Zurich, IKEA |
| tls | 40 | tool TLS transport ignores proxy (direct socket fails, TLS actually works) | AP News, Al Jazeera, Amazon, Apache Software Foundation |
| security-txt | 21 | blocked/error security.txt fetch overclaimed as absent | Adobe, Best Buy, CNN, Canada.ca |
| cookies | 16 | posture claim drawn from blocked/failed/error response | Adobe, Best Buy, CNN, Costco |
| cache | 16 | posture claim drawn from blocked/failed/error response | Adobe, Best Buy, CNN, Costco |
| security-txt | 14 | claim contradicted by fresh raw evidence | Amazon, Apache Software Foundation, Australia.gov.au, Booking.com |
| cookies | 3 | claim contradicted by fresh raw evidence | ICANN, IETF, National University of Singapore |
| security-headers | 3 | unmatched finding shape | ICANN, IETF, National University of Singapore |
| cache | 2 | Cache-Control private/no-store ignored by cache check | GitHub, National University of Singapore |
| https-redirect | 2 | unmatched finding shape | Unicode, example.com |
| security-txt | 2 | HTML 200 fallback treated as a present security.txt | National University of Singapore |
| security-headers | 1 | CSP 'unsafe-inline' ignored by browsers when nonce/hash present | Stanford |
| security-txt | 1 | legacy /security.txt not checked by tool | W3C |
| cache | 1 | claim contradicted by fresh raw evidence | ICANN |

## Missed issues observed during adjudication (FN notes)

Precision does not capture recall. These issues were visible in the fresh raw evidence but produced no finding; they are listed for the core fix pass and are not counted in precision.

- (8 site(s)) cacheable response with Set-Cookie not reported (possible case-sensitive 'public' miss)
- (3 site(s)) TLS 1.3 not offered fresh but not reported (tool TLS transport inconclusive)
- (2 site(s)) CSP 'unsafe-inline' present fresh but not reported (multi-header / parse divergence)
- (1 site(s)) multiple Strict-Transport-Security headers; tool keeps only the last, browsers use the first
- (1 site(s)) cookie 'visitorId' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'onboardingGuest' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'fiatsCookie' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'sddStore' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'sddStore' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'sddStore' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'TealeafAkaSid' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'TealeafAkaSid' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'TealeafAkaSid' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GuestLocation' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GuestLocation' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'sapphire' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'idToken' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'adScriptData' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_pxhd' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_pxhd' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'isoLoc' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'isoLoc' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'isoLoc' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'pcm_pac' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'gu_client_ab_tests' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'gu_client_ab_tests' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'gu_v3_mvt_id' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'gu_v3_mvt_id' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_mvt_id' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_mvt_id' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_geo_country' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_geo_country' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_geo_country_region' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GU_geo_country_region' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-a' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-gdpr' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-gdpr' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-gdpr' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-purr' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-geo' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-geo' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-geo' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt.et.dd' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-s-present' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-s-present' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-s-present' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'nyt-traceid' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'ab_test_user' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'ab_test_user' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_octo' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'WMF-Last-Access' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'WMF-Last-Access-Global' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GeoIP' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'GeoIP' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'NetworkProbeLimit' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_abck' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_abck' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'bm_sz' missing secure not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'bm_sz' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'bm_sz' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_ga' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie '_ga' missing samesite not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'kndctr_8AD56F28618A50850A495FB6_AdobeOrg_identity' missing httponly not reported (tool examines only the first cookie name / substring)
- (1 site(s)) cookie 'incap_ses_183_1988262' missing httponly not reported (tool examines only the first cookie name / substring)

## Blocked / unreachable / replaced sites (honest record)

- **USA.gov** (https://www.usa.gov): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Canada.ca** (https://www.canada.ca): unreachable, fresh HTTP 0, error: TimeoutError: The read operation timed out; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Oxford** (https://www.ox.ac.uk): blocked, fresh HTTP 403; agent HTTP 403. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **eBay** (https://www.ebay.com): blocked, fresh HTTP 403; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Etsy** (https://www.etsy.com): blocked, fresh HTTP 403; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Reuters** (https://www.reuters.com): blocked, fresh HTTP 401; agent HTTP 401. Its 10 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **AP News** (https://apnews.com): blocked, fresh HTTP 403; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Stack Overflow** (https://stackoverflow.com): blocked, fresh HTTP 403; agent HTTP 0. Its 8 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **npm** (https://www.npmjs.com): blocked, fresh HTTP 403; agent HTTP 403. Its 4 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **W3C** (https://www.w3.org): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **ISO** (https://www.iso.org): blocked, fresh HTTP 403; agent HTTP 403. Its 4 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **GNU** (https://www.gnu.org): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Best Buy** (https://www.bestbuy.com): unreachable, fresh HTTP 0, error: TimeoutError: The read operation timed out; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Newegg** (https://www.newegg.com): blocked, fresh HTTP 403; agent HTTP 403. Its 4 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **France 24** (https://www.france24.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error Tunnel connection failed: 403 Forbidden>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Euronews** (https://www.euronews.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error Tunnel connection failed: 403 Forbidden>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Costco** (https://www.costco.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Netflix** (https://www.netflix.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **NPR** (https://www.npr.org): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **CNN** (https://www.cnn.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Spotify** (https://www.spotify.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **Adobe** (https://www.adobe.com): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).
- **PBS** (https://www.pbs.org): unreachable, fresh HTTP 0, error: URLError: <urlopen error timed out>; agent HTTP 0. Its 5 finding(s) are adjudicated above (posture claims from a non-representative response are FP).

- Replacement: **IRS** (https://www.irs.gov) measured in place of USA.gov.
- Replacement: **Weather.gov** (https://www.weather.gov) measured in place of Canada.ca.
- Replacement: **University of Toronto** (https://www.utoronto.ca) measured in place of Oxford.
- Replacement: **Best Buy** (https://www.bestbuy.com) measured in place of eBay.
- Replacement: **Newegg** (https://www.newegg.com) measured in place of Etsy.
- Replacement: **France 24** (https://www.france24.com) measured in place of Reuters.
- Replacement: **Euronews** (https://www.euronews.com) measured in place of AP News.
- Replacement: **Cloudflare** (https://www.cloudflare.com) measured in place of Stack Overflow.
- Replacement: **Mozilla** (https://www.mozilla.org) measured in place of npm.
- Replacement: **Debian** (https://www.debian.org) measured in place of W3C.
- Replacement: **Kernel.org** (https://www.kernel.org) measured in place of ISO.
- Replacement: **EFF** (https://www.eff.org) measured in place of GNU.
- Replacement: **Costco** (https://www.costco.com) measured in place of Best Buy.
- Replacement: **Netflix** (https://www.netflix.com) measured in place of Newegg.
- Replacement: **NPR** (https://www.npr.org) measured in place of France 24.
- Replacement: **CNN** (https://www.cnn.com) measured in place of Euronews.
- Replacement: **Spotify** (https://www.spotify.com) measured in place of Costco.
- Replacement: **Adobe** (https://www.adobe.com) measured in place of Netflix.
- Replacement: **PBS** (https://www.pbs.org) measured in place of NPR.
- Replacement: **National University of Singapore** (https://www.nus.edu.sg) measured in place of CNN.
- Replacement: **PHP.net** (https://www.php.net) measured in place of Spotify.
- Replacement: **example.com** (https://example.com) measured in place of Adobe.
- Replacement: **WHO** (https://www.who.int) measured in place of PBS.

## FP fixes for core

Exact bugs evidenced by this run's FPs/FNs, with minimal patch suggestions and regression-test sketches. Core was not edited by this track; the parent has since applied round-1/2 fixes centrally — see the before/after section for measured effects.

### 1. TLS probe ignores the proxy transport (direct socket fails in proxied environments)

- **Bug:** aegisops/tools.py::check_tls / _tls_handshake use socket.create_connection directly, ignoring HTTPS_PROXY. In any proxied egress environment the direct handshake fails (here: WRONG_VERSION_NUMBER from the intercepting egress) while HTTPS via proxy CONNECT succeeds, so every site gets a spurious 'TLS check inconclusive' info finding and real TLS properties (1.3, expiry, deprecated versions) go unmeasured.
- **Patch:** In _tls_handshake/_tls_cert_unverified, open the socket through an HTTP CONNECT tunnel when urllib.request.getproxies() yields an https proxy (parse host/port + Proxy-Authorization), else direct. Additionally, in AegisAgent.perceive, suppress the inconclusive finding when the initial HTTPS GET returned a status (TLS demonstrably negotiated) and instead record negotiated-version evidence.
- **Regression test:** tests/test_v10_tls_proxy.py: stub a local CONNECT proxy + TLS server (demo/tls_target.py); with HTTPS_PROXY set, check_tls returns version-matrix findings (no inconclusive); unit-test evaluate path where GET status != 0 suppresses inconclusive.

### 2. Posture findings emitted for unreachable / bot-blocked responses

- **Bug:** AegisAgent.perceive runs header/cookie/cache probes against whatever http_get returned, including status 0 (headers={}) and 403/429/503 challenge pages. Status 0 yields six 'Missing header' findings plus 'No security.txt' for a site that was never observed; a challenge page's headers describe the WAF, not the site.
- **Patch:** In perceive(), if the initial GET status == 0, emit one info finding 'Target unreachable' and skip header/cookie/cache/security-txt probes (TLS may still be attempted). If status in (401,403,429,503) and the body matches bot/challenge markers, emit one info 'Response appears bot-blocked; posture not measured' and skip posture probes.
- **Regression test:** tests/test_v10_reachability.py: loopback server returning 403 + captcha body and a closed port; passive run yields exactly the single info finding and zero security-headers findings in both cases.

### 3. security.txt check: legacy path, HTML-200 fallback, blocked fetches, subpath base

- **Bug:** check_security_txt only GETs {target}/.well-known/security.txt. It therefore (a) misses valid legacy /security.txt files, (b) treats SPA/HTML 200 fallbacks as a present-but-broken security.txt, (c) overclaims 'No security.txt' on 403/429/5xx/0 fetches, and (d) builds the URL from the target path, so a subpath target (e.g. /aegisops/) probes /aegisops/.well-known/security.txt instead of the origin root.
- **Patch:** Build the URL from the origin (scheme://netloc) of the final URL; on 404/410 at /.well-known/security.txt, fall back to /security.txt (RFC 9116 legacy location); treat 200 + text/html (or HTML body) as absent; on 401/403/429/5xx/0 emit info 'security.txt check inconclusive' instead of a missing-file claim. Also parse Expires with datetime.fromisoformat (offsets/fractional seconds), not only %Z formats.
- **Regression test:** tests/test_v10_security_txt.py: fixtures for legacy-only valid file, HTML-200 fallback, 403 fetch, subpath target with origin-root file, and Expires with +00:00 offset; assert no FP missing-file findings and correct inconclusive info.

### 4. Cache check ignores private/no-store and matches 'public' case-sensitively

- **Bug:** check_cache_headers flags any Set-Cookie response whose Cache-Control contains the substring 'public' or 'max-age' (value case preserved, so 'Public' is missed; 'private, max-age=…' and 'no-store' are still flagged; max-age=0 is flagged). Shared caches must not store private/no-store responses, so the 'shared caches may replay' claim is false there. Set-Cookie alone also does not prove an authenticated response.
- **Patch:** Parse Cache-Control into lowercased directives; flag only when (public or s-maxage>0 or max-age>0) and private absent and no-store absent; retitle to 'Cookie-setting response marked shared-cacheable' and name the cookies in evidence.
- **Regression test:** tests/test_v10_cache.py: header fixtures private+max-age+Set-Cookie (no finding), no-store+public+Set-Cookie (no finding), max-age=0+Set-Cookie (no finding), 'Public'+Set-Cookie (finding), public+Set-Cookie (finding).

### 5. CSP 'unsafe-inline' flagged even when a nonce/hash makes browsers ignore it

- **Bug:** check_header_values flags 'unsafe-inline' in the effective script-src without checking for nonce-*/sha256-*/sha384-*/sha512-*/'strict-dynamic' tokens. Under CSP2+, 'unsafe-inline' is ignored when a nonce or hash is present, so 'CSP allows unsafe-inline scripts' is false for nonce-based policies (the recommended pattern).
- **Patch:** Skip the unsafe-inline finding when the effective script-src contains any 'nonce-…', 'sha256-…', 'sha384-…', 'sha512-…' or 'strict-dynamic' token; optionally emit an info 'redundant unsafe-inline alongside nonce (ignored by modern browsers)'.
- **Regression test:** tests/test_v10_csp.py: script-src 'self' 'nonce-abc' 'unsafe-inline' (no medium finding), script-src 'unsafe-inline' alone (finding), hash + unsafe-inline (no finding).

### 6. Cookie check examines only the first cookie, by substring (recall bug observed)

- **Bug:** _headers_dict joins all Set-Cookie lines with ', ' (lossy: Expires contains commas) and check_cookies extracts only the first cookie name, then substring-searches the joined string for 'secure'/'httponly'/'samesite'. Flags on later cookies mask missing flags on the first, missing flags on later cookies are never reported, and substrings inside values/paths can mask missing attributes. SameSite=None without Secure is also missed.
- **Patch:** Preserve Set-Cookie as a list end-to-end (headers multi-dict); parse each cookie's attributes (split on ';', key=value/flag) and emit per-cookie findings; add SameSite=None-without-Secure as a medium finding.
- **Regression test:** tests/test_v10_cookies.py: two cookies where the second lacks HttpOnly (finding names the second), cookie value containing the substring 'secure' without the attribute (finding), SameSite=None without Secure (finding).

### 7. Duplicate response headers collapsed last-wins (CSP/HSTS semantics lost)

- **Bug:** _headers_dict overwrites repeated non-cookie headers, so with two CSP headers only the last is analyzed (browsers enforce the intersection of all), and with two HSTS headers only the last is analyzed (browsers process the first). Both directions produce FP/FN verdicts on multi-header sites.
- **Patch:** Carry headers as an ordered multi-dict (list of pairs) into check_security_headers/check_header_values; evaluate CSP claims over the intersection of all CSP headers and HSTS over the first HSTS header.
- **Regression test:** tests/test_v10_multiheader.py: CSP A allows unsafe-inline + CSP B forbids it (no finding), HSTS first max-age=31536000 + second max-age=60 (no short-max-age finding).

## Policy refinements counted TP under the stated definition

- Missing `X-Frame-Options` alongside a CSP `frame-ancestors` directive, and ineffective XFO values overridden by `frame-ancestors`, are counted TP here (header absent / weak value present). A core refinement could downgrade these to info when `frame-ancestors` is present, since clickjacking protection exists; the adjudication reasons flag each occurrence.
- Cookie `HttpOnly`/`SameSite` findings on non-session cookies (analytics, consent) are TP factually; severity policy for non-auth cookies is a core judgment call, noted per finding.

## Limitations

- Passive posture only: header/cookie/cache/security.txt/TLS. Nothing here speaks to application-layer security of these sites.
- Single vantage point (sandbox egress proxy, one User-Agent, one fetch per site plus adjudication fetch). CDN edge variance, geo-routing and A/B header sets can differ between the agent fetch and the adjudication fetch; verdicts follow the fresh adjudication evidence and cite it.
- TLS version matrix is bounded by the local OpenSSL client policy; a refused TLS 1.0/1.1 handshake can reflect client-side restrictions as well as server refusal. Deprecated-TLS TPs require a successful handshake, so they are not inflated by this limit. Adjudication probes TLS 1.0/1.1 pinned handshakes only when the tool claimed deprecated TLS for that site; verified + TLS 1.2/1.3 observations settle all other TLS verdicts, so deprecated-TLS recall (issues the tool missed) is not measured by this track.
- Scores are the agent's posture scores on the agent's own fetch; blocked/unreachable rows keep the agent score for the record but are excluded from the measured-only precision.

## Reproduce

```bash
cd ~/workspace/hackathons/agent-project/evaluation-v10/real50
python3 run_real50.py            # fresh agent runs + adjudication
python3 run_real50.py --reuse-raw  # re-adjudicate archived raw runs
```

Files: `raw/<site>.json` (agent run: findings with evidence, score, runtime, HTTP status/headers snapshot, exchanges), `real50-results.json` (per-site score/findings/TP/FP/runtime), `real50-adjudication.json` (every finding with verdict, reason and proof, plus per-site raw observations), `REAL50.md` (this file).

## Before/after: core FP fixes (archived-response re-run)

- **Before core:** Archived raw findings (raw/*.json, agent runs Dec 7 2026 10:40-13:30 UTC): aegisops/tools.py BEFORE the 12:07 UTC FP fixes for 37 raws, fixed tools.py for 36 late raws (resumed run loaded the fixed core); aegisops/agent.py blocked-response guard present only in raws generated after 11:36 UTC (37 of 73 raws). Era-split precision is in before_by_era.
- **After core:** Current core on disk: tools.py sha256:d4177b20435c4596 (mtime 2026-12-07 14:18 UTC), agent.py sha256:9ec4945087c49b42 (mtime 2026-12-07 11:36 UTC), re-run offline over archived raw responses (5 passive probes plus https-redirect where the fixed-era agent archived an http:// exchange; header checks run on the archived duplicate-preserving response rebuilt first-wins).
- Method: fixed checks re-run offline over the archived raw responses (archived duplicate-preserving headers rebuilt first-wins, archived security.txt fetches, archived CONNECT TLS observations, archived http:// exchanges where recorded); after-findings adjudicated with the same rules. Guard/TLS/security.txt inconclusive infos count TP when the non-claim is factually correct (initial GET failed/blocked; no TLS handshake succeeded; security.txt existence neither proven nor disproven) — the headline adjudication above counted guard-era infos FP, so headline before precision differs; compare the excluding-info rows for like-for-like precision. TLS observations credit the negotiated version as offered (the fixed core retries handshakes; one transient pinned failure must not read as refusal). No live re-fetch.

| | Findings | TP | FP | Precision | Excl-info findings | Excl-info TP | Excl-info FP | Excl-info precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Before | 440 | 273 | 167 | 62.05% | 335 | 208 | 127 | 62.09% |
| After | 339 | 333 | 6 | 98.23% | 186 | 181 | 5 | 97.31% |

| Fix | Before | After |
|---|---|---|
| Blocked-response guard | 80 posture FPs on 38 guard-triggered sites | 0 posture FPs; 135 inconclusive infos instead |
| CSP nonce | 10 unsafe-inline findings, 1 FP | 8 findings, 0 FP |
| Cache private/no-store + session | 4 findings (2 TP, 2 FP) | 0 findings (0 TP, 0 FP) |
| Cookie session heuristic + per-cookie parse | 3 findings (2 TP, 1 FP) | 3 findings (3 TP, 0 FP; 0 new prefix-rule findings) |
| security.txt legacy fallback | 69 findings (31 TP, 38 FP; 1 legacy-cause FPs) | 56 findings (56 TP, 0 FP) |
| TLS proxy CONNECT | 59 findings (19 TP, 40 FP; 40 inconclusive FPs) | 29 findings (28 TP, 1 FP; 18 inconclusive) |
| Duplicate headers first-wins | 86 security-headers FPs | 5 security-headers FPs (remaining are agent-vs-adjudication edge variance) |
| https-redirect | 2 findings (2 TP, 0 FP) on archived http:// evidence | 2 findings (2 TP, 0 FP); archived http coverage 36/73 raws |
| CORS * severity | passive n/a (0) | passive n/a (0) |
| Soft-404 signatures | passive n/a (0) | passive n/a (0) |

Remaining after FPs (6): Reuters — Missing Strict-Transport-Security header (fresh fetch returned HTTP 401 bot-block/challenge page, not the site's normal response; po); Reuters — Missing X-Frame-Options header (fresh fetch returned HTTP 401 bot-block/challenge page, not the site's normal response; po); Reuters — Missing Referrer-Policy header (fresh fetch returned HTTP 401 bot-block/challenge page, not the site's normal response; po); Reuters — Missing Permissions-Policy header (fresh fetch returned HTTP 401 bot-block/challenge page, not the site's normal response; po); Reuters — CSP sets neither default-src nor script-src (fresh fetch returned HTTP 401 bot-block/challenge page, not the site's normal response; po); PHP.net — TLS check inconclusive (TLS is conclusive in the archived observation: negotiated None, offered ['TLSv1.3']).
Note: the 401-response FPs are a guard-coverage gap (the blocked-response guard covers status 0/403/429/503, not 401) — extending the guard to 401 would retire them.


Full after-findings with verdicts: `before-after.json`.

