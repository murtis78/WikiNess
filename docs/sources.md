# WikiNess Data Sources

## Curated source catalog

`wikiness sources` lists 25 references for vulnerability monitoring, patch
prioritization and coordinated disclosure. It requires neither an existing
database nor a network connection.

| Category | Use |
|---|---|
| `vulnerabilities` | Identify CVEs and reconcile vendor or package identifiers. |
| `prioritization` | Distinguish technical severity, estimated exploitation probability and confirmed exploitation. |
| `advisories` | Confirm affected versions, fixed versions and mitigations with the vendor or CERT. |
| `research` | Read disclosure timelines and supporting analysis. |
| `disclosure` | Find publisher policies and reporting channels. |

```bash
wikiness sources --category advisories
wikiness --json sources --category vulnerabilities
```

In JSON, `sync` names a supported source subcommand for NVD, EPSS or KEV.
A `null` value indicates a manual reference. The field describes connector
availability. It does not report whether the local database was updated.

### Triage workflow

1. Establish the affected product, deployed version and exposure from your inventory.
2. Use NVD to identify the CVE, then review CVSS for severity, EPSS for
   estimated 30-day exploitation probability, and KEV for confirmed exploitation.
3. Use vendor or ecosystem advisories to verify the affected and fixed versions.
   Record the advisory URL and verification date with the remediation decision.

OSV is a candidate for a future package-aware connector. Evaluate package
identity, version ranges, CVE aliases, provenance and overlapping advisories
before adding it to synchronization.

## Sync connectors

## NVD — National Vulnerability Database

- **Provider:** NIST (National Institute of Standards and Technology)
- **URL:** https://nvd.nist.gov/
- **API:** https://services.nvd.nist.gov/rest/json/cves/2.0
- **Data rights.** Credit NIST and preserve source notices. Specific API conditions and third-party rights require review before distributing a snapshot.
- **Data:** CVE identifiers, descriptions, CVSS scores, references, publication dates
- **Rate limits:** 5 requests/30s without API key; 50 requests/30s with `NVD_API_KEY`
- **WikiNess command:** `wikiness sync nvd`

## FIRST EPSS — Exploit Prediction Scoring System

- **Provider:** FIRST (Forum of Incident Response and Security Teams)
- **URL:** https://www.first.org/epss/
- **API:** https://api.first.org/data/v1/epss
- **Data rights.** Preserve notices and credit EPSS in publications and products. See the [terms and scope of redistribution](v2/wn022-sources.md).
- **Data:** Per-CVE probability of exploitation in the next 30 days, percentile rank
- **WikiNess command:** `wikiness sync epss`
- **API scope.** The current command queries every CVE in the local database in batches. Use it only with a small, targeted local selection. FIRST directs bulk users to daily CSV files. [FIRST data access](https://www.first.org/epss/data)

## CISA KEV — Known Exploited Vulnerabilities Catalog

- **Provider:** CISA (Cybersecurity and Infrastructure Security Agency)
- **URL:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **Feed:** https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- **Data rights.** CISA dedicates the KEV database to CC0-1.0. Preserve the provenance of any copy. Linked third-party content and agency marks have separate terms. [CISA license](https://github.com/cisagov/kev-data/blob/develop/LICENSE)
- **Data:** CVEs confirmed to be actively exploited, required remediation actions, due dates, ransomware campaign association
- **WikiNess command:** `wikiness sync kev`
- **Note:** CISA KEV entries that are not yet in the local NVD dataset are inserted as partial records and enriched when NVD is synced

## PoC-in-GitHub — nomi-sec

- **Provider:** nomi-sec (community, open-source, CC0)
- **Repository:** https://github.com/nomi-sec/PoC-in-GitHub
- **Feed:** `https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/<YEAR>/<CVE-ID>.json`
  - `<YEAR>` derived from CVE-ID (e.g. `CVE-2021-44228` → `2021`)
  - HTTP 404 = no PoC known for that CVE (not an error)
- **License:** CC0 1.0 Universal (Public Domain Dedication)
- **Data:** List of public proof-of-concept repositories per CVE; fields used: count of entries
- **Rate limits:** GitHub CDN — no enforced rate limit; 1 GET per CVE at sync time
- **WikiNess command:** `wikiness sync poc`
- **Note:** PoC sync requires CVEs already present in the local database. Enriches existing records only.
- **Auth:** none (keyless, public CDN)

## Priority score formula

```
priority = cvss_score
         + 3.0 if kev == True
         + epss_score * 2.0
         + 1.0 if cvss_severity == CRITICAL
         + 2.0 if public_exploit_available == True
```

All components are visible in `wikiness show` and `wikiness prioritize` output.
