| Status   | Date       | Author(s)                              |
|:---------|:-----------|:---------------------------------------|
| Proposed | 2026-12-21 | [@Nihad74](https://github.com/Nihad74) |

## Context

Dependency-Track mirrors vulnerability records from the National Vulnerability Database (NVD) and builds affected version ranges only from NIST's Common Platform Enumeration (CPE) analysis in the `configurations` field.
NVD feed records also contain an `affected` field.
It carries per-product version statements published in CVE JSON 5 format by the CVE Numbering Authority (CNA) and by Authorized Data Publishers (ADPs).
Dependency-Track currently drops the `affected` field during parsing because its NVD client library does not model it.

NIST moved to [risk-based prioritization] in April 2026.
Since then, many CVEs do not receive `configurations` from NIST.
Without `configurations`, Dependency-Track stores the CVE with no affected components and cannot match it against any project component.
Users have raised this gap in [#8099], [Discussion #8054], [#3390], and [#1563].

A snapshot of the NVD modified feed taken on 2026-12-18 and 2026-12-21 shows the scale of the gap:

| Measure | Value |
|:--|:--|
| CVEs in feed | 9,971 |
| CVEs with `affected` | 9,922 |
| CVEs with `configurations` | 1,567 |
| CVEs with `affected` but no `configurations` | 8,355 |
| CNA entries with CPEs in CVEs without `configurations` | 9,833 |
| CNA entries where all CPEs use wildcard versions (`*` or `-`) | 1,690 |
| CNA entries where a CPE carries a concrete version (7,977 from Red Hat) | 8,143 |

### Possible Solutions

#### A: Use CNA `affected` data from NVD feeds as a fallback

Parse the `affected` field from the NVD feeds that Dependency-Track already downloads, and use the CNA's entries to build affected ranges whenever a CVE has no NIST `configurations`.

Pros:

* Reuses the existing NVD feeds and mirror schedule with no new external dependency.
* Keeps the Bill of Vulnerabilities (BOV) format, database schema, and matching engine unchanged.
* Automatically falls back to NIST data as soon as NIST publishes `configurations` for a CVE.

Cons:

* Only helps for CVEs where the CNA includes CPEs.
* CNA data is not reviewed by NIST, and CNAs use varied version schemes.

#### B: Integrate cve.org as a new vulnerability data source

Add a new vulnerability data source module that mirrors the CVE JSON 5 repository (`cvelistV5`) directly from cve.org.

Pros:

* Reads CNA data directly from the upstream source without depending on NVD feeds.
* Gives CVE JSON 5 records their own source identity.

Cons:

* Adds a new external integration to operate, mirror, and maintain.
* Duplicates vulnerability records that NVD already copies into its feeds.
* Creates source-precedence conflicts with NVD records for the same CVE.

#### C: Do nothing and wait for NIST

Keep reading only NIST `configurations` and ignore the `affected` field.

Pros:

* No implementation or maintenance effort.
* No risk of unexpected findings from unreviewed CNA data.

Cons:

* Most new CVEs without NIST `configurations` remain unmatchable in Dependency-Track.
* Real exposures go unreported even though structured CNA version data is already present in the feeds.

## Decision

We will choose option A and use the CNA's `affected` data from the NVD feeds as a fallback in the [NVD vulnerability data source] module.

* Use the CNA's `affected` data only when a CVE has no NIST `configurations`.
  When `configurations` is present, NIST data always takes precedence.
* Use only the CNA's block, where the provider identifier matches the record's source identifier.
  Ignore ADP blocks.
* Use only CPEs whose version is `*` (any) or `-` (not applicable), converting CPE 2.2 URIs to CPE 2.3 format.
  A `-` CPE is emitted only when the product's version data marks all versions as affected.
  Skip entries without CPEs, and skip CPEs that carry a concrete version, such as Red Hat's versioned platform CPEs, because those versions describe the platform rather than the affected package.
* Interpret CVE JSON 5 version statements into affected version ranges.
  Start from the default status, subtract `unaffected` and `unknown` ranges, and add `affected` ranges so explicit `affected` statements win on overlap.
  Expand wildcard upper bounds, apply status changes within ranges, and treat missing `versions` with an `affected` default status as all versions affected.
  Skip a product if any entry uses `git` commit ranges or if any bound is not a valid version string.
* Do not add a configuration setting to opt out.
  NIST analysis lags behind while CNA data is already published, and the findings that appear are real exposures that users need to assess.
  An opt-out setting would also need a separate re-mirror whenever it is turned on, or previously mirrored CVEs would stay empty.
* Reset the NVD mirror watermark and feed checksums once with a database migration so already mirrored CVEs are re-read and converted with the fallback.
* Keep vulnerability attribution as `NVD`, and reuse the existing BOV format, persistence schema, and matcher without changes, following [ADR 039].

Out of scope for this decision, and left for possible follow-up work:

* Letting CNA data narrow coarser NIST ranges to reduce false positives, such as in [CVE-2026-46054].
* Mapping CNA vendor or product names to CPEs when no CPE is listed.

## Consequences

* Many more CVEs without NIST analysis become matchable for CPE-identified components.
* No changes are needed to the database schema, the BOV format, or the matching engine.
* Existing installations will see a one-time surge of new findings after upgrading.
  This can trigger new-vulnerability notifications, policy violations, and CI gate failures within one analysis cycle.
  Release notes must warn administrators so they can prepare or pause noisy notification rules for the first day.
* The first NVD mirror run after upgrading re-downloads all yearly NVD feeds once, which is 251 MB compressed and 2,988 MB uncompressed as measured on 2026-12-21.
* CNA data is not checked by NIST, and custom version formats are compared as generic versions.
  Conversion quality depends on how accurately each CNA populates its CVE JSON 5 entries.
* Attribution stays `NVD`, so users cannot tell from the source field alone whether a CVE's affected ranges came from NIST or from the CNA.
* Findings for a CVE can change or disappear once NIST later analyses it, because NIST's `configurations` replace the CNA-derived ranges on the next mirror run.
* Installations using a custom NVD mirror that strips the `affected` field get no benefit from the fallback, but continue to work as before.
* Existing audit decisions and comments are not affected.
  Findings that stop matching are deactivated rather than deleted, and keep their audit history if they are reactivated later.

[#1563]: https://github.com/DependencyTrack/dependency-track/issues/1563
[#3390]: https://github.com/DependencyTrack/dependency-track/issues/3390
[#8099]: https://github.com/DependencyTrack/dependency-track/issues/8099
[ADR 039]: ./039-jvn-vulnerability-data-source.md
[CVE-2026-46054]: https://nvd.nist.gov/vuln/detail/cve-2026-46054
[Discussion #8054]: https://github.com/DependencyTrack/dependency-track/discussions/8054
[NVD vulnerability data source]: ../../vuln-data-source/nvd
[risk-based prioritization]: https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
