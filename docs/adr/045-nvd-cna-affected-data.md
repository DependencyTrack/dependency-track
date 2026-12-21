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

Snapshots of the NVD modified feed show the scale of the gap:

| Measure | Value | Snapshot |
|:--|:--|:--|
| CVEs in feed | 9,971 | 2026-12-18 |
| CVEs with `affected` | 9,922 | 2026-12-18 |
| CVEs with `configurations` | 1,567 | 2026-12-18 |
| CVEs with `affected` but no `configurations` | 8,355 | 2026-12-18 |
| CNA entries with CPEs in CVEs without `configurations` | 9,833 | 2026-12-21 |
| CNA entries where all CPEs use wildcard versions (`*` or `-`) | 1,690 | 2026-12-21 |
| CNA entries where a CPE carries a concrete version (7,977 from Red Hat) | 8,143 | 2026-12-21 |

Even when NIST publishes `configurations`, its ranges are sometimes much coarser than the CNA's.
For example, in [CVE-2026-46054], NIST says the Linux kernel is affected from 4.19 up to 7.0.4, while the Linux CNA lists fixes in 6.6.144, 6.12.95, 6.18.38, and 7.0.4.
Dependency-Track therefore flags fixed kernels such as 6.6.161.

Most CNA products do not list a CPE.
In the NVD modified feed on 2026-12-21, 1,259 CVEs have `configurations`.
In those CVEs, 106 CNA products list a CPE that NIST also lists, and 7,230 list no CPE.
Matching by vendor name alone is ambiguous for most of them, as Microsoft alone has 6,572 products without CPEs.
The unambiguous case, where NIST lists exactly one product of the CNA's vendor and the CNA has exactly one usable product of that vendor without a CPE, applies to 562 products in 522 CVEs.

### Possible Solutions

#### A: Use CNA `affected` data from NVD feeds

Parse the `affected` field from the NVD feeds that Dependency-Track already downloads, and use the CNA's entries both as a fallback when a CVE has no NIST `configurations` and to refine existing NIST ranges.

Pros:

* Reuses the existing NVD feeds and mirror schedule with no new external dependency.
* Keeps the Bill of Vulnerabilities (BOV) format, database schema, and matching engine unchanged.
* Covers both missing NIST analyses and overly coarse NIST ranges with the same parsing and version rules.

Cons:

* Fallback only helps for CVEs where the CNA includes CPEs.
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
* Coarse NIST ranges keep producing false positives on fixed branches even when the CNA published exact fixes.

### Possible Solutions for Narrowing NIST Ranges

#### Intersect NIST and CNA ranges

Keep only the versions that both NIST and the CNA mark as affected.

Pros:

* Never adds findings beyond NIST's range.
* Limits the damage of a wrong pairing, because it can only drop versions within the paired product and falls back to NIST when the intersection is empty.

Cons:

* Cannot report versions that NIST missed, even when the CNA marks them as affected.

#### Replace NIST ranges with CNA ranges

Drop the NIST range for a paired product and emit the CNA's affected ranges instead.

Pros:

* Can report affected versions that NIST missed, such as backports to older branches.

Cons:

* Trusts a possibly wrong pairing fully, which can introduce false positives or discard valid NIST ranges.

## Decision

We will choose option A for missing configurations and intersection for existing configurations in the [NVD vulnerability data source] module.

* When a CVE has no NIST `configurations`, use the CNA's `affected` data as a fallback to build affected components.
* When NIST `configurations` is present, narrow each NIST range to the versions that the CNA also marks as affected by taking their intersection.
  Findings can only disappear, never appear beyond NIST's range.
* Pair a NIST CPE with a CNA product when the CNA lists a wildcard CPE for the same vendor and product, or otherwise only when NIST lists exactly one product of the CNA's vendor and the CNA has exactly one usable product of that vendor without a CPE.
* Keep the NIST range unchanged when the pairing is ambiguous, the CNA data is not usable, the CPE version is `-` (not applicable), or the intersection is empty.
* Use only the CNA's block, where the provider identifier matches the record's source identifier.
  Ignore ADP blocks.
* For the fallback, use only CPEs whose version is `*` (any) or `-` (not applicable), converting CPE 2.2 URIs to CPE 2.3 format.
  A `-` CPE is emitted only when the product's version data marks all versions as affected.
  Skip entries without CPEs, and skip CPEs that carry a concrete version, such as Red Hat's versioned platform CPEs, because those versions describe the platform rather than the affected package.
* Interpret CVE JSON 5 version statements into affected version ranges.
  Start from the default status, subtract `unaffected` and `unknown` ranges, and add `affected` ranges so explicit `affected` statements win on overlap.
  Expand wildcard upper bounds, apply status changes within ranges, and treat missing `versions` with an `affected` default status as all versions affected.
  Skip a product if any entry uses `git` commit ranges or if any bound is not a valid version string.
* Do not add a configuration setting to opt out.
  NIST analysis lags behind while CNA data is already published, and the findings that appear are real exposures that users need to assess.
  An opt-out setting would also need a separate re-mirror whenever it is turned on, or previously mirrored CVEs would stay empty.
* Reset the NVD mirror watermark and feed checksums once with a database migration so already mirrored CVEs are re-read and converted with both the fallback and narrowing.
* Keep vulnerability attribution as `NVD`, and reuse the existing BOV format, persistence schema, and matcher without changes, following [ADR 039].

Out of scope for this decision, and left for possible follow-up work:

* Mapping CNA vendor or product names to CPEs when no CPE is listed.
* Linux kernel CVEs without NIST `configurations`, which need a mapping from the CNA's vendor and product names to the kernel CPE, planned as a separate change.

## Consequences

* Many more CVEs without NIST analysis become matchable for CPE-identified components.
* Fewer false positives occur for CVEs where the CNA publishes per-branch fixes, such as Linux kernel stable branches.
* The modified feed changes daily, and on 2026-12-21 it contained 9,693 records, all of which converted without errors.
  In that run, narrowing changed 113 CVEs and the fallback produced affected components for 671 CVEs.
* No changes are needed to the database schema, the BOV format, or the matching engine.
* Existing installations will see a one-time surge of new findings after upgrading.
  This can trigger new-vulnerability notifications, policy violations, and CI gate failures within one analysis cycle.
  Release notes must warn administrators so they can prepare or pause noisy notification rules for the first day.
* Findings for fixed versions disappear on the first analysis after the re-mirror.
  This is intended, but it changes existing results.
* The first NVD mirror run after upgrading re-downloads all yearly NVD feeds once, which is 251 MB compressed and 2,988 MB uncompressed as measured on 2026-12-21.
* CNA data is not checked by NIST, and custom version formats are compared as generic versions.
  Conversion quality depends on how accurately each CNA populates its CVE JSON 5 entries.
* Versions that only the CNA marks as affected, for example backports to older stable branches, are still not reported when NIST does not list them.
* Wrong pairings are limited by the strict pairing rules and by intersection, but cannot be ruled out completely.
* Attribution stays `NVD`, so users cannot tell from the source field alone whether a CVE's affected ranges came from NIST or from the CNA.
* Findings for a CVE can change or disappear once NIST later analyses it, because NIST's `configurations` replace the fallback ranges on the next mirror run.
* Installations using a custom NVD mirror that strips the `affected` field get no benefit from the fallback or narrowing, but continue to work as before.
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
