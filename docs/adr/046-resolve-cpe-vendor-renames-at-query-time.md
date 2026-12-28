| Status   | Date       | Author(s)                                          |
|:---------|:-----------|:---------------------------------------------------|
| Proposed | 2026-12-28 | [@mattmuldoon48](https://github.com/mattmuldoon48) |

## Context

A vendor rename can split the vulnerability history of a single release.
The National Vulnerability Database (NVD) replaced the Common Platform
Enumeration (CPE) name for [Mbed TLS 2.28.8] under `arm` with one under
`trustedfirmware`. [Issue 6494] reports 16 vulnerability records under the
old name and two under the new one. Either name in the software bill of
materials (SBOM) leaves out part of that history.

The NVD updates its CPE Dictionary independently of its vulnerability records.
A replacement may also change the product or split one name into several.
Treating two vendors as interchangeable across their product lines would
create false matches.

### Possible Solutions

#### Expand affected products when importing vulnerabilities

* The analyzer can keep its current queries.
* A dictionary correction requires finding and rebuilding affected
  criteria, even when the underlying vulnerability records have not changed.

#### Resolve vendor renames during analysis

* One dictionary refresh can correct matches across existing
  records. The original SBOM and the source criteria stay intact.
* The analyzer needs an indexed lookup and may evaluate more
  criteria for components with a rename.

## Decision

We will resolve vendor renames during analysis using a local copy of the
deprecation links, as suggested in the [maintainer's review].

### Which names qualify

We will start with one-to-one vendor renames. We will read the dictionary's
[`deprecatedBy` links][replacement links] between full CPE names. Both names
must have concrete vendors, products and versions. Only the vendor may
change. All other parsed attributes must be equal. For this check, `*`
equals only `*`, and `-` equals only `-`.

We will follow a chain of renames only if it ends at a current name.
Each deprecated name must have exactly one replacement. Each name,
including the current one, may have at most one predecessor. We will
count distinct links before filtering by attribute. Otherwise, a split
could look like a one-to-one rename. If a chain branches, merges, loops,
has a missing endpoint or changes another attribute, we will use only
the original name for every member of that chain.

### Refresh the dictionary independently

The [API server][apiserver] will schedule one refresh per cluster using
the existing scheduler and a single [durable workflow][dex] as described
in [ADR 027]. This is reference data. It has no vulnerability records to
publish through the extension point in [ADR 010].

The mirror will be off by default. Operators can select the public
[CPE Dictionary 2.0 JSON feed][NVD feeds] or a private mirror. The job
will use only the configured source. It will skip an unchanged feed and
stream a changed feed in bounded batches, checking for interruption
between batches. A [Flyway migration][ADR 020] will add storage in
PostgreSQL for the deprecation links and refresh metadata.

We will read the same local download twice. The first pass will stage
the links and check the uncompressed size and checksum against the feed
metadata. The second pass will check that each referenced name exists
and whether it is current. This works even when a replacement appears
before the deprecated name, without keeping the full dictionary in the
database.

For each eligible chain, we will store one row per member with a shared
chain ID. Indexes on the full normalized name and on the chain ID let us
find all members from either end without storing every possible pair.

We will publish the completed snapshot and its feed checksum in one
transaction only if the active snapshot has not changed since the job
started. This prevents an older job from overwriting a newer result.
Removed links disappear at publication. A failed or interrupted refresh
leaves the last good snapshot and checksum in place.

### Match the original component

The [internal analyzer] will look up distinct full CPE names in batches
on its configured database, which may be a read replica. It will read all
rename groups for one invocation in a single read-only, repeatable-read
transaction, then release the transaction before matching. Components
without a CPE need no lookup. Analysis makes no calls to NVD.

For each component, we will keep its original name and try every other name
in the same chain, in either direction. We will use each name both to find
candidate criteria by part, vendor and product and to check the full CPE
against those criteria. A rename for one version cannot apply to another
version just because they share a product.

Existing version range checks, rejected-record filtering and package URL
(PURL) matching stay in place. All matches retain the original component ID.
The analyzer will continue to report each component and internal vulnerability
ID pair once, even if both names and the PURL match.

### How we will verify the change

We will use a fixed fixture based on [Issue 6494]. Both names for
`mbed_tls` 2.28.8 must produce the same 18 distinct findings. A second
version in the same batch without a rename must keep its original results.
We will also test a three-name chain, a split, a merge, a cycle, a product
change and a finding matched via both CPE and PURL. A version outside
the affected range must still be excluded. A refresh during a lookup
must yield one complete snapshot across all batches. A failed checksum
check must leave both the active snapshot and its checksum unchanged.

## Consequences

Users see updated findings on the next analysis that can read the new
snapshot. A replica may lag behind the primary. A refresh does not trigger
a portfolio scan or require a new SBOM. Before the first successful import,
matching works as it does today. Pausing refreshes keeps the last published
snapshot in use. Ambiguous replacements and releases without an exact
dictionary link can still miss historical records.

If a lookup fails, the internal analyzer will use its existing retry
and failure handling. Returning a successful partial result could cause
reconciliation to withdraw findings that depended on a rename.

Operators need space for the download and both snapshots during a refresh.
The second pass adds work only when the feed changes. We will discard
superseded and abandoned snapshots and report the last successful refresh
time and the number of skipped chains. This lets operators distinguish a
stale mirror from a dictionary that lacks a usable rename.

[Mbed TLS 2.28.8]: https://nvd.nist.gov/products/cpe/detail/42b73280-3e9d-4a00-9e34-79ba59f87b9f
[Issue 6494]: https://github.com/DependencyTrack/dependency-track/issues/6494
[maintainer's review]: https://github.com/DependencyTrack/dependency-track/issues/6494#issuecomment-4778327081
[replacement links]: https://nvd.nist.gov/developers/products
[NVD feeds]: https://nvd.nist.gov/vuln/data-feeds#divJson20Feeds
[apiserver]: ../../apiserver/
[dex]: ../../dex/
[internal analyzer]: ../../vuln-analysis/internal/
[ADR 010]: ./010-vulnerability-datasource-extension-point.md
[ADR 020]: ./020-flyway-migrations.md
[ADR 027]: ./027-remove-legacy-eventing-system.md
