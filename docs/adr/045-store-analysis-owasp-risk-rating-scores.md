| Status   | Date       | Author(s)                                  |
|:---------|:-----------|:-------------------------------------------|
| Proposed | 2026-12-02 | [@fahedouch](https://github.com/fahedouch) |

## Context

An analysis can override the OWASP Risk Rating of a finding, for example when a VEX document
carries a rating with the `OWASP` method. The analysis stores this rating as a vector and a single score.
Findings, notifications and policy evaluation expose three scores instead: likelihood,
technical impact and business impact. Until now, they returned the single score in all three fields.
[#7543] reports this defect.

The three scores can be computed from the vector at any time. Computing them when they are read
would need no schema change, but the database could then not filter or sort by them.
Severity went through a similar change in 4.x. It was derived, and could then only be displayed.
[#7543] settled on storing the scores instead of deriving them on read.

## Decision

We will add three nullable numeric columns to the analysis table, for the likelihood,
technical impact and business impact scores. They are named like the matching columns of the vulnerability table.

The API server fills them whenever it writes the OWASP vector of an analysis. It uses the same calculator
library, and the same call, as it already does for the OWASP vector of a vulnerability.
A write that supplies an unchanged vector derives them again, but changes them only when their values differ.

A migration fills the columns for existing analyses. [ADR 020](./020-flyway-migrations.md) keeps
migrations to plain SQL, so the backfill cannot call the calculator. It mirrors version 1.0.1
of the calculator in SQL instead. A regular expression accepts only the options the methodology defines
for each of the 16 factors. The averages of factors 1 to 8, 9 to 12 and 13 to 16 give the three scores.

The columns stay NULL when the analysis has no vector, or a vector the calculator rejects.
The single score is still stored and returned, but it is not copied into the three columns.
One total cannot provide three independent scores.

## Consequences

Findings, notifications and policy evaluation now show the real scores of an analysis.
The scores are also stored in a form the database can filter and sort by.

Analyses with only a score, or with a rejected vector, now show no scores in the three fields.
Before, they showed the single score three times. Clients will see this change.
It affects every vector from tools that write factor values outside the methodology's options.

The backfill is one `UPDATE` over the whole analysis table, in one transaction.
It writes only rows with a valid vector. Its run time and write volume on large tables have not been measured.

During a rolling upgrade, a node still on the previous version writes the vector of an analysis but not its scores.
The analysis can then hold the scores of its previous vector, or none, until the next write that supplies the vector.
Importing the VEX document again is such a write.
A vulnerability policy writes only when its outcome changes, so an analysis it applies recovers at its next change.

Exporting the analysis rating in VEX documents is not part of this decision. It is left for a separate issue.

[#7543]: https://github.com/DependencyTrack/dependency-track/issues/7543
