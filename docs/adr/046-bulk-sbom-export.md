| Status   | Date       | Author(s)                                    |
|:---------|:-----------|:---------------------------------------------|
| Proposed | 2026-12-07 | [@AgnellusX1](https://github.com/AgnellusX1) |

## Context

Users can export the SBOM of one project at a time. The API v1 endpoint `/api/v1/bom/cyclonedx/project/{uuid}`
builds the CycloneDX document for that project and streams it in the HTTP response.
The frontend offers this through the *Export Project* dialog on the project page,
where users choose the type, the format and the CycloneDX version.

There is no way to export the SBOMs of several projects, or of the whole portfolio, in one operation.
Users who need this today write scripts that call the single-project endpoint once per project.
Common reasons are audits, handing SBOMs to customers or regulators, backups,
and moving data to other tools.

A bulk export must work at the scale we observe in real deployments.
Portfolios reach 100k projects and tens of millions of components.
Single BOMs reach 200 MB uncompressed in extreme cases.
Exporting a full portfolio of that size can take hours and produce gigabytes of data,
even when compressed.

The existing export code is not built for this. It loads all components of a project into memory,
builds the complete document, and only then writes it.
That is acceptable for one project per request. It is not acceptable for many projects in one process,
or for very large single projects.

Three further constraints apply:

* The export must respect [portfolio access control][PAC]. A principal must only receive SBOMs
  of projects they can access.
* Long-running work must survive restarts, run correctly in a cluster with several instances,
  and react to interrupts ([interruptibility][INTERRUPTIBILITY]).
* The export must not starve core processing, such as BOM imports and vulnerability analysis,
  of database capacity.

### Possible Solutions

#### A: Synchronous streaming endpoint

Add an endpoint that streams a ZIP archive of all selected SBOMs directly in the HTTP response.

*Pro*:

1. No new tables or background work.
2. Simple to use from scripts.

*Con*:

1. A large export keeps one HTTP request open for hours. Proxies, load balancers and clients time out.
2. If the connection drops, all progress is lost and the export starts again from the beginning.
3. It holds a request thread and a database connection for the whole duration.
4. There is no way to report progress, and no limit on how many exports run at the same time.

#### B: Client-side loop over the existing endpoint

Let the frontend call the single-project endpoint once per selected project and build the archive in the browser.

*Pro*:

1. No changes to the API server.

*Con*:

1. 100k projects means 100k HTTP requests from one browser tab.
2. The browser must hold the archive in memory, which fails for large portfolios.
3. Closing the tab loses all progress.
4. API clients other than the frontend gain nothing.

#### C: Asynchronous export runs

The client creates an export. The API server records it, resolves the selection, and produces the
SBOMs in the background as a durable workflow ([ADR 002]). Each SBOM is written to file storage ([ADR 004]).
The client polls the status of the export and downloads the result when it is ready.

*Pro*:

1. Survives restarts and works across cluster nodes, because state lives in the database.
2. Progress is visible, and work is retried in small batches instead of starting over.
3. Load on the database is controlled, because exports run in batches with a limited concurrency.
4. Follows patterns that already exist, such as BOM import (file storage plus workflow)
   and data source mirror runs (create a run, then poll its status).

*Con*:

1. New tables, a schema migration, and a cleanup task.
2. Export files use storage until they expire. Operators must size file storage for it.
3. More moving parts than option A.

#### D: One combined SBOM for the whole selection

Produce a single CycloneDX document that contains all selected projects as nested components.

*Pro*:

1. One file instead of many.

*Con*:

1. The document becomes very large. Most SBOM tools cannot open documents of several gigabytes.
2. It mixes projects that are independent of each other, and loses the per-project metadata
   that users rely on.

## Decision

We will implement option **C**: asynchronous SBOM export runs.

### API

We will add an `sbom-exports` resource to API v2. It is specified first in the OpenAPI specification,
following [ADR 007] and [ADR 019].

* Creating an export accepts a *selection* and *options*, and returns `202 Accepted`
  with a `Location` header that points to the new export.
* Reading an export returns its status, its progress (projects done, failed and total),
  and the size of the result once it is complete.
* Listing exports returns the exports of the calling principal, with the usual pagination.
* Downloading the content of a completed export streams a ZIP archive.
* Deleting an export cancels it if it is still running, and removes its files.

The selection is one of the following:

* **Explicit projects.** A list of project UUIDs, capped per request, for example at 1000.
* **Filter.** The same filter fields that `GET /projects` already supports, such as name, tags,
  classifier, latest version only, and active state. An empty filter means the whole portfolio
  that the principal can access.

Filters make it possible to export very large selections without sending every UUID.
In the frontend, selecting all rows of a paginated table only selects the visible page,
so "everything that matches the current filters" is the option that covers large portfolios.

The options are the output format (CycloneDX JSON or XML, or CSV), the CycloneDX specification version,
and the variant (inventory, inventory with vulnerabilities, or VDR). Apart from CSV, these match the options
of the existing single-project export.

CSV is for users who work with the inventory in a spreadsheet or load it into other tools.
A CSV export produces one combined table with a row per component of every exported project.
Each row carries the project's UUID, name and version, followed by the component's identity,
type, scope, package URL, CPE, licenses, SHA-256 hash, supplier and author.
With vulnerabilities, each row also lists the IDs and the number of the vulnerabilities that affect the component.
Like the project's metrics, these leave out suppressed findings.
CSV has no specification version, and offers no VDR variant, because a VDR is a CycloneDX document.
The database enforces both rules.
Component data comes from uploaded SBOMs, so values that a spreadsheet would run as a formula
are prefixed with `'`, to prevent CSV injection. Values that contain `;` are quoted,
because spreadsheets in many locales split fields at `;`.
The file starts with a UTF-8 byte order mark, so that spreadsheets read non-ASCII names correctly.

### Permissions and access control

Creating an export requires `VIEW_PORTFOLIO`, the same as the existing single-project export.
The variants that contain vulnerability data additionally require one of the vulnerability permissions
that the single-project export requires today.

Portfolio access control is applied when the selection is resolved.
Projects the principal cannot access are never part of the export.
Only the principal that created an export can read, download or delete it.

### Persistence

We will add two tables to the main schema:

* One row per export. It holds the owner, the options, the status, progress counters,
  timestamps, the expiry time, and a failure reason.
* One row per project in an export. It holds the project's ID, UUID, name and version,
  the outcome for that project, and the reference to its file in file storage.

We cannot rely on the workflow run alone for this state. Workflow runs are deleted after a retention period
(one day by default), and a resolved selection of 100k projects is too large to pass around as a workflow argument.

The owner of an export is either a user, which includes service accounts, or a team API key.
When the owner is deleted, the export is not deleted with it. Its rows are the only references
to its files, so the owner is set to null instead, and the cleanup task deletes the export and its files.

The per-project rows have no foreign key to the project table on purpose.
A project that is deleted while the export runs must stay visible as *skipped*.

### Selection

The selection is resolved when the export is created, in the same transaction that creates the export.
One `INSERT ... SELECT` statement copies the matching projects into the per-project table.
It applies portfolio access control with the principal of the request.
This must happen in the request, because background work runs without a principal,
and access control would not apply there.

A single statement keeps this fast even for 100k projects, and the request fails before anything is queued
when the selection is empty, or when explicitly given projects do not exist or are not accessible.

### Workflow

Each export is one `export-sboms` workflow run. It processes the projects of the export in batches
of 100 projects per activity. For each project, it builds the SBOM and stores it in file storage,
which compresses it. For CSV, it stores the project's rows instead, without a header. It records the file reference and the outcome in the per-project table,
one batch at a time.

Batches are small so that each activity stays well within the execution timeout from [ADR 034].
After 50 batches, the run continues as new, so that its history stays small for very large exports.
A batch is safe to retry. A retry only processes projects that are still pending,
and a project's file name is stable, so a retried project overwrites its earlier file.
The work checks for interrupts once per project.

A project that is deleted while the export runs is skipped and counted as skipped, not as failed.
A project whose SBOM cannot be built is recorded with its error, and the export continues.
Problems with file storage or the database fail the batch, so that it is retried.
When a batch fails for good, the export is marked as *failed* instead of being left running.
The final status is *completed*, *completed with errors*, or *failed*.

All export runs share one concurrency key, so only one export runs at a time in the cluster.
Other exports wait in the *queued* state. Export runs use a lower priority than BOM imports.
A principal can have at most one queued or running export. A unique partial index enforces this
in the database, so concurrent requests cannot get around it. Creating another one returns `409 Conflict`.

```mermaid
flowchart LR
    A["POST /sbom-exports"] --> B["Resolve selection<br/>(one statement, access control)"]
    B --> C["Export row: queued"]
    C --> D["Export batch<br/>(build, store)"]
    D -->|more batches| D
    D --> E["Export row: completed"]
    E --> F["GET .../content<br/>streams ZIP"]
    E --> G["Cleanup task<br/>after expiry"]
```

### Download

The download streams a ZIP archive that is built on the fly from the stored files.
The API server never holds the whole archive in memory or on disk.
For CycloneDX formats, each project is one entry in the archive, named after the project name, version and UUID.
For CSV, the archive holds one `components.csv`: the header once, followed by the stored rows of each project in turn.
The archive also contains a manifest. The manifest lists every project in the export with its outcome,
so users can see what was skipped or failed.

### Retention

An export expires a configurable time after it completes. The default is 24 hours.
A scheduled maintenance task deletes expired exports and their files.
Deleting an export through the API does the same immediately. It also cancels the export if it is still running.
The retention is set with `dt.sbom-export.retention-ms`.

### Memory for large projects

At first, each project is built with the existing export logic.
Memory use is then bounded by the largest single project, not by the size of the selection.
This is the same memory use as the single-project endpoint has today.

As a second step, we will add a streaming SBOM writer. It reads components, services and dependencies
of a project page by page and writes them out directly, so memory use no longer grows with project size.
The bulk export will use it first. Moving the single-project endpoint to it can follow.

### Frontend

The frontend lives in a separate repository and follows its existing design and components.

* The project list gains row selection and an *Export SBOMs* action.
  The action exports either the selected projects, or all projects that match the current filters.
* A dialog based on the existing *Export Project* dialog lets the user choose the type, the format
  and, for CycloneDX formats, the CycloneDX version.
* A list of the user's exports shows status, progress, expiry and a download link.

### Out of scope

* SPDX output.
* One CSV file per project, and CSV tables of services or dependencies.
* VEX documents. They have their own endpoint today and can be added to bulk export later.
* Scheduled or recurring exports.
* Pushing exports to external destinations, such as a customer's object storage.
* Exporting data that is not an SBOM, such as findings or metrics.
* Changing the behaviour of the existing single-project endpoint.

## Consequences

Users can export the SBOMs of any selection, up to the whole portfolio, from the UI and from the API.
The export keeps working across restarts and in clusters, and shows progress while it runs.
Memory use of the API server does not grow with the size of the selection.

Load on the database stays controlled. Only one export runs at a time, it reads in batches,
and it yields to BOM imports and analyses. The other side of this is that a full export of a large portfolio
can take hours, and a queued export waits until the running one completes.

Each project's SBOM is consistent on its own. The archive as a whole is not a point-in-time snapshot of the portfolio.
A project that changes during the export is exported in the state it has when its batch runs.
A true snapshot would need one database transaction that is open for hours, which is not acceptable.
The manifest records when each project was exported.

The change adds two tables, a database migration, a workflow, a maintenance task, and a new API resource
to maintain. Export files use file storage until they expire.
Operators with large portfolios should size their storage for it, and may prefer S3-compatible storage.

The frontend work happens in a second repository. Both changes need to be released together
for the feature to be usable from the UI. The API is usable on its own.

Until the streaming writer exists, very large single projects need as much memory as they do
with the single-project endpoint today.

[ADR 002]: ./002-workflow-orchestration.md
[ADR 004]: ./004-file-storage-plugin.md
[ADR 007]: ./007-spec-first-rest-api-v2.md
[ADR 019]: ./019-openapi-spec-layout.md
[ADR 034]: ./034-auto-heartbeat-activity-locks.md
[INTERRUPTIBILITY]: ../INTERRUPTIBILITY.md
[PAC]: ../PORTFOLIO_ACCESS_CONTROL.md
