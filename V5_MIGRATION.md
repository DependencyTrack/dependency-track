# Migrating to Dependency-Track v5

> [!WARNING]
> v4 reached end-of-life in December 2026. It no longer receives patches, including security fixes.

Dependency-Track v5 is the successor of v4, previously developed under the codename *Hyades*.
This document records where repositories and container images moved when v5 reached GA, and which tags remain.

## Contents

- [Migrating to v5](#migrating-to-v5)
- [Source repositories](#source-repositories)
- [Container images](#container-images)
- [Tag policy](#tag-policy)
- [Historical artifacts](#historical-artifacts)

## Migrating to v5

> [!WARNING]
> There is no in-place upgrade. v5 runs on its own PostgreSQL cluster and ingests v4 data via an offline,
> one-shot migrator. Plan downtime accordingly.

- [About changes in v5](https://dependencytrack.github.io/docs/next/concepts/changes-in-v5/) for the architectural,
  schema, and configuration deltas.
- [Migrating from v4 to v5](https://dependencytrack.github.io/docs/next/guides/administration/migrating-from-v4/)
  for the step-by-step migrator procedure, prerequisites, and post-migration audit checklist.
- [Rehearsing the v4 migration](https://dependencytrack.github.io/docs/next/tutorials/rehearsing-the-v4-migration/)
  to dry-run against a production copy before scheduling the cutover.
- [Running v4 and v5 in parallel](https://dependencytrack.github.io/docs/next/guides/administration/running-v4-and-v5-in-parallel/)
  for parallel-validation strategies.

## Source repositories

| Before (v4 / pre-GA v5)                     | After (v5 GA onwards)                          |
|---------------------------------------------|------------------------------------------------|
| `DependencyTrack/dependency-track` (v4)     | `DependencyTrack/dependency-track:4.14.x` (v4) |
| `DependencyTrack/frontend` (v4)             | `DependencyTrack/frontend:4.14.x` (v4)         |
| `DependencyTrack/hyades-apiserver` (v5 dev) | `DependencyTrack/dependency-track:main` (v5)   |
| `DependencyTrack/hyades-frontend` (v5 dev)  | `DependencyTrack/frontend:main` (v5)           |

`hyades-apiserver` and `hyades-frontend` are archived and read-only.

## Container images

| Before                                     | After                               |
|--------------------------------------------|-------------------------------------|
| `dependencytrack/hyades-apiserver:<tag>`   | `dependencytrack/apiserver:<tag>`   |
| `ghcr.io/dependencytrack/hyades-apiserver` | `ghcr.io/dependencytrack/apiserver` |
| `dependencytrack/hyades-frontend:<tag>`    | `dependencytrack/frontend:<tag>`    |
| `ghcr.io/dependencytrack/hyades-frontend`  | `ghcr.io/dependencytrack/frontend`  |

v4 images (`dependencytrack/apiserver`, `dependencytrack/frontend`, `dependencytrack/bundled`) kept their names.
Only the pre-GA v5 (`hyades-*`) images were renamed.

> [!NOTE]
> `dependencytrack/bundled` is **v4-only**. There is no v5 equivalent. It stopped receiving updates at v4 EOL.

## Tag policy

`:latest` and `:snapshot` never moved to v5,
so that unpinned v4 deployments would not silently jump to v5 on the next `docker pull`.

| Tag             | Resolves to                                                                       |
|-----------------|-----------------------------------------------------------------------------------|
| `:latest`       | **Abandoned.** Last v4 release. No longer updated, and will be removed later.     |
| `:snapshot`     | **Discontinued.** No longer updated.                                              |
| `:4-snapshot`   | v4 nightly, frozen at v4 EOL.                                                     |
| `:5.x.y`        | Exact v5 release. Immutable.                                                      |
| `:5.x.y-rc.N`   | Exact RC. Immutable.                                                              |
| `:5-snapshot`   | v5 `main` nightly.                                                                |
| `:5.x-snapshot` | v5 `5.x.x` release branch nightly. API server only.                               |

No floating major (`:5`) or minor (`:5.0`) release tags are published.
For production, pin to a digest (`@sha256:...`) or an exact version (`:5.0.0`),
and bump it with Renovate, Dependabot, or equivalent.

## Historical artifacts

> [!WARNING]
> **The `5.0.0` tag exists in two places with different content.** The archived `hyades-apiserver` repo published
> release tags `5.0.0` through `5.6.0` (and `5.7.0-alpha.X`) during pre-GA development. This was a mistake in hindsight.
> v5 GA restarts numbering at `5.0.0` on `dependency-track:main`. The two are **not** the same artifact. Disambiguate
> by repo and registry path:
>
> | Tag     | Source                                                      | Meaning        |
> |---------|-------------------------------------------------------------|----------------|
> | `5.0.0` | `DependencyTrack/hyades-apiserver` (archived)               | Pre-GA, frozen |
> | `5.0.0` | `DependencyTrack/dependency-track` (and `apiserver` images) | v5 GA          |
>
> Pre-GA images and source remain pullable from the archived repo for reference. Do not consume them as v5 GA.
