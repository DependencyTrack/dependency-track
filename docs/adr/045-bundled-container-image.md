| Status   | Date       | Author(s)                                          |
|:---------|:-----------|:---------------------------------------------------|
| Proposed | 2026-12-17 | [@AurimassKl](https://github.com/AurimassKl)       |

## Context

Dependency-Track ships as separate container images: the API server and the frontend.
It also needs a PostgreSQL database. This split allows flexible and scalable deployments.
However, it makes a quick start harder. A user must set up Docker Compose, Kubernetes, or similar,
just to see the application or to test an integration against it.

Two groups of users are affected the most:

* Developers who build integrations, such as CI plugins or SBOM tooling. They want to start
  Dependency-Track in their own tests, typically with [Testcontainers], and they want a single container for that.
* People who run demos or evaluate the product. For them, one `docker run` command is much easier
  than a Compose file.

Such an image must start without configuration, and use little memory and CPU so that it runs on CI
runners and laptops. It must only contain software under licenses that are approved by the
Open Source Initiative (OSI). Because it puts all services into one container,
it must clearly say that it is not for production use.

### Possible Solutions

#### A: Docker Compose file only

Publish a Compose file instead of a new image.

* Pro: No new artifact to build, publish, and maintain.
* Con: Testcontainers users must manage several containers and a network.
* Con: Does not meet the "single container" goal.

#### B: Bundle image with a process supervisor (s6-overlay, supervisord)

* Pro: Supervisors handle restarts, logging, and dependencies between services.
* Con: Adds a dependency and its configuration format. Restarting crashed services is not wanted,
  because tests should fail fast.

#### C: Bundle image with a small shell entrypoint

A shell script under `tini` starts PostgreSQL, the API server, and nginx. It stops everything when
one of them exits.

* Pro: No new dependency. The behavior is easy to read in one file.
* Con: Limited supervision features. This is acceptable for the intended use.

## Decision

We will publish a new image, `ghcr.io/dependencytrack/bundle`, built with option C.

* The image is built from the same build artifacts as the `apiserver` image. It copies the frontend files
  from the `frontend` image of the same version.
* nginx serves the frontend and proxies `/api` to the API server on a single port, `8080`.
  The frontend calls the API on its own origin, so the image works behind any port mapping.
* PostgreSQL is compiled from source with all optional libraries disabled. The Alpine package links
  against LDAP and Cyrus SASL. The license of Cyrus SASL is not OSI-approved.
* The JVM, the connection pool, and PostgreSQL are tuned for low memory use, not throughput.
* The image title, description, the startup log, and the documentation
  all state that the image is not for production use.
* An e2e test starts the image with Testcontainers, without configuration.

The production images and deployment options do not change.

## Consequences

* Integration developers and demo users can start Dependency-Track with a single container.
* CI builds one more image. Compiling PostgreSQL makes this build slower, especially for arm64
  under emulation. We must update the PostgreSQL version and checksum in the Dockerfile ourselves,
  instead of getting updates through the Alpine package.
* The image depends on a `frontend` image tag that matches the application version.
  The release process must publish the frontend before the bundle is built.
* Users may run the image in production despite the warnings. The warnings are visible in several places
  to reduce this risk.

[Testcontainers]: https://testcontainers.com/
