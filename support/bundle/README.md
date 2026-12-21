# Dependency-Track Bundle Image

> [!WARNING]
> **NOT FOR PRODUCTION USE.**
> This image is for demos, local evaluation, and integration tests only.
> It trades durability, security hardening, and performance for a small footprint and zero configuration.
> For production, deploy the separate `apiserver` and `frontend` images with a managed PostgreSQL database.

`ghcr.io/dependencytrack/bundle` runs PostgreSQL, the API server, and the frontend in a single container.

## Quick Start

```shell
docker run --rm -p 8080:8080 ghcr.io/dependencytrack/bundle:5-snapshot
```

Open <http://localhost:8080> and log in with `admin` / `admin`. You will be asked to change the password.
The first start takes longer, because the database schema is created.

To keep data across restarts, mount a volume to `/data`:

```shell
docker run --rm -p 8080:8080 -v dtrack-bundle:/data ghcr.io/dependencytrack/bundle:5-snapshot
```

## Testcontainers

The frontend and the API share one port (`8080`), and the frontend calls the API on its own origin.
This means the image works with any port mapping, including the random ports Testcontainers assigns.

```java
var dtrack = new GenericContainer<>("ghcr.io/dependencytrack/bundle:5-snapshot")
        .withExposedPorts(8080)
        .waitingFor(Wait.forHttp("/api/version").forPort(8080).forStatusCode(200)
                .withStartupTimeout(Duration.ofMinutes(3)));
dtrack.start();

String baseUrl = "http://%s:%d".formatted(dtrack.getHost(), dtrack.getMappedPort(8080));
// REST API: baseUrl + "/api/v1/..." and baseUrl + "/api/v2/..."
```

The container exits with a non-zero code if PostgreSQL, the API server, or nginx stops unexpectedly,
so test failures surface quickly instead of hanging until a timeout.

## What Is Inside

| Component  | Listens on               | Notes                                                       |
|:-----------|:-------------------------|:------------------------------------------------------------|
| nginx      | `0.0.0.0:8080`           | Serves the frontend, proxies `/api`                         |
| API server | `127.0.0.1:8081`, `:9000`| Management port (`/health`, `/metrics`) is internal only    |
| PostgreSQL | `127.0.0.1:5432`         | TCP only, not exposed. User, password, and database: `dtrack` |

All processes run as an unprivileged user (UID `1000`). Data lives in `/data`:
`/data/postgres` for the database, and `/data/.dependency-track` for the API server.

PostgreSQL is compiled from source with every optional library disabled.
The Alpine package links against LDAP and Cyrus SASL, whose license is not OSI-approved.

## Resource Usage

The image is tuned to run in CI and on ordinary laptops:

* JVM: `-Xmx512m`, serial GC, C1 compiler only (`-XX:TieredStopAtLevel=1`).
* API server connection pool: at most 10 connections.
* PostgreSQL: `shared_buffers=32MB`, `max_connections=25`, no parallel workers,
  one autovacuum worker, `synchronous_commit=off`, `wal_level=minimal`.

These settings favor low memory and fast startup over throughput.
`synchronous_commit=off` can lose the last few transactions if the container is killed. This is acceptable for the intended use.

The vulnerability data sources (such as NVD and GitHub Advisories) keep their defaults.
Mirroring them downloads a lot of data. If you do not need vulnerability data, disable them in the UI
under *Administration*.

## Configuration

No configuration is required. All API server settings can still be changed with the usual `DT_*` environment variables.
JVM options can be appended with `EXTRA_JAVA_OPTIONS`, or replaced with `JAVA_OPTIONS`.

Changing `DT_DATASOURCE_USERNAME` or `DT_DATASOURCE_PASSWORD` only has an effect on the first start,
when the database is created.

## Limitations

* Not for production use (see above).
* The container must run as UID `1000`. PostgreSQL refuses to start as root,
  and `initdb` needs a user entry for the UID it runs as.
* PostgreSQL major versions are not upgraded in place. A data volume created by an older image
  may not start with a newer one. Start from an empty volume in that case.
* Mount volumes at `/data`, not at `/data/postgres`. If `/data/postgres` is a non-empty directory
  without PostgreSQL data, the container refuses to start rather than overwrite it.
* On `docker stop`, the API server gets 6 seconds and PostgreSQL 3 seconds to shut down,
  to stay within Docker's default 10 second limit. If you keep data in a volume and the API server
  needs longer, give the container more time, e.g. `docker run --stop-timeout 30 ...`
  (and raise the waits in `entrypoint.sh`).

## Building

```shell
make build-bundle-image
```

This builds `ghcr.io/dependencytrack/bundle:local` from the local API server build and the
`ghcr.io/dependencytrack/frontend:5-snapshot` image. Use a different frontend with
`docker build --build-arg FRONTEND_IMAGE=...`. See the comment at the top of
[`Dockerfile`](src/main/docker/Dockerfile) for the full command.
