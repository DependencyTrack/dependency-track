/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.sbomexport;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.cyclonedx.CycloneDxMediaType;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.dependencytrack.dex.api.Activity;
import org.dependencytrack.dex.api.ActivityContext;
import org.dependencytrack.dex.api.ActivitySpec;
import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.Project;
import org.dependencytrack.parser.cyclonedx.CycloneDXExporter;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.jdbi.FindingDao;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchArg;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchRes;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectResult;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportRow;
import org.jdbi.v3.core.JdbiException;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jdo.JDOException;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// Exports the SBOMs of one batch of projects of an SBOM export into file storage.
///
/// The batch is safe to retry: projects that are no longer pending are skipped,
/// and file names are stable, so a retried project overwrites its earlier file.
///
/// @since 5.3.0
@ActivitySpec(name = "export-sbom-batch")
public final class ExportSbomBatchActivity implements Activity<ExportSbomBatchArg, ExportSbomBatchRes> {

    private static final int DEFAULT_BATCH_SIZE = 100;

    private static final Version CSV_MODEL_VERSION = Version.VERSION_17;
    private static final Logger LOGGER = LoggerFactory.getLogger(ExportSbomBatchActivity.class);

    private final FileStorage fileStorage;
    private final int batchSize;

    public ExportSbomBatchActivity(FileStorage fileStorage) {
        this(fileStorage, DEFAULT_BATCH_SIZE);
    }

    ExportSbomBatchActivity(FileStorage fileStorage, int batchSize) {
        this.fileStorage = fileStorage;
        this.batchSize = batchSize;
    }

    @Override
    public ExportSbomBatchRes execute(ActivityContext ctx, @Nullable ExportSbomBatchArg arg)
            throws IOException, InterruptedException {
        if (arg == null) {
            throw new TerminalApplicationFailureException("No argument provided");
        }

        final UUID exportId = UUID.fromString(arg.getExportId());
        final long afterProjectId = arg.getAfterProjectId();

        final SbomExportRow export =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getExportById(exportId));
        if (export == null || !export.status().isActive()) {
            LOGGER.debug("SBOM export {} was deleted or has already finished; stopping", exportId);
            return ExportSbomBatchRes.newBuilder()
                    .setLastProjectId(afterProjectId)
                    .setHasMore(false)
                    .build();
        }

        // CSV exports carry no CycloneDX version. Their rows are built from the latest CycloneDX model.
        final Version version = export.format() == SbomExportDao.Format.CSV
                ? CSV_MODEL_VERSION
                : Version.fromVersionString(export.specVersion());
        if (version == null) {
            throw new TerminalApplicationFailureException(
                    "Unsupported CycloneDX version %s".formatted(export.specVersion()));
        }

        useJdbiHandle(handle -> handle.attach(SbomExportDao.class).markRunning(exportId));

        final List<SbomExportProjectRow> rows = withJdbiHandle(
                handle -> handle.attach(SbomExportDao.class).getProjects(exportId, afterProjectId, batchSize + 1));
        final boolean hasMore = rows.size() > batchSize;
        final List<SbomExportProjectRow> batch = hasMore ? rows.subList(0, batchSize) : rows;

        final var results = new ArrayList<ProjectResult>(batch.size());
        for (final SbomExportProjectRow row : batch) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            if (row.status() != ProjectStatus.PENDING) {
                continue;
            }
            results.add(exportProject(export, version, row));
        }
        recordResults(exportId, results);

        return ExportSbomBatchRes.newBuilder()
                .setLastProjectId(
                        batch.isEmpty() ? afterProjectId : batch.getLast().projectId())
                .setHasMore(hasMore)
                .build();
    }

    private ProjectResult exportProject(SbomExportRow export, Version version, SbomExportProjectRow row)
            throws IOException {
        final Path sbomFile = Files.createTempFile("sbom-export-", null);
        try {
            try (final var qm = new QueryManager()) {
                final Project project = qm.getObjectByUuid(Project.class, row.projectUuid());
                if (project == null) {
                    return new ProjectResult(row.projectId(), ProjectStatus.SKIPPED, null, null);
                }

                try (final OutputStream sbomOutputStream = Files.newOutputStream(sbomFile)) {
                    final CycloneDXExporter.Format cycloneDxFormat =
                            export.format().cycloneDxFormat();
                    if (cycloneDxFormat != null) {
                        final var exporter = new CycloneDXExporter(export.variant(), qm);
                        final Bom bom = exporter.create(project, version);
                        exporter.export(bom, cycloneDxFormat, version, sbomOutputStream);
                    } else {
                        writeCsvRows(export, row, project, qm, version, sbomOutputStream);
                    }
                } catch (IOException | RuntimeException e) {
                    // Problems with the database, or with file storage below, fail the batch,
                    // so that it is retried. Problems with one project's data must not fail the export.
                    if (isPersistenceFailure(e)) {
                        throw e;
                    }
                    LOGGER.warn("Failed to build SBOM of project {} for export {}", row.projectUuid(), export.id(), e);
                    return new ProjectResult(
                            row.projectId(),
                            ProjectStatus.FAILED,
                            null,
                            "The SBOM could not be built. See the server logs for details.");
                }
            }

            try (final InputStream sbomInputStream = Files.newInputStream(sbomFile)) {
                final FileMetadata fileMetadata =
                        fileStorage.store(fileName(export, row), mediaType(export.format()), sbomInputStream);
                return new ProjectResult(row.projectId(), ProjectStatus.EXPORTED, fileMetadata.toByteArray(), null);
            }
        } finally {
            Files.deleteIfExists(sbomFile);
        }
    }

    private void recordResults(UUID exportId, List<ProjectResult> results) throws IOException {
        if (results.isEmpty()) {
            return;
        }

        final int[] updateCounts = inJdbiTransaction(handle -> {
            final var dao = handle.attach(SbomExportDao.class);
            final int[] counts = dao.updateProjectResults(exportId, results);

            long exported = 0;
            long skipped = 0;
            long failed = 0;
            for (int i = 0; i < counts.length; i++) {
                if (counts[i] == 0) {
                    continue;
                }
                switch (results.get(i).status()) {
                    case EXPORTED -> exported++;
                    case SKIPPED -> skipped++;
                    case FAILED -> failed++;
                    case PENDING -> throw new IllegalStateException("Result must not be pending");
                }
            }
            if (exported + skipped + failed > 0) {
                dao.addProgress(exportId, exported, skipped, failed);
            }
            return counts;
        });

        boolean anyNotRecorded = false;
        for (final int updateCount : updateCounts) {
            anyNotRecorded |= updateCount == 0;
        }
        if (!anyNotRecorded
                || withJdbiHandle(handle -> handle.attach(SbomExportDao.class).exportExists(exportId))) {
            return;
        }

        // The export was deleted while this batch ran. Nothing references the files we stored anymore.
        for (int i = 0; i < updateCounts.length; i++) {
            final byte[] fileMetadata = results.get(i).fileMetadata();
            if (updateCounts[i] == 0 && fileMetadata != null) {
                fileStorage.delete(FileMetadata.parseFrom(fileMetadata));
            }
        }
    }

    private static boolean isPersistenceFailure(Exception e) {
        return e instanceof JDOException
                || e instanceof JdbiException
                || ExceptionUtils.indexOfType(e, SQLException.class) != -1;
    }

    /// Writes the project's rows of the combined CSV. Components come from the inventory, and
    /// vulnerabilities from the project's findings, without suppressed ones, as the project's metrics count them.
    private static void writeCsvRows(
            SbomExportRow export,
            SbomExportProjectRow row,
            Project project,
            QueryManager qm,
            Version version,
            OutputStream outputStream)
            throws IOException {
        final Bom bom = new CycloneDXExporter(CycloneDXExporter.Variant.INVENTORY, qm).create(project, version);
        final Map<String, List<String>> vulnIdsByComponent = includesVulnerabilities(export)
                ? SbomCsvWriter.vulnIdsByComponent(withJdbiHandle(handle -> handle.attach(FindingDao.class)
                        .selectAllProjectFindings(
                                project.getId(),
                                /* includeSuppressed */ false,
                                /* searchText */ null,
                                /* hasAnalysis */ null,
                                /* source */ null,
                                /* epssFrom */ null,
                                /* epssTo */ null,
                                /* isKev */ null)))
                : null;
        final var csvWriter = new BufferedWriter(new OutputStreamWriter(outputStream, StandardCharsets.UTF_8));
        SbomCsvWriter.writeRows(csvWriter, row, bom, vulnIdsByComponent);
        csvWriter.flush();
    }

    static boolean includesVulnerabilities(SbomExportRow export) {
        return export.variant() != CycloneDXExporter.Variant.INVENTORY;
    }

    private static String fileName(SbomExportRow export, SbomExportProjectRow row) {
        final String extension =
                switch (export.format()) {
                    case JSON -> "cdx.json";
                    case XML -> "cdx.xml";
                    case CSV -> "csv";
                };
        return "sbom-exports/%s/%s.%s".formatted(export.id(), row.projectUuid(), extension);
    }

    private static String mediaType(SbomExportDao.Format format) {
        return switch (format) {
            case JSON -> CycloneDxMediaType.APPLICATION_CYCLONEDX_JSON;
            case XML -> CycloneDxMediaType.APPLICATION_CYCLONEDX_XML;
            case CSV -> "text/csv";
        };
    }
}
