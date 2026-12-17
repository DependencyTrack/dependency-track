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

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.StreamWriteFeature;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportRow;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// Writes the content of an SBOM export as a ZIP archive.
///
/// For the CycloneDX formats, the archive holds one entry per exported project under `sboms/`.
/// For the CSV format, it holds one `components.csv` with the rows of every exported project.
/// A `manifest.json` lists every project of the export with its outcome. Files are streamed one by one
/// from file storage, so memory use does not depend on the size of the export.
///
/// @since 5.3.0
public final class SbomExportArchiveWriter {

    static final String MANIFEST_ENTRY_NAME = "manifest.json";
    static final String CSV_ENTRY_NAME = "components.csv";

    private static final int PAGE_SIZE = 500;
    private static final int MAX_NAME_PART_LENGTH = 100;
    private static final Pattern UNSAFE_NAME_CHARS = Pattern.compile("[^A-Za-z0-9._-]+");
    private static final JsonFactory JSON_FACTORY =
            JsonFactory.builder().disable(StreamWriteFeature.AUTO_CLOSE_TARGET).build();

    private final FileStorage fileStorage;

    public SbomExportArchiveWriter(FileStorage fileStorage) {
        this.fileStorage = fileStorage;
    }

    public void write(SbomExportRow export, OutputStream outputStream) throws IOException {
        final var zipOutputStream = new ZipOutputStream(outputStream);
        final Set<Long> missingProjectIds = export.format() == SbomExportDao.Format.CSV
                ? writeCsv(export, zipOutputStream)
                : writeSboms(export, zipOutputStream);
        writeManifest(export, missingProjectIds, zipOutputStream);
        zipOutputStream.finish();
    }

    /// @return Name of the archive entry that holds the project's components.
    static String entryName(SbomExportProjectRow project, SbomExportDao.Format format) {
        if (format == SbomExportDao.Format.CSV) {
            return CSV_ENTRY_NAME;
        }

        final var entryName = new StringBuilder("sboms/").append(safeNamePart(project.projectName()));
        if (project.projectVersion() != null) {
            entryName.append('_').append(safeNamePart(project.projectVersion()));
        }
        return entryName
                .append('_')
                .append(project.projectUuid())
                .append(format == SbomExportDao.Format.JSON ? ".cdx.json" : ".cdx.xml")
                .toString();
    }

    /// Writes one combined CSV: the header once, then the rows of each exported project in turn.
    ///
    /// @return IDs of exported projects whose file no longer exists, for example because the export
    ///         expired while it was being downloaded. They are reported in the manifest.
    private Set<Long> writeCsv(SbomExportRow export, ZipOutputStream zipOutputStream) throws IOException {
        final var missingProjectIds = new HashSet<Long>();
        zipOutputStream.putNextEntry(new ZipEntry(CSV_ENTRY_NAME));
        // Not closed: that would close the archive.
        final var headerWriter = new OutputStreamWriter(zipOutputStream, StandardCharsets.UTF_8);
        SbomCsvWriter.writeHeader(headerWriter, ExportSbomBatchActivity.includesVulnerabilities(export));
        headerWriter.flush();

        long afterProjectId = 0;
        while (true) {
            final List<SbomExportProjectRow> projects = getProjects(export.id(), afterProjectId);
            for (final SbomExportProjectRow project : projects) {
                if (project.status() != ProjectStatus.EXPORTED || project.fileMetadata() == null) {
                    continue;
                }

                try (final InputStream rowsInputStream =
                        fileStorage.get(FileMetadata.parseFrom(project.fileMetadata()))) {
                    rowsInputStream.transferTo(zipOutputStream);
                } catch (NoSuchFileException e) {
                    missingProjectIds.add(project.projectId());
                }
            }

            if (projects.size() < PAGE_SIZE) {
                zipOutputStream.closeEntry();
                return missingProjectIds;
            }
            afterProjectId = projects.getLast().projectId();
        }
    }

    /// Writes one entry per exported project.
    ///
    /// @return IDs of exported projects whose file no longer exists. They are reported in the manifest.
    private Set<Long> writeSboms(SbomExportRow export, ZipOutputStream zipOutputStream) throws IOException {
        final var missingProjectIds = new HashSet<Long>();
        long afterProjectId = 0;
        while (true) {
            final List<SbomExportProjectRow> projects = getProjects(export.id(), afterProjectId);
            for (final SbomExportProjectRow project : projects) {
                if (project.status() != ProjectStatus.EXPORTED || project.fileMetadata() == null) {
                    continue;
                }

                // Open the file before starting the entry, so that a missing file leaves no empty entry.
                final InputStream sbomInputStream;
                try {
                    sbomInputStream = fileStorage.get(FileMetadata.parseFrom(project.fileMetadata()));
                } catch (NoSuchFileException e) {
                    missingProjectIds.add(project.projectId());
                    continue;
                }

                try (sbomInputStream) {
                    zipOutputStream.putNextEntry(new ZipEntry(entryName(project, export.format())));
                    sbomInputStream.transferTo(zipOutputStream);
                    zipOutputStream.closeEntry();
                }
            }

            if (projects.size() < PAGE_SIZE) {
                return missingProjectIds;
            }
            afterProjectId = projects.getLast().projectId();
        }
    }

    private void writeManifest(SbomExportRow export, Set<Long> missingProjectIds, ZipOutputStream zipOutputStream)
            throws IOException {
        zipOutputStream.putNextEntry(new ZipEntry(MANIFEST_ENTRY_NAME));

        try (final JsonGenerator generator = JSON_FACTORY.createGenerator(zipOutputStream)) {
            generator.useDefaultPrettyPrinter();
            generator.writeStartObject();

            generator.writeObjectFieldStart("export");
            generator.writeStringField("uuid", export.id().toString());
            generator.writeStringField("format", export.format().name());
            generator.writeStringField("variant", export.variant().name());
            generator.writeStringField("spec_version", export.specVersion());
            generator.writeNumberField("projects_total", export.projectsTotal());
            generator.writeNumberField("projects_exported", export.projectsExported());
            generator.writeNumberField("projects_skipped", export.projectsSkipped());
            generator.writeNumberField("projects_failed", export.projectsFailed());
            writeTimestampField(generator, "created_at", export.createdAt());
            writeTimestampField(generator, "completed_at", export.completedAt());
            generator.writeEndObject();

            generator.writeArrayFieldStart("projects");
            long afterProjectId = 0;
            while (true) {
                final List<SbomExportProjectRow> projects = getProjects(export.id(), afterProjectId);
                for (final SbomExportProjectRow project : projects) {
                    generator.writeStartObject();
                    generator.writeStringField("uuid", project.projectUuid().toString());
                    generator.writeStringField("name", project.projectName());
                    generator.writeStringField("version", project.projectVersion());
                    final boolean missing = missingProjectIds.contains(project.projectId());
                    generator.writeStringField(
                            "status",
                            missing ? "missing" : project.status().name().toLowerCase(Locale.ROOT));
                    generator.writeStringField(
                            "file",
                            project.status() == ProjectStatus.EXPORTED && !missing
                                    ? entryName(project, export.format())
                                    : null);
                    if (missing) {
                        generator.writeStringField("failure_reason", "The exported file no longer exists.");
                    } else if (project.failureReason() != null) {
                        generator.writeStringField("failure_reason", project.failureReason());
                    }
                    writeTimestampField(generator, "exported_at", project.exportedAt());
                    generator.writeEndObject();
                }

                if (projects.size() < PAGE_SIZE) {
                    break;
                }
                afterProjectId = projects.getLast().projectId();
            }
            generator.writeEndArray();

            generator.writeEndObject();
        }

        zipOutputStream.closeEntry();
    }

    private static List<SbomExportProjectRow> getProjects(UUID exportId, long afterProjectId) {
        return withJdbiHandle(
                handle -> handle.attach(SbomExportDao.class).getProjects(exportId, afterProjectId, PAGE_SIZE));
    }

    private static void writeTimestampField(JsonGenerator generator, String fieldName, @Nullable Instant timestamp)
            throws IOException {
        if (timestamp != null) {
            generator.writeNumberField(fieldName, timestamp.toEpochMilli());
        }
    }

    private static String safeNamePart(String value) {
        final String safeValue = UNSAFE_NAME_CHARS.matcher(value).replaceAll("_");
        return safeValue.length() > MAX_NAME_PART_LENGTH ? safeValue.substring(0, MAX_NAME_PART_LENGTH) : safeValue;
    }
}
