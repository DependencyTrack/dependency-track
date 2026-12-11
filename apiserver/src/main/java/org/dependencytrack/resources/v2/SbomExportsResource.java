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
package org.dependencytrack.resources.v2;

import alpine.model.auth.Principal;
import alpine.server.auth.PermissionRequired;
import com.fasterxml.uuid.Generators;
import org.cyclonedx.Format;
import org.cyclonedx.Version;
import org.dependencytrack.api.v2.SbomExportsApi;
import org.dependencytrack.api.v2.model.Classifier;
import org.dependencytrack.api.v2.model.CreateSbomExportRequest;
import org.dependencytrack.api.v2.model.ListSbomExportsResponse;
import org.dependencytrack.api.v2.model.SbomExport;
import org.dependencytrack.api.v2.model.SbomExportFormat;
import org.dependencytrack.api.v2.model.SbomExportProjectFilter;
import org.dependencytrack.api.v2.model.SbomExportVariant;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.parser.cyclonedx.CycloneDXExporter;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.persistence.jdbi.ProjectDao.ProjectFilterConditions;
import org.dependencytrack.persistence.jdbi.query.ProjectListFilter;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomsArg;
import org.dependencytrack.resources.AbstractApiResource;
import org.dependencytrack.resources.v2.exception.ProblemDetailsException;
import org.dependencytrack.resources.v2.exception.ProblemType;
import org.dependencytrack.sbomexport.ExportSbomsWorkflow;
import org.dependencytrack.sbomexport.SbomExportArchiveWriter;
import org.dependencytrack.sbomexport.SbomExportDao;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportRow;
import org.dependencytrack.sbomexport.SbomExportDeleter;
import org.dependencytrack.sbomexport.SbomExportOwner;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.owasp.security.logging.SecurityMarkers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.inject.Inject;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.ServiceUnavailableException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.StreamingOutput;
import jakarta.ws.rs.ext.Provider;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static java.util.Objects.requireNonNull;
import static org.apache.commons.lang3.StringUtils.trimToNull;
import static org.dependencytrack.dex.DexWorkflowLabels.WF_LABEL_TRIGGERED_BY;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.util.PersistenceUtil.isUniqueConstraintViolation;

/// @since 5.3.0
@NullMarked
@Provider
public final class SbomExportsResource extends AbstractApiResource implements SbomExportsApi {

    private static final Logger LOGGER = LoggerFactory.getLogger(SbomExportsResource.class);
    private static final String DEFAULT_SPEC_VERSION = "1.5";
    private static final Set<String> VULNERABILITY_PERMISSIONS = Set.of(
            Permissions.Constants.VIEW_VULNERABILITY,
            Permissions.Constants.VULNERABILITY_ANALYSIS,
            Permissions.Constants.VULNERABILITY_ANALYSIS_READ);

    private final DexEngine dexEngine;
    private final FileStorage fileStorage;

    @Inject
    SbomExportsResource(DexEngine dexEngine, FileStorage fileStorage) {
        this.dexEngine = dexEngine;
        this.fileStorage = fileStorage;
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response createSbomExport(CreateSbomExportRequest request) {
        final Set<UUID> projectUuids = request.getProjectUuids();
        final SbomExportProjectFilter filter = request.getFilter();
        final boolean hasProjectUuids = projectUuids != null && !projectUuids.isEmpty();
        if (hasProjectUuids == (filter != null)) {
            throw new BadRequestException("Exactly one of project_uuids and filter must be set");
        }

        final SbomExportDao.Format format =
                switch (request.getFormat()) {
                    case null -> SbomExportDao.Format.JSON;
                    case JSON -> SbomExportDao.Format.JSON;
                    case XML -> SbomExportDao.Format.XML;
                    case CSV -> SbomExportDao.Format.CSV;
                };
        final CycloneDXExporter.Variant variant =
                switch (request.getVariant()) {
                    case null -> CycloneDXExporter.Variant.INVENTORY;
                    case INVENTORY -> CycloneDXExporter.Variant.INVENTORY;
                    case INVENTORY_WITH_VULNERABILITIES -> CycloneDXExporter.Variant.INVENTORY_WITH_VULNERABILITIES;
                    case VDR -> CycloneDXExporter.Variant.VDR;
                };
        // Reject invalid combinations first, so the response does not depend on the caller's permissions.
        final String specVersion = resolveSpecVersion(format, variant, trimToNull(request.getSpecVersion()));
        if (variant != CycloneDXExporter.Variant.INVENTORY
                && Collections.disjoint(getEffectivePermissions(), VULNERABILITY_PERMISSIONS)) {
            throw new ForbiddenException();
        }

        final Principal principal = requireNonNull(getPrincipal());
        final SbomExportOwner owner = SbomExportOwner.of(principal);
        final UUID exportId = Generators.timeBasedEpochGenerator().generate();

        final int projectCount;
        try {
            projectCount = inJdbiTransaction(getAlpineRequest(), handle -> {
                final var dao = handle.attach(SbomExportDao.class);
                dao.createExport(exportId, owner, format, variant, specVersion);

                final int count;
                if (hasProjectUuids) {
                    count = dao.addProjectsByUuid(exportId, projectUuids);
                    if (count < projectUuids.size()) {
                        throw new BadRequestException("%d of the given projects do not exist or are not accessible"
                                .formatted(projectUuids.size() - count));
                    }
                } else {
                    final ProjectFilterConditions filterConditions =
                            handle.attach(ProjectDao.class).createFilterConditions(convert(requireNonNull(filter)));
                    count = filterConditions != null ? dao.addProjectsByFilter(exportId, filterConditions) : 0;
                }
                if (count == 0) {
                    throw new BadRequestException("The selection does not match any project");
                }

                dao.setProjectsTotal(exportId, count);
                return count;
            });
        } catch (RuntimeException e) {
            if (isUniqueConstraintViolation(e)) {
                throw ProblemDetailsException.of(
                        ProblemType.SBOM_EXPORT_ALREADY_ACTIVE,
                        "Another SBOM export of yours is queued or running. Wait for it to finish, or delete it.");
            }
            throw e;
        }

        final UUID runId;
        try {
            runId = dexEngine.createRun(new CreateWorkflowRunRequest<>(ExportSbomsWorkflow.class)
                    .withWorkflowInstanceId(ExportSbomsWorkflow.workflowInstanceId(exportId.toString()))
                    .withConcurrencyKey(ExportSbomsWorkflow.CONCURRENCY_KEY)
                    .withLabels(Map.of(WF_LABEL_TRIGGERED_BY, principal.getName()))
                    .withArgument(ExportSbomsArg.newBuilder()
                            .setExportId(exportId.toString())
                            .build()));
            if (runId == null) {
                throw new IllegalStateException("A run for SBOM export %s already exists".formatted(exportId));
            }
        } catch (RuntimeException e) {
            useJdbiHandle(handle -> handle.attach(SbomExportDao.class).deleteExport(exportId));
            throw e;
        }

        final SbomExportRow export =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).setWorkflowRunId(exportId, runId));
        LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Created SBOM export {} of {} projects", exportId, projectCount);

        return Response.accepted(convert(export))
                .header(
                        "Location",
                        getUriInfo()
                                .getBaseUriBuilder()
                                .path("/sbom-exports/{uuid}")
                                .resolveTemplate("uuid", exportId)
                                .build())
                .build();
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response listSbomExports(@Nullable String pageToken, Integer limit) {
        final SbomExportOwner owner = currentOwner();
        final Page<SbomExportRow> page =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).listExports(owner, limit, pageToken));

        return Response.ok(ListSbomExportsResponse.builder()
                        .items(page.items().stream()
                                .map(SbomExportsResource::convert)
                                .toList())
                        .nextPageToken(page.nextPageToken())
                        .total(convertTotalCount(page.totalCount()))
                        .build())
                .build();
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response getSbomExport(UUID uuid) {
        return Response.ok(convert(requireOwnExport(uuid))).build();
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response deleteSbomExport(UUID uuid) {
        final SbomExportRow export = requireOwnExport(uuid);

        final UUID runId = export.workflowRunId();
        if (export.status().isActive() && runId != null) {
            try {
                dexEngine.requestRunCancellation(runId, "SBOM export was deleted");
            } catch (NoSuchElementException | IllegalStateException e) {
                LOGGER.debug("Workflow run {} of SBOM export {} is already gone or finished", runId, uuid, e);
            }
        }

        try {
            new SbomExportDeleter(fileStorage).delete(uuid);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServiceUnavailableException();
        }

        LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Deleted SBOM export {}", uuid);
        return Response.noContent().build();
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response getSbomExportContent(UUID uuid) {
        final SbomExportRow export = requireOwnExport(uuid);
        if (!export.status().hasContent()) {
            throw ProblemDetailsException.of(
                    ProblemType.SBOM_EXPORT_NOT_COMPLETED,
                    "The SBOM export is %s. Its content is available once it has completed."
                            .formatted(export.status()));
        }

        final var archiveWriter = new SbomExportArchiveWriter(fileStorage);
        final StreamingOutput entity = outputStream -> archiveWriter.write(export, outputStream);
        return Response.ok(entity, "application/zip")
                .header("Content-Disposition", "attachment; filename=\"sbom-export-%s.zip\"".formatted(uuid))
                .build();
    }

    /// Validates the CycloneDX version against the format, and returns it in normalized form.
    ///
    /// @return The version, or `null` for the CSV format, which is not CycloneDX.
    private static @Nullable String resolveSpecVersion(
            SbomExportDao.Format format, CycloneDXExporter.Variant variant, @Nullable String requestedSpecVersion) {
        final CycloneDXExporter.Format cycloneDxFormat = format.cycloneDxFormat();
        if (cycloneDxFormat == null) {
            if (requestedSpecVersion != null) {
                throw new BadRequestException("spec_version does not apply to the CSV format");
            }
            if (variant == CycloneDXExporter.Variant.VDR) {
                throw new BadRequestException("The VDR variant is not available in the CSV format");
            }
            return null;
        }

        final String specVersion = Objects.requireNonNullElse(requestedSpecVersion, DEFAULT_SPEC_VERSION);
        final Version version = Version.fromVersionString(specVersion);
        if (version == null) {
            throw new BadRequestException("CycloneDX version %s is not supported".formatted(specVersion));
        }
        if (!version.getFormats().contains(Format.valueOf(cycloneDxFormat.name()))) {
            throw new BadRequestException(
                    "CycloneDX version %s does not support the %s format".formatted(specVersion, format));
        }
        return version.getVersionString();
    }

    private SbomExportOwner currentOwner() {
        return SbomExportOwner.of(requireNonNull(getPrincipal()));
    }

    /// Exports of other principals are reported as not found, so that their existence is not disclosed.
    private SbomExportRow requireOwnExport(UUID uuid) {
        final SbomExportOwner owner = currentOwner();
        final SbomExportRow export =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getExport(uuid, owner));
        if (export == null) {
            throw new NotFoundException();
        }
        return export;
    }

    private static ProjectListFilter convert(SbomExportProjectFilter filter) {
        final List<Classifier> classifiers = filter.getClassifier();
        return new ProjectListFilter(
                trimToNull(filter.getNameContains()),
                trimToNull(filter.getVersionContains()),
                filter.getTagsAll(),
                filter.getTeamsAny(),
                filter.getParentUuid(),
                filter.getAncestorUuid(),
                filter.getOnlyRoot(),
                switch (filter.getState()) {
                    case ACTIVE -> Boolean.TRUE;
                    case INACTIVE -> Boolean.FALSE;
                    case null -> null;
                },
                filter.getIsLatest(),
                filter.getLastBomImportSince() != null ? Instant.ofEpochMilli(filter.getLastBomImportSince()) : null,
                filter.getLastBomImportBefore() != null ? Instant.ofEpochMilli(filter.getLastBomImportBefore()) : null,
                classifiers != null && !classifiers.isEmpty()
                        ? classifiers.stream().map(Classifier::name).distinct().toList()
                        : null);
    }

    private static SbomExport convert(SbomExportRow row) {
        return SbomExport.builder()
                .uuid(row.id())
                .status(SbomExport.StatusEnum.fromValue(row.status().name()))
                .format(SbomExportFormat.fromValue(row.format().name()))
                .variant(SbomExportVariant.fromValue(row.variant().name()))
                .specVersion(row.specVersion())
                .projectsTotal(row.projectsTotal())
                .projectsExported(row.projectsExported())
                .projectsSkipped(row.projectsSkipped())
                .projectsFailed(row.projectsFailed())
                .createdAt(row.createdAt().toEpochMilli())
                .startedAt(toEpochMilli(row.startedAt()))
                .completedAt(toEpochMilli(row.completedAt()))
                .expiresAt(toEpochMilli(row.expiresAt()))
                .failureReason(row.failureReason())
                .build();
    }

    private static @Nullable Long toEpochMilli(@Nullable Instant instant) {
        return instant != null ? instant.toEpochMilli() : null;
    }
}
