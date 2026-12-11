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

import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.common.pagination.Page.TotalCount;
import org.dependencytrack.common.pagination.PageToken;
import org.dependencytrack.common.pagination.PageTokenEncoder;
import org.dependencytrack.parser.cyclonedx.CycloneDXExporter;
import org.dependencytrack.persistence.jdbi.PaginationConfig;
import org.dependencytrack.persistence.jdbi.ProjectDao.ProjectFilterConditions;
import org.jdbi.v3.core.mapper.reflect.ConstructorMapper;
import org.jdbi.v3.core.statement.SqlStatements;
import org.jdbi.v3.sqlobject.SqlObject;
import org.jdbi.v3.sqlobject.config.RegisterConstructorMapper;
import org.jdbi.v3.sqlobject.customizer.Bind;
import org.jdbi.v3.sqlobject.customizer.BindMethods;
import org.jdbi.v3.sqlobject.statement.GetGeneratedKeys;
import org.jdbi.v3.sqlobject.statement.SqlBatch;
import org.jdbi.v3.sqlobject.statement.SqlQuery;
import org.jdbi.v3.sqlobject.statement.SqlUpdate;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/// Persistence of SBOM exports and the projects they contain.
///
/// @since 5.3.0
public interface SbomExportDao extends SqlObject {

    enum Status {
        QUEUED,
        RUNNING,
        COMPLETED,
        COMPLETED_WITH_ERRORS,
        FAILED;

        public boolean isActive() {
            return this == QUEUED || this == RUNNING;
        }

        public boolean hasContent() {
            return this == COMPLETED || this == COMPLETED_WITH_ERRORS;
        }
    }

    enum Format {
        JSON,
        XML,
        CSV;

        /// @return The CycloneDX file format, or `null` for formats that are not CycloneDX.
        public CycloneDXExporter.@Nullable Format cycloneDxFormat() {
            return switch (this) {
                case JSON -> CycloneDXExporter.Format.JSON;
                case XML -> CycloneDXExporter.Format.XML;
                case CSV -> null;
            };
        }
    }

    enum ProjectStatus {
        PENDING,
        EXPORTED,
        SKIPPED,
        FAILED
    }

    record SbomExportRow(
            UUID id,
            @Nullable Long ownerUserId,
            @Nullable Long ownerApiKeyId,
            Status status,
            Format format,
            CycloneDXExporter.Variant variant,
            @Nullable String specVersion,
            long projectsTotal,
            long projectsExported,
            long projectsSkipped,
            long projectsFailed,
            @Nullable UUID workflowRunId,
            @Nullable String failureReason,
            Instant createdAt,
            @Nullable Instant startedAt,
            @Nullable Instant completedAt,
            @Nullable Instant expiresAt) {}

    record SbomExportProjectRow(
            long projectId,
            UUID projectUuid,
            String projectName,
            @Nullable String projectVersion,
            ProjectStatus status,
            byte @Nullable [] fileMetadata,
            @Nullable String failureReason,
            @Nullable Instant exportedAt) {}

    /// Outcome of exporting one project.
    record ProjectResult(
            long projectId,
            ProjectStatus status,
            byte @Nullable [] fileMetadata,
            @Nullable String failureReason) {}

    record ListExportsPageToken(long lastCreatedAt, UUID lastId, TotalCount totalCount) implements PageToken {}

    String SELECT_EXPORT = """
            SELECT "ID"
                 , "OWNER_USER_ID"
                 , "OWNER_API_KEY_ID"
                 , "STATUS"
                 , "FORMAT"
                 , "VARIANT"
                 , "SPEC_VERSION"
                 , "PROJECTS_TOTAL"
                 , "PROJECTS_EXPORTED"
                 , "PROJECTS_SKIPPED"
                 , "PROJECTS_FAILED"
                 , "WORKFLOW_RUN_ID"
                 , "FAILURE_REASON"
                 , "CREATED_AT"
                 , "STARTED_AT"
                 , "COMPLETED_AT"
                 , "EXPIRES_AT"
              FROM "SBOM_EXPORT"
            """;

    String RETURNING_EXPORT = """
            RETURNING "ID"
                    , "OWNER_USER_ID"
                    , "OWNER_API_KEY_ID"
                    , "STATUS"
                    , "FORMAT"
                    , "VARIANT"
                    , "SPEC_VERSION"
                    , "PROJECTS_TOTAL"
                    , "PROJECTS_EXPORTED"
                    , "PROJECTS_SKIPPED"
                    , "PROJECTS_FAILED"
                    , "WORKFLOW_RUN_ID"
                    , "FAILURE_REASON"
                    , "CREATED_AT"
                    , "STARTED_AT"
                    , "COMPLETED_AT"
                    , "EXPIRES_AT"
            """;

    // Requires defineNamedBindings() and bindings for both ownerUserId and ownerApiKeyId.
    String OWNER_CONDITION = """
            <#if ownerUserId>"OWNER_USER_ID" = :ownerUserId<#else>"OWNER_API_KEY_ID" = :ownerApiKeyId</#if>""";

    @SqlUpdate("""
            INSERT INTO "SBOM_EXPORT" (
              "ID"
            , "OWNER_USER_ID"
            , "OWNER_API_KEY_ID"
            , "STATUS"
            , "FORMAT"
            , "VARIANT"
            , "SPEC_VERSION"
            , "PROJECTS_TOTAL"
            ) VALUES (
              :id
            , :owner.userId
            , :owner.apiKeyId
            , 'QUEUED'
            , :format
            , :variant
            , :specVersion
            , 0
            )
            """)
    void createExport(
            @Bind UUID id,
            @BindMethods("owner") SbomExportOwner owner,
            @Bind Format format,
            @Bind CycloneDXExporter.Variant variant,
            @Bind @Nullable String specVersion);

    /// Adds the given projects to an export, as far as they exist and are accessible.
    /// Requires a handle that applies portfolio access control for the current API request.
    ///
    /// @return Number of projects added.
    @SqlUpdate(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            INSERT INTO "SBOM_EXPORT_PROJECT" (
              "EXPORT_ID"
            , "PROJECT_ID"
            , "PROJECT_UUID"
            , "PROJECT_NAME"
            , "PROJECT_VERSION"
            )
            SELECT :exportId
                 , "PROJECT"."ID"
                 , "PROJECT"."UUID"
                 , "PROJECT"."NAME"
                 , "PROJECT"."VERSION"
              FROM "PROJECT"
             WHERE "PROJECT"."UUID" = ANY(:projectUuids)
               AND ${apiProjectAclCondition}
            """)
    int addProjectsByUuid(@Bind UUID exportId, @Bind Collection<UUID> projectUuids);

    /// Adds all accessible projects that match the given filter conditions to an export.
    /// Requires a handle that applies portfolio access control for the current API request.
    ///
    /// @return Number of projects added.
    default int addProjectsByFilter(UUID exportId, ProjectFilterConditions filterConditions) {
        return getHandle()
                .createUpdate(/* language=InjectedFreeMarker */ """
                        <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
                        <#-- @ftlvariable name="whereConditions" type="java.util.Collection<String>" -->
                        INSERT INTO "SBOM_EXPORT_PROJECT" (
                          "EXPORT_ID"
                        , "PROJECT_ID"
                        , "PROJECT_UUID"
                        , "PROJECT_NAME"
                        , "PROJECT_VERSION"
                        )
                        SELECT :exportId
                             , "PROJECT"."ID"
                             , "PROJECT"."UUID"
                             , "PROJECT"."NAME"
                             , "PROJECT"."VERSION"
                          FROM "PROJECT"
                         WHERE ${apiProjectAclCondition}
                           AND ${whereConditions?join(" AND ")}
                        """)
                .bind("exportId", exportId)
                .bindMap(filterConditions.queryParams())
                .define("whereConditions", filterConditions.whereConditions())
                .execute();
    }

    @SqlUpdate("""
            UPDATE "SBOM_EXPORT"
               SET "PROJECTS_TOTAL" = :projectsTotal
             WHERE "ID" = :id
            """)
    void setProjectsTotal(@Bind UUID id, @Bind long projectsTotal);

    @SqlUpdate("""
            UPDATE "SBOM_EXPORT"
               SET "WORKFLOW_RUN_ID" = :workflowRunId
             WHERE "ID" = :id
            """ + RETURNING_EXPORT)
    @GetGeneratedKeys
    @RegisterConstructorMapper(SbomExportRow.class)
    SbomExportRow setWorkflowRunId(@Bind UUID id, @Bind UUID workflowRunId);

    @SqlQuery(SELECT_EXPORT + """
             WHERE "ID" = :id
            """)
    @RegisterConstructorMapper(SbomExportRow.class)
    @Nullable
    SbomExportRow getExportById(@Bind UUID id);

    @SqlQuery("""
            SELECT EXISTS(
              SELECT 1
                FROM "SBOM_EXPORT"
               WHERE "ID" = :id
            )
            """)
    boolean exportExists(@Bind UUID id);

    default @Nullable SbomExportRow getExport(UUID id, SbomExportOwner owner) {
        return getHandle()
                .createQuery(SELECT_EXPORT + """
                         WHERE "ID" = :id
                           AND %s
                        """.formatted(OWNER_CONDITION))
                .bind("id", id)
                .bind("ownerUserId", owner.userId())
                .bind("ownerApiKeyId", owner.apiKeyId())
                .defineNamedBindings()
                .configure(SqlStatements.class, cfg -> cfg.setUnusedBindingAllowed(true))
                .map(ConstructorMapper.of(SbomExportRow.class))
                .findOne()
                .orElse(null);
    }

    /// Lists the exports of an owner, newest first.
    default Page<SbomExportRow> listExports(SbomExportOwner owner, int limit, @Nullable String pageToken) {
        final PageTokenEncoder pageTokenEncoder =
                getHandle().getConfig(PaginationConfig.class).getPageTokenEncoder();
        final var decodedPageToken = pageTokenEncoder.decode(pageToken, ListExportsPageToken.class);

        final List<SbomExportRow> rows = getHandle()
                .createQuery(/* language=InjectedFreeMarker */ SELECT_EXPORT + """
                        <#-- @ftlvariable name="lastCreatedAt" type="boolean" -->
                         WHERE %s
                        <#if lastCreatedAt>
                           AND ("CREATED_AT", "ID") < (:lastCreatedAt, :lastId)
                        </#if>
                         ORDER BY "CREATED_AT" DESC
                                , "ID" DESC
                         LIMIT (:limit + 1)
                        """.formatted(OWNER_CONDITION))
                .bind("ownerUserId", owner.userId())
                .bind("ownerApiKeyId", owner.apiKeyId())
                .bind(
                        "lastCreatedAt",
                        decodedPageToken != null ? Instant.ofEpochMilli(decodedPageToken.lastCreatedAt()) : null)
                .bind("lastId", decodedPageToken != null ? decodedPageToken.lastId() : null)
                .bind("limit", limit)
                .defineNamedBindings()
                .configure(SqlStatements.class, cfg -> cfg.setUnusedBindingAllowed(true))
                .map(ConstructorMapper.of(SbomExportRow.class))
                .list();

        final TotalCount totalCount = decodedPageToken != null
                ? decodedPageToken.totalCount()
                : new TotalCount(countExports(owner), TotalCount.Type.EXACT);

        final List<SbomExportRow> pageRows = rows.size() > limit ? rows.subList(0, limit) : rows;
        final ListExportsPageToken nextPageToken = rows.size() > limit
                ? new ListExportsPageToken(
                        pageRows.getLast().createdAt().toEpochMilli(),
                        pageRows.getLast().id(),
                        totalCount)
                : null;

        return new Page<>(pageRows, pageTokenEncoder.encode(nextPageToken), totalCount);
    }

    private long countExports(SbomExportOwner owner) {
        return getHandle()
                .createQuery("""
                        SELECT COUNT(*)
                          FROM "SBOM_EXPORT"
                         WHERE %s
                        """.formatted(OWNER_CONDITION))
                .bind("ownerUserId", owner.userId())
                .bind("ownerApiKeyId", owner.apiKeyId())
                .defineNamedBindings()
                .configure(SqlStatements.class, cfg -> cfg.setUnusedBindingAllowed(true))
                .mapTo(long.class)
                .one();
    }

    @SqlUpdate("""
            UPDATE "SBOM_EXPORT"
               SET "STATUS" = 'RUNNING'
                 , "STARTED_AT" = now()
             WHERE "ID" = :id
               AND "STATUS" = 'QUEUED'
            """)
    int markRunning(@Bind UUID id);

    /// Returns the projects of an export with an ID greater than `afterProjectId`, ordered by ID.
    @SqlQuery("""
            SELECT "PROJECT_ID"
                 , "PROJECT_UUID"
                 , "PROJECT_NAME"
                 , "PROJECT_VERSION"
                 , "STATUS"
                 , "FILE_METADATA"
                 , "FAILURE_REASON"
                 , "EXPORTED_AT"
              FROM "SBOM_EXPORT_PROJECT"
             WHERE "EXPORT_ID" = :exportId
               AND "PROJECT_ID" > :afterProjectId
             ORDER BY "PROJECT_ID"
             LIMIT :limit
            """)
    @RegisterConstructorMapper(SbomExportProjectRow.class)
    List<SbomExportProjectRow> getProjects(@Bind UUID exportId, @Bind long afterProjectId, @Bind int limit);

    /// Records the outcome of projects that are still pending.
    ///
    /// @return For each result, the number of rows updated (0 or 1).
    @SqlBatch("""
            UPDATE "SBOM_EXPORT_PROJECT"
               SET "STATUS" = :status
                 , "FILE_METADATA" = :fileMetadata
                 , "FAILURE_REASON" = :failureReason
                 , "EXPORTED_AT" = CASE WHEN :status = 'EXPORTED' THEN now() END
             WHERE "EXPORT_ID" = :exportId
               AND "PROJECT_ID" = :projectId
               AND "STATUS" = 'PENDING'
            """)
    int[] updateProjectResults(@Bind("exportId") UUID exportId, @BindMethods List<ProjectResult> results);

    @SqlUpdate("""
            UPDATE "SBOM_EXPORT"
               SET "PROJECTS_EXPORTED" = "PROJECTS_EXPORTED" + :exported
                 , "PROJECTS_SKIPPED" = "PROJECTS_SKIPPED" + :skipped
                 , "PROJECTS_FAILED" = "PROJECTS_FAILED" + :failed
             WHERE "ID" = :id
            """)
    void addProgress(@Bind UUID id, @Bind long exported, @Bind long skipped, @Bind long failed);

    /// Completes an export that is still queued or running.
    /// The export fails when a failure reason is given, and completes with errors
    /// when any of its projects failed.
    @SqlUpdate("""
            UPDATE "SBOM_EXPORT"
               SET "STATUS" = CASE
                                WHEN CAST(:failureReason AS TEXT) IS NOT NULL THEN 'FAILED'
                                WHEN "PROJECTS_FAILED" > 0 THEN 'COMPLETED_WITH_ERRORS'
                                ELSE 'COMPLETED'
                              END
                 , "FAILURE_REASON" = :failureReason
                 , "COMPLETED_AT" = now()
                 , "EXPIRES_AT" = :expiresAt
             WHERE "ID" = :id
               AND "STATUS" IN ('QUEUED', 'RUNNING')
            """)
    int finishExport(@Bind UUID id, @Bind @Nullable String failureReason, @Bind Instant expiresAt);

    /// Returns exports that have expired, and finished exports whose owner was deleted.
    @SqlQuery("""
            SELECT "ID"
              FROM "SBOM_EXPORT"
             WHERE "EXPIRES_AT" <= now()
                OR (
                     "OWNER_USER_ID" IS NULL
                     AND "OWNER_API_KEY_ID" IS NULL
                     AND "STATUS" NOT IN ('QUEUED', 'RUNNING')
                   )
             LIMIT :limit
            """)
    List<UUID> getExportIdsToDelete(@Bind int limit);

    /// Deletes the project rows of an export that reference a file, and returns those references.
    @SqlQuery("""
            DELETE
              FROM "SBOM_EXPORT_PROJECT"
             WHERE "EXPORT_ID" = :exportId
               AND "FILE_METADATA" IS NOT NULL
            RETURNING "FILE_METADATA"
            """)
    List<byte[]> deleteProjectsWithFiles(@Bind UUID exportId);

    /// Deletes an export and its remaining project rows.
    /// Use {@link SbomExportDeleter} to also delete the export's files.
    @SqlUpdate("""
            DELETE
              FROM "SBOM_EXPORT"
             WHERE "ID" = :id
            """)
    int deleteExport(@Bind UUID id);
}
