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
package org.dependencytrack.persistence.jdbi;

import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.common.pagination.Page.TotalCount;
import org.dependencytrack.common.pagination.PageToken;
import org.dependencytrack.common.pagination.PageTokenEncoder;
import org.jdbi.v3.core.mapper.Nested;
import org.jdbi.v3.core.mapper.reflect.ConstructorMapper;
import org.jdbi.v3.core.statement.SqlStatements;
import org.jdbi.v3.sqlobject.SingleValue;
import org.jdbi.v3.sqlobject.SqlObject;
import org.jdbi.v3.sqlobject.config.RegisterConstructorMapper;
import org.jdbi.v3.sqlobject.customizer.Bind;
import org.jdbi.v3.sqlobject.statement.SqlQuery;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface BomDao extends SqlObject {

    @SqlQuery("""
            SELECT "BOM"."ORIGINAL_FILE_METADATA"
              FROM "BOM"
             INNER JOIN "PROJECT"
                ON "PROJECT"."ID" = "BOM"."PROJECT_ID"
             WHERE "PROJECT"."UUID" = :projectUuid
               AND "BOM"."ORIGINAL_FILE_METADATA" IS NOT NULL
             ORDER BY "BOM"."IMPORTED" DESC, "BOM"."ID" DESC
             LIMIT 1
            """)
    @SingleValue
    byte @Nullable [] getLatestOriginalFileMetadata(@Bind UUID projectUuid);

    @SqlQuery("""
            SELECT "BOM"."ORIGINAL_FILE_METADATA"
              FROM "BOM"
             INNER JOIN "PROJECT"
                ON "PROJECT"."ID" = "BOM"."PROJECT_ID"
             WHERE "PROJECT"."UUID" = :projectUuid
               AND "BOM"."UUID" = :bomUuid
            """)
    @SingleValue
    byte @Nullable [] getProjectBomOriginalFileMetadata(@Bind UUID projectUuid, @Bind UUID bomUuid);

    @SqlQuery("""
           UPDATE "BOM" AS bom
              SET "ORIGINAL_FILE_METADATA" = NULL
             FROM (
                SELECT older."ID"
                     , older."ORIGINAL_FILE_METADATA"
                     , "PROJECT"."UUID" AS "PROJECT_UUID"
                  FROM "BOM" AS boundary
                 INNER JOIN "BOM" AS older
                    ON older."PROJECT_ID" = boundary."PROJECT_ID"
                 INNER JOIN "PROJECT"
                    ON "PROJECT"."ID" = boundary."PROJECT_ID"
                 WHERE boundary."ID" = :boundaryBomId
                   AND older."ID" < boundary."ID"
                   AND older."ORIGINAL_FILE_METADATA" IS NOT NULL
                   AND older."ORIGINAL_FILE_METADATA" IS DISTINCT FROM boundary."ORIGINAL_FILE_METADATA"
                 FOR UPDATE OF older
            ) AS old
           WHERE bom."ID" = old."ID"
          RETURNING old."PROJECT_UUID"
                  , old."ORIGINAL_FILE_METADATA"
          """)
    @RegisterConstructorMapper(ProjectDao.OriginalBomFileMetadataRow.class)
    List<ProjectDao.OriginalBomFileMetadataRow> clearOlderOriginalFileMetadata(@Bind long boundaryBomId);

    @SqlQuery("""
            UPDATE "BOM" AS bom
               SET "ORIGINAL_FILE_METADATA" = NULL
              FROM (
                SELECT expired."ID"
                     , expired."ORIGINAL_FILE_METADATA"
                     , "PROJECT"."UUID" AS "PROJECT_UUID"
                  FROM "BOM" AS expired
                 INNER JOIN "PROJECT"
                    ON "PROJECT"."ID" = expired."PROJECT_ID"
                 WHERE expired."ORIGINAL_FILE_METADATA" IS NOT NULL
                   AND expired."IMPORTED" <= :cutoff
                   AND EXISTS (
                         SELECT 1
                           FROM "BOM" AS newer
                          WHERE newer."PROJECT_ID" = expired."PROJECT_ID"
                            AND newer."ORIGINAL_FILE_METADATA" IS NOT NULL
                            AND (newer."IMPORTED", newer."ID") > (expired."IMPORTED", expired."ID")
                       )
                   AND NOT EXISTS (
                         SELECT 1
                           FROM "BOM" AS kept
                          WHERE kept."PROJECT_ID" = expired."PROJECT_ID"
                            AND kept."ID" <> expired."ID"
                            AND kept."ORIGINAL_FILE_METADATA" = expired."ORIGINAL_FILE_METADATA"
                            AND (kept."IMPORTED" > :cutoff
                                 OR NOT EXISTS (
                                      SELECT 1
                                        FROM "BOM" AS newer
                                       WHERE newer."PROJECT_ID" = kept."PROJECT_ID"
                                         AND newer."ORIGINAL_FILE_METADATA" IS NOT NULL
                                         AND (newer."IMPORTED", newer."ID") > (kept."IMPORTED", kept."ID")))
                       )
                 ORDER BY expired."ID"
                 LIMIT :batchSize
                   FOR UPDATE OF expired
              ) AS old
             WHERE bom."ID" = old."ID"
            RETURNING old."PROJECT_UUID"
                    , old."ORIGINAL_FILE_METADATA"
            """)
    @RegisterConstructorMapper(ProjectDao.OriginalBomFileMetadataRow.class)
    List<ProjectDao.OriginalBomFileMetadataRow> clearExpiredOriginalFileMetadata(
            @Bind Instant cutoff, @Bind int batchSize);

    record ProjectBomRow(
            long id,
            UUID uuid,
            Instant imported,
            @Nullable String bomFormat,
            @Nullable String specVersion,
            @Nullable String serialNumber,
            @Nullable Integer bomVersion,
            byte @Nullable [] originalFileMetadata) {}

    record ListProjectBomsPageToken(long lastImportedMillis, long lastId, TotalCount totalCount) implements PageToken {}

    record ListProjectBomsRow(@Nested ProjectBomRow bom, long totalCount) {}

    /// Lists the BOMs imported into a project, newest first.
    ///
    /// BOMs with the same import timestamp are ordered by descending ID, i.e. by order of import.
    default Page<ProjectBomRow> listProjectBoms(UUID projectUuid, int limit, @Nullable String pageToken) {
        final PageTokenEncoder pageTokenEncoder =
                getHandle().getConfig(PaginationConfig.class).getPageTokenEncoder();
        final var decodedPageToken = pageTokenEncoder.decode(pageToken, ListProjectBomsPageToken.class);

        final List<ListProjectBomsRow> rows = getHandle()
                .createQuery(/* language=InjectedFreeMarker */ """
                    <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
                    <#-- @ftlvariable name="lastId" type="boolean" -->
                    SELECT "BOM"."ID"
                         , "BOM"."UUID"
                         , "BOM"."IMPORTED"
                         , "BOM"."BOM_FORMAT"
                         , "BOM"."SPEC_VERSION"
                         , "BOM"."SERIAL_NUMBER"
                         , "BOM"."BOM_VERSION"
                         , "BOM"."ORIGINAL_FILE_METADATA"
                         , COUNT(*) OVER () AS total_count
                      FROM "BOM"
                     INNER JOIN "PROJECT"
                        ON "PROJECT"."ID" = "BOM"."PROJECT_ID"
                     WHERE "PROJECT"."UUID" = :projectUuid
                       AND ${apiProjectAclCondition}
                    <#if lastId>
                       AND ("BOM"."IMPORTED", "BOM"."ID") < (:lastImported, :lastId)
                    </#if>
                     ORDER BY "BOM"."IMPORTED" DESC
                            , "BOM"."ID" DESC
                     LIMIT (:limit + 1)
                    """)
                .bind("projectUuid", projectUuid)
                .bind(
                        "lastImported",
                        decodedPageToken != null ? Instant.ofEpochMilli(decodedPageToken.lastImportedMillis()) : null)
                .bind("lastId", decodedPageToken != null ? decodedPageToken.lastId() : null)
                .bind("limit", limit)
                .defineNamedBindings()
                .configure(SqlStatements.class, cfg -> cfg.setUnusedBindingAllowed(true))
                .map(ConstructorMapper.of(ListProjectBomsRow.class))
                .list();

        final TotalCount totalCount = decodedPageToken != null
                ? decodedPageToken.totalCount()
                : new TotalCount(rows.isEmpty() ? 0 : rows.getFirst().totalCount(), TotalCount.Type.EXACT);

        final List<ProjectBomRow> pageRows =
                rows.stream().limit(limit).map(ListProjectBomsRow::bom).toList();
        final ListProjectBomsPageToken nextPageToken = rows.size() > limit
                ? new ListProjectBomsPageToken(
                        pageRows.getLast().imported().toEpochMilli(),
                        pageRows.getLast().id(),
                        totalCount)
                : null;

        return new Page<>(pageRows, pageTokenEncoder.encode(nextPageToken), totalCount);
    }
}
