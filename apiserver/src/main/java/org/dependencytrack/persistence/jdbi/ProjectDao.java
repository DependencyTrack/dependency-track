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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.google.errorprone.annotations.CompileTimeConstant;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.common.pagination.Page.TotalCount;
import org.dependencytrack.common.pagination.PageTokenEncoder;
import org.dependencytrack.common.pagination.SortDirection;
import org.dependencytrack.exception.AlreadyExistsException;
import org.dependencytrack.metrics.ProjectMetrics;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.ExternalReference;
import org.dependencytrack.model.OrganizationalContact;
import org.dependencytrack.model.OrganizationalEntity;
import org.dependencytrack.model.ProjectCollectionLogic;
import org.dependencytrack.model.ProjectMetadata;
import org.dependencytrack.persistence.jdbi.command.CloneProjectCommand;
import org.dependencytrack.persistence.jdbi.query.ListAllProjectsQuery;
import org.dependencytrack.persistence.jdbi.query.ListProjectsConciseQuery;
import org.dependencytrack.persistence.jdbi.query.ListProjectsQuery;
import org.jdbi.v3.core.mapper.reflect.ColumnName;
import org.jdbi.v3.core.statement.Query;
import org.jdbi.v3.core.statement.UnableToExecuteStatementException;
import org.jdbi.v3.json.Json;
import org.jdbi.v3.sqlobject.SqlObject;
import org.jdbi.v3.sqlobject.config.RegisterConstructorMapper;
import org.jdbi.v3.sqlobject.customizer.AllowUnusedBindings;
import org.jdbi.v3.sqlobject.customizer.Bind;
import org.jdbi.v3.sqlobject.customizer.BindMap;
import org.jdbi.v3.sqlobject.customizer.Define;
import org.jdbi.v3.sqlobject.statement.SqlQuery;
import org.jdbi.v3.sqlobject.statement.SqlUpdate;
import org.jspecify.annotations.Nullable;
import org.postgresql.util.PSQLException;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Gatherers;

import static org.dependencytrack.util.PersistenceUtil.escapeLikePattern;

/**
 * @since 5.0.0
 */
@RegisterConstructorMapper(ProjectDao.ConciseProjectListRow.class)
public interface ProjectDao extends SqlObject, PaginationSupport {

    /// Aggregates `PROJECTMETRICS` rows of a single collection project's
    /// descendants into one row. Intended to be embedded as the body of a
    /// correlated LATERAL subquery.
    ///
    /// The outer query must alias the source project as `"PROJECT"` and is
    /// responsible for the `LEFT JOIN LATERAL (...)` wrapper, as well as
    /// enforcing portfolio ACL on `"PROJECT"`. Because ACLs are inherited,
    /// this query does not perform additional ACL checks.
    ///
    /// When the outer row is not a collection (`COLLECTION_LOGIC IS NULL`),
    /// the recursive seed short-circuits, making the impact negligible.
    ///
    /// Conceptually similar to [MetricsDao#getMostRecentCollectionProjectMetrics].
    /// Keep them in sync when the recursion rules change.
    String COLLECTION_METRICS_SUBQUERY = /* language=SQL */ """
            WITH RECURSIVE collection_descendants AS (
              SELECT "PROJECT"."ID" AS root_id
                   , child."ID" AS project_id
                   , child."COLLECTION_LOGIC"
                   , child."COLLECTION_TAG_ID"
                FROM "PROJECT_HIERARCHY" AS ph
               INNER JOIN "PROJECT" AS child
                  ON child."ID" = ph."CHILD_PROJECT_ID"
                 AND child."INACTIVE_SINCE" IS NULL
                 AND (
                   "PROJECT"."COLLECTION_LOGIC" != 'AGGREGATE_DIRECT_CHILDREN_WITH_TAG'
                   OR EXISTS (
                     SELECT 1
                       FROM "PROJECTS_TAGS" AS pt
                      WHERE pt."PROJECT_ID" = child."ID"
                        AND pt."TAG_ID" = "PROJECT"."COLLECTION_TAG_ID"
                   )
                 )
                 AND (
                   "PROJECT"."COLLECTION_LOGIC" != 'AGGREGATE_LATEST_VERSION_CHILDREN'
                   OR child."IS_LATEST"
                 )
               WHERE "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                 AND ph."PARENT_PROJECT_ID" = "PROJECT"."ID"
                 AND ph."DEPTH" = 1
               UNION ALL
              SELECT cd.root_id
                   , child."ID"
                   , child."COLLECTION_LOGIC"
                   , child."COLLECTION_TAG_ID"
                FROM collection_descendants cd
               INNER JOIN "PROJECT_HIERARCHY" AS ph
                  ON ph."PARENT_PROJECT_ID" = cd.project_id
                 AND ph."DEPTH" = 1
               INNER JOIN "PROJECT" AS child
                  ON child."ID" = ph."CHILD_PROJECT_ID"
               WHERE cd."COLLECTION_LOGIC" IS NOT NULL
                 AND child."INACTIVE_SINCE" IS NULL
                 AND (
                   cd."COLLECTION_LOGIC" != 'AGGREGATE_DIRECT_CHILDREN_WITH_TAG'
                   OR EXISTS (
                     SELECT 1
                       FROM "PROJECTS_TAGS" AS pt
                      WHERE pt."PROJECT_ID" = child."ID"
                        AND pt."TAG_ID" = cd."COLLECTION_TAG_ID"
                   )
                 )
                 AND (
                   cd."COLLECTION_LOGIC" != 'AGGREGATE_LATEST_VERSION_CHILDREN'
                   OR child."IS_LATEST"
                 )
            ) CYCLE project_id SET is_cycle USING path
            SELECT COALESCE(SUM(pm."COMPONENTS"), 0) AS components
                 , COALESCE(SUM(pm."VULNERABLECOMPONENTS"), 0) AS "vulnerableComponents"
                 , COALESCE(SUM(pm."VULNERABILITIES"), 0) AS vulnerabilities
                 , COALESCE(SUM(pm."CRITICAL"), 0) AS critical
                 , COALESCE(SUM(pm."HIGH"), 0) AS high
                 , COALESCE(SUM(pm."MEDIUM"), 0) AS medium
                 , COALESCE(SUM(pm."LOW"), 0) AS low
                 , COALESCE(SUM(pm."UNASSIGNED_SEVERITY"), 0) AS unassigned
                 , COALESCE(SUM(pm."KEV"), 0) AS kev
                 , COALESCE(SUM(pm."RISKSCORE"), 0) AS "inheritedRiskScore"
                 , COALESCE(SUM(pm."FINDINGS_TOTAL"), 0) AS "findingsTotal"
                 , COALESCE(SUM(pm."FINDINGS_AUDITED"), 0) AS "findingsAudited"
                 , COALESCE(SUM(pm."FINDINGS_UNAUDITED"), 0) AS "findingsUnaudited"
                 , COALESCE(SUM(pm."SUPPRESSED"), 0) AS suppressed
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_TOTAL"), 0) AS "policyViolationsTotal"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_FAIL"), 0) AS "policyViolationsFail"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_WARN"), 0) AS "policyViolationsWarn"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_INFO"), 0) AS "policyViolationsInfo"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_AUDITED"), 0) AS "policyViolationsAudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_UNAUDITED"), 0) AS "policyViolationsUnaudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_SECURITY_TOTAL"), 0) AS "policyViolationsSecurityTotal"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_SECURITY_AUDITED"), 0) AS "policyViolationsSecurityAudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_SECURITY_UNAUDITED"), 0) AS "policyViolationsSecurityUnaudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_LICENSE_TOTAL"), 0) AS "policyViolationsLicenseTotal"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_LICENSE_AUDITED"), 0) AS "policyViolationsLicenseAudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_LICENSE_UNAUDITED"), 0) AS "policyViolationsLicenseUnaudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_OPERATIONAL_TOTAL"), 0) AS "policyViolationsOperationalTotal"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_OPERATIONAL_AUDITED"), 0) AS "policyViolationsOperationalAudited"
                 , COALESCE(SUM(pm."POLICYVIOLATIONS_OPERATIONAL_UNAUDITED"), 0) AS "policyViolationsOperationalUnaudited"
                 , MIN(pm."FIRST_OCCURRENCE") AS "firstOccurrence"
                 , MAX(pm."LAST_OCCURRENCE") AS "lastOccurrence"
              FROM collection_descendants cd
              LEFT JOIN LATERAL (
                SELECT *
                  FROM "PROJECTMETRICS"
                 WHERE "PROJECT_ID" = cd.project_id
                   AND "LAST_OCCURRENCE" >= (CAST(CURRENT_TIMESTAMP AT TIME ZONE 'UTC' AS date) - INTERVAL '1 day') AT TIME ZONE 'UTC'
                 ORDER BY "LAST_OCCURRENCE" DESC
                 LIMIT 1
              ) pm ON TRUE
             WHERE cd."COLLECTION_LOGIC" IS NULL
            HAVING COUNT(pm."PROJECT_ID") > 0
            """;

    /// Selects the most recent `PROJECTMETRICS` row for a single non-collection project.
    /// Columns are aliased to match the [ProjectMetrics] property names.
    ///
    /// The outer query must alias the source project as `"PROJECT"`.
    String LEAF_METRICS_SUBQUERY = /* language=SQL */ """
            SELECT "COMPONENTS" AS components
                 , "VULNERABLECOMPONENTS" AS "vulnerableComponents"
                 , "VULNERABILITIES" AS vulnerabilities
                 , "CRITICAL" AS critical
                 , "HIGH" AS high
                 , "MEDIUM" AS medium
                 , "LOW" AS low
                 , "UNASSIGNED_SEVERITY" AS unassigned
                 , "KEV" AS kev
                 , "RISKSCORE" AS "inheritedRiskScore"
                 , "FINDINGS_TOTAL" AS "findingsTotal"
                 , "FINDINGS_AUDITED" AS "findingsAudited"
                 , "FINDINGS_UNAUDITED" AS "findingsUnaudited"
                 , "SUPPRESSED" AS suppressed
                 , "POLICYVIOLATIONS_TOTAL" AS "policyViolationsTotal"
                 , "POLICYVIOLATIONS_FAIL" AS "policyViolationsFail"
                 , "POLICYVIOLATIONS_WARN" AS "policyViolationsWarn"
                 , "POLICYVIOLATIONS_INFO" AS "policyViolationsInfo"
                 , "POLICYVIOLATIONS_AUDITED" AS "policyViolationsAudited"
                 , "POLICYVIOLATIONS_UNAUDITED" AS "policyViolationsUnaudited"
                 , "POLICYVIOLATIONS_SECURITY_TOTAL" AS "policyViolationsSecurityTotal"
                 , "POLICYVIOLATIONS_SECURITY_AUDITED" AS "policyViolationsSecurityAudited"
                 , "POLICYVIOLATIONS_SECURITY_UNAUDITED" AS "policyViolationsSecurityUnaudited"
                 , "POLICYVIOLATIONS_LICENSE_TOTAL" AS "policyViolationsLicenseTotal"
                 , "POLICYVIOLATIONS_LICENSE_AUDITED" AS "policyViolationsLicenseAudited"
                 , "POLICYVIOLATIONS_LICENSE_UNAUDITED" AS "policyViolationsLicenseUnaudited"
                 , "POLICYVIOLATIONS_OPERATIONAL_TOTAL" AS "policyViolationsOperationalTotal"
                 , "POLICYVIOLATIONS_OPERATIONAL_AUDITED" AS "policyViolationsOperationalAudited"
                 , "POLICYVIOLATIONS_OPERATIONAL_UNAUDITED" AS "policyViolationsOperationalUnaudited"
                 , "FIRST_OCCURRENCE" AS "firstOccurrence"
                 , "LAST_OCCURRENCE" AS "lastOccurrence"
              FROM "PROJECTMETRICS"
             WHERE "PROJECTMETRICS"."PROJECT_ID" = "PROJECT"."ID"
             ORDER BY "PROJECTMETRICS"."LAST_OCCURRENCE" DESC
             LIMIT 1
            """;

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="includeMetrics" type="boolean" -->
            <#-- @ftlvariable name="whereConditions" type="java.util.Collection<String>" -->
            <#-- @ftlvariable name="collectionMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="leafMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="apiOrderByClause" type="String" -->
            <#-- @ftlvariable name="apiOffsetLimitClause" type="String" -->
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            SELECT "PROJECT"."ID"
                 , "PROJECT"."UUID" AS "uuid"
                 , "GROUP" AS "group"
                 , "NAME" AS "name"
                 , "VERSION" AS "version"
                 , "PROJECT"."CLASSIFIER" AS "classifier"
                 , "PROJECT"."INACTIVE_SINCE" AS "inactiveSince"
                 , "PROJECT"."IS_LATEST" AS "isLatest"
                 , "PROJECT"."COLLECTION_LOGIC" AS "collectionLogic"
                 , "PROJECT"."COLLECTION_TAG_ID" AS "collectionTagId"
                 , (
                     SELECT ARRAY_AGG("TAG"."NAME")
                       FROM "TAG"
                      INNER JOIN "PROJECTS_TAGS"
                         ON "PROJECTS_TAGS"."TAG_ID" = "TAG"."ID"
                      WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                   ) AS "tags"
                 , (
                     SELECT ARRAY_AGG("TEAM"."NAME")
                       FROM "TEAM"
                      INNER JOIN "PROJECT_ACCESS_TEAMS"
                         ON "PROJECT_ACCESS_TEAMS"."TEAM_ID" = "TEAM"."ID"
                      WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                   ) AS "teams"
                 , "PROJECT"."LAST_BOM_IMPORTED" AS "lastBomImport"
                 , "PROJECT"."LAST_BOM_IMPORTED_FORMAT" AS "lastBomImportFormat"
                 , CASE
                     WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                     THEN cm."inheritedRiskScore"
                     ELSE "PROJECT"."LAST_RISKSCORE"
                   END AS "lastRiskScore"
                 , (
                     SELECT EXISTS(
                       SELECT 1
                         FROM "PROJECT" AS "CHILD_PROJECT"
                        WHERE "CHILD_PROJECT"."PARENT_PROJECT_ID" = "PROJECT"."ID")
                   ) AS "hasChildren"
            <#if includeMetrics>
                 , CASE
                     WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                     THEN TO_JSONB(cm.*)
                     ELSE (SELECT TO_JSONB(m) FROM (${leafMetricsSubquery}) AS m)
                   END AS "metrics"
            </#if>
              FROM "PROJECT"
            <#--
                NB: We are forced to do this lateral join unconditionally, because callers expect
                lastRiskScore to be returned, but collection projects have no precomputed
                LAST_RISKSCORE column. In a future query backing a hypothetical API v2 endpoint,
                lastRiskScore should be an expandable field to work around this.
            -->
              LEFT JOIN LATERAL (${collectionMetricsSubquery}) AS cm
                ON "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
             WHERE ${apiProjectAclCondition}
               AND ${whereConditions?join(" AND ")}
            <#if apiOrderByClause??>
              ${apiOrderByClause}
            <#else>
             ORDER BY "name", "PROJECT"."ID"
            </#if>
            ${apiOffsetLimitClause!}
            """)
    @AllowApiOrdering(
            alwaysBy = @AllowApiOrdering.AlwaysBy(queryName = "\"PROJECT\".\"ID\""),
            by = {
                @AllowApiOrdering.Column(name = "group"),
                @AllowApiOrdering.Column(name = "name"),
                @AllowApiOrdering.Column(name = "version"),
                @AllowApiOrdering.Column(name = "classifier"),
                @AllowApiOrdering.Column(name = "inactiveSince"),
                @AllowApiOrdering.Column(name = "isLatest"),
                @AllowApiOrdering.Column(name = "lastBomImport"),
                @AllowApiOrdering.Column(name = "lastBomImportFormat"),
                @AllowApiOrdering.Column(name = "lastRiskScore")
            })
    @AllowUnusedBindings
    List<ConciseProjectListRow> queryPageConcise(
            @Define ArrayList<String> whereConditions,
            @BindMap Map<String, Object> queryParams,
            @Define boolean includeMetrics,
            @Define @CompileTimeConstant String collectionMetricsSubquery,
            @Define @CompileTimeConstant String leafMetricsSubquery);

    default Page<ConciseProjectListRow> getPageConcise(ListProjectsConciseQuery query) {
        if (query.parentUuidFilter() != null && !Boolean.TRUE.equals(isAccessible(query.parentUuidFilter()))) {
            return Page.empty();
        }

        final var whereConditions = new ArrayList<String>();
        final var queryParams = new HashMap<String, Object>();
        whereConditions.add("TRUE");
        if (query.nameFilter() != null) {
            whereConditions.add("\"PROJECT\".\"NAME\" = :nameFilter");
            queryParams.put("nameFilter", query.nameFilter());
        }
        if (query.versionFilter() != null) {
            whereConditions.add("\"PROJECT\".\"VERSION\" = :versionFilter");
            queryParams.put("versionFilter", query.versionFilter());
        }
        if (query.classifierFilter() != null) {
            whereConditions.add("\"PROJECT\".\"CLASSIFIER\" = :classifierFilter");
            queryParams.put("classifierFilter", query.classifierFilter());
        }
        if (query.tagFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECTS_TAGS"
                       INNER JOIN "TAG"
                          ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                       WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                         AND "TAG"."NAME" = :tagFilter
                    )""");
            queryParams.put("tagFilter", query.tagFilter());
        }
        if (query.teamFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT_ACCESS_TEAMS"
                       INNER JOIN "TEAM"
                          ON "TEAM"."ID" = "PROJECT_ACCESS_TEAMS"."TEAM_ID"
                       WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                         AND "TEAM"."NAME" = :teamFilter
                    )""");
            queryParams.put("teamFilter", query.teamFilter());
        }
        if (Boolean.TRUE.equals(query.activeFilter())) {
            whereConditions.add("\"PROJECT\".\"INACTIVE_SINCE\" IS NULL");
        }
        if (query.onlyRootFilter() != null) {
            if (query.onlyRootFilter()) {
                whereConditions.add("\"PROJECT\".\"PARENT_PROJECT_ID\" IS NULL");
            }
        } else if (query.parentUuidFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT" AS "PARENT_PROJECT"
                       WHERE "PARENT_PROJECT"."ID" = "PROJECT"."PARENT_PROJECT_ID"
                         AND "PARENT_PROJECT"."UUID" = :parentUuidFilter
                    )""");
            queryParams.put("parentUuidFilter", query.parentUuidFilter());
        }
        if (query.searchText() != null) {
            whereConditions.add(/* language=SQL */ """
                    (
                      LOWER("PROJECT"."NAME") LIKE ('%' || LOWER(:searchTextLike) || '%') ESCAPE '!'
                      OR EXISTS (
                        SELECT 1
                          FROM "PROJECTS_TAGS"
                         INNER JOIN "TAG"
                            ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                         WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                           AND "TAG"."NAME" = :searchText
                      )
                    )""");
            queryParams.put("searchText", query.searchText());
            queryParams.put("searchTextLike", escapeLikePattern(query.searchText()));
        }

        return withJitDisabled(() -> {
            // NB: Count is executed separately from the main query, because including
            // `COUNT(*) OVER()` in the main query forces Postgres to materialize all rows,
            // including LATERAL joins *BEFORE* applying filters and limits.
            //
            // Since calculating metrics for collection projects requires recursive subqueries,
            // this would be extremely expensive. Counting in a separate query bypasses this.
            final TotalCount totalCount = getBoundedTotalCountWithProjectAcl(
                    "FROM \"PROJECT\" WHERE " + String.join(" AND ", whereConditions),
                    queryParams,
                    /* threshold */ null,
                    "\"PROJECT\".\"ID\"");

            final List<ConciseProjectListRow> rows = queryPageConcise(
                    whereConditions,
                    queryParams,
                    query.includeMetrics(),
                    COLLECTION_METRICS_SUBQUERY,
                    LEAF_METRICS_SUBQUERY);

            return new Page<>(rows, /* nextPageToken */ null, totalCount);
        });
    }

    record ConciseProjectListRow(
            long id,
            UUID uuid,
            String group,
            String name,
            String version,
            String classifier,
            @Nullable Instant inactiveSince,
            boolean isLatest,
            @Nullable ProjectCollectionLogic collectionLogic,
            @Nullable Long collectionTagId,
            List<String> tags,
            List<String> teams,
            @Nullable Instant lastBomImport,
            @Nullable String lastBomImportFormat,
            @Nullable Double lastRiskScore,
            boolean hasChildren,
            @Nullable @Json ConciseProjectMetricsRow metrics) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ConciseProjectMetricsRow(
            int components,
            int critical,
            int high,
            int kev,
            int low,
            int medium,
            int policyViolationsFail,
            int policyViolationsInfo,
            int policyViolationsLicenseTotal,
            int policyViolationsOperationalTotal,
            int policyViolationsSecurityTotal,
            int policyViolationsTotal,
            int policyViolationsWarn,
            double inheritedRiskScore,
            int unassigned,
            int vulnerabilities) {}

    record ListProjectsRowV1(
            UUID uuid,
            @Nullable String group,
            String name,
            @Nullable String version,
            @Nullable Classifier classifier,
            @Nullable String description,
            @Nullable String publisher,
            @Nullable String purl,
            @Nullable String swidTagId,
            @Nullable String cpe,
            @Nullable String directDependencies,
            boolean isLatest,
            @Nullable Date inactiveSince,
            @Nullable Date lastBomImport,
            @Nullable String lastBomImportFormat,
            @Nullable Date lastVulnerabilityAnalysis,
            @Nullable Double lastInheritedRiskScore,
            @Nullable List<ExternalReference> externalReferences,
            @Nullable OrganizationalEntity supplier,
            @Nullable OrganizationalEntity manufacturer,
            @Nullable List<OrganizationalContact> authors,
            @Nullable List<String> tagNames,
            @Json @ColumnName("metadataJson") @Nullable ProjectMetadata metadata,
            @Json @ColumnName("metricsJson") @Nullable ProjectMetrics metrics,
            @Nullable ProjectCollectionLogic collectionLogic,
            @Nullable String collectionTagName,
            @Nullable UUID parentUuid,
            @Nullable String parentName,
            @Nullable String parentVersion,
            boolean hasChildren) {}

    record ListProjectsRowV2(
            long id,
            UUID uuid,
            @Nullable String group,
            String name,
            @Nullable String version,
            @Nullable Classifier classifier,
            boolean isLatest,
            @Nullable Date inactiveSince,
            @Nullable Date lastBomImport,
            @Nullable String lastBomImportFormat,
            @Nullable Double lastInheritedRiskScore,
            @Nullable List<String> tagNames,
            @Nullable List<String> teamNames,
            @Json @ColumnName("metricsJson") @Nullable ProjectMetrics metrics,
            @Nullable ProjectCollectionLogic collectionLogic,
            @Nullable String collectionTagName,
            @Nullable UUID parentUuid,
            @Nullable String parentName,
            @Nullable String parentVersion,
            boolean hasChildren) {}

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="includeMetrics" type="boolean" -->
            <#-- @ftlvariable name="whereConditions" type="java.util.Collection<String>" -->
            <#-- @ftlvariable name="collectionMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="leafMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="apiOrderByClause" type="String" -->
            <#-- @ftlvariable name="apiOffsetLimitClause" type="String" -->
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            SELECT "PROJECT"."ID"
                 , "PROJECT"."CLASSIFIER" AS "classifier"
                 , "PROJECT"."CPE"
                 , "PROJECT"."DESCRIPTION"
                 , "PROJECT"."DIRECT_DEPENDENCIES"
                 , "PROJECT"."EXTERNAL_REFERENCES"
                 , "PROJECT"."GROUP" AS "group"
                 , "PROJECT"."LAST_BOM_IMPORTED" AS "lastBomImport"
                 , "PROJECT"."LAST_BOM_IMPORTED_FORMAT" AS "lastBomImportFormat"
                 , "PROJECT"."LAST_VULNERABILITY_ANALYSIS"
                 , CASE
                     WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                     THEN cm."inheritedRiskScore"
                     ELSE "PROJECT"."LAST_RISKSCORE"
                   END AS "lastInheritedRiskScore"
                 , (
                     SELECT EXISTS(
                       SELECT 1
                         FROM "PROJECT" AS "CHILD_PROJECT"
                        WHERE "CHILD_PROJECT"."PARENT_PROJECT_ID" = "PROJECT"."ID")
                   ) AS "hasChildren"
                 , "PROJECT"."NAME" AS "name"
                 , "PROJECT"."PUBLISHER"
                 , "PROJECT"."PURL"
                 , "PROJECT"."SWIDTAGID"
                 , "PROJECT"."UUID"
                 , "PROJECT"."VERSION" AS "version"
                 , "PROJECT"."SUPPLIER"
                 , "PROJECT"."MANUFACTURER"
                 , "PROJECT"."AUTHORS"
                 , "PROJECT"."IS_LATEST" AS "isLatest"
                 , "PROJECT"."INACTIVE_SINCE" AS "inactiveSince"
                 , "PROJECT"."COLLECTION_LOGIC"
                 , collection_tag."NAME" AS "collectionTagName"
                 , (
                     SELECT ARRAY_AGG("TAG"."NAME")
                       FROM "TAG"
                      INNER JOIN "PROJECTS_TAGS"
                         ON "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                      WHERE "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                   ) AS "tagNames"
                 , (
                     SELECT JSONB_STRIP_NULLS(JSONB_BUILD_OBJECT(
                              'supplier', "SUPPLIER"::JSONB,
                              'authors', "AUTHORS"::JSONB,
                              'tools', "TOOLS"::JSONB
                            ))
                       FROM "PROJECT_METADATA"
                      WHERE "PROJECT_METADATA"."PROJECT_ID" = "PROJECT"."ID"
                   ) AS "metadataJson"
            <#if includeMetrics>
                 , CASE
                     WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                     THEN TO_JSONB(cm.*)
                     ELSE (SELECT TO_JSONB(m) FROM (${leafMetricsSubquery}) AS m)
                   END AS "metricsJson"
            </#if>
                 , parent."UUID" AS "parentUuid"
                 , parent."NAME" AS "parentName"
                 , parent."VERSION" AS "parentVersion"
              FROM "PROJECT"
            <#--
                NB: We are forced to do this lateral join unconditionally, because callers expect
                lastInheritedRiskScore to be returned, but collection projects have no precomputed
                LAST_RISKSCORE column. In a future query backing a hypothetical API v2 endpoint,
                lastInheritedRiskScore should be an expandable field to work around this.
            -->
              LEFT JOIN "PROJECT" AS parent
                ON "PROJECT"."PARENT_PROJECT_ID" IS NOT NULL
               AND parent."ID" = "PROJECT"."PARENT_PROJECT_ID"
              LEFT JOIN LATERAL (${collectionMetricsSubquery}) AS cm
                ON "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
              LEFT JOIN "TAG" AS collection_tag
                ON collection_tag."ID" = "PROJECT"."COLLECTION_TAG_ID"
             WHERE ${apiProjectAclCondition}
               AND ${whereConditions?join(" AND ")}
            <#if apiOrderByClause??>
                ${apiOrderByClause}
            <#else>
                ORDER BY "name", "PROJECT"."ID"
            </#if>
            ${apiOffsetLimitClause!}
            """)
    @AllowApiOrdering(
            alwaysBy = @AllowApiOrdering.AlwaysBy(queryName = "\"PROJECT\".\"ID\""),
            by = {
                @AllowApiOrdering.Column(name = "group"),
                @AllowApiOrdering.Column(name = "name"),
                @AllowApiOrdering.Column(name = "version"),
                @AllowApiOrdering.Column(name = "classifier"),
                @AllowApiOrdering.Column(name = "inactiveSince"),
                @AllowApiOrdering.Column(name = "isLatest"),
                @AllowApiOrdering.Column(name = "lastBomImport"),
                @AllowApiOrdering.Column(name = "lastBomImportFormat"),
                @AllowApiOrdering.Column(name = "lastInheritedRiskScore")
            })
    @RegisterConstructorMapper(ListProjectsRowV1.class)
    @AllowUnusedBindings
    List<ListProjectsRowV1> getProjects(
            @Define ArrayList<String> whereConditions,
            @BindMap Map<String, Object> queryParams,
            @Define boolean includeMetrics,
            @Define @CompileTimeConstant String collectionMetricsSubquery,
            @Define @CompileTimeConstant String leafMetricsSubquery);

    default Page<ListProjectsRowV1> getProjects(ListProjectsQuery query) {
        final var whereConditions = new ArrayList<String>();
        final var queryParams = new HashMap<String, Object>();
        whereConditions.add("TRUE");
        if (query.nameFilter() != null) {
            whereConditions.add("\"PROJECT\".\"NAME\" = :nameFilter");
            queryParams.put("nameFilter", query.nameFilter());
        }
        if (query.classifierFilter() != null) {
            whereConditions.add("\"PROJECT\".\"CLASSIFIER\" = :classifierFilter");
            queryParams.put("classifierFilter", query.classifierFilter());
        }
        if (query.tagFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECTS_TAGS"
                       INNER JOIN "TAG"
                          ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                       WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                         AND "TAG"."NAME" = :tagFilter
                    )""");
            queryParams.put("tagFilter", query.tagFilter());
        }
        if (query.teamFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT_ACCESS_TEAMS"
                       INNER JOIN "TEAM"
                          ON "TEAM"."ID" = "PROJECT_ACCESS_TEAMS"."TEAM_ID"
                       WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                         AND "TEAM"."NAME" = :teamFilter
                    )""");
            queryParams.put("teamFilter", query.teamFilter());
        }
        if (query.notAssignedToTeamWithUuidFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    NOT EXISTS (
                      SELECT 1
                        FROM "PROJECT_ACCESS_TEAMS"
                       INNER JOIN "TEAM"
                          ON "TEAM"."ID" = "PROJECT_ACCESS_TEAMS"."TEAM_ID"
                       WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                         AND "TEAM"."UUID" = :notAssignedToTeamWithUuidFilter
                    )""");
            queryParams.put("notAssignedToTeamWithUuidFilter", query.notAssignedToTeamWithUuidFilter());
        }
        if (query.parentUuidFilter() != null) {
            whereConditions.add(/* language=SQL */ """
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT" AS "PARENT_PROJECT"
                       WHERE "PARENT_PROJECT"."ID" = "PROJECT"."PARENT_PROJECT_ID"
                         AND "PARENT_PROJECT"."UUID" = :parentUuidFilter
                    )""");
            queryParams.put("parentUuidFilter", query.parentUuidFilter());
        }
        if (query.excludeDescendantsOfUuid() != null) {
            whereConditions.add(/* language=SQL */ """
                    NOT EXISTS (
                      SELECT 1
                        FROM "PROJECT_HIERARCHY"
                       INNER JOIN "PROJECT" AS "ANCESTOR_PROJECT"
                          ON "ANCESTOR_PROJECT"."ID" = "PROJECT_HIERARCHY"."PARENT_PROJECT_ID"
                       WHERE "ANCESTOR_PROJECT"."UUID" = :excludeDescendantsOfUuid
                         AND "PROJECT_HIERARCHY"."CHILD_PROJECT_ID" = "PROJECT"."ID"
                    )""");
            queryParams.put("excludeDescendantsOfUuid", query.excludeDescendantsOfUuid());
        }
        if (query.excludeInactive()) {
            whereConditions.add("\"PROJECT\".\"INACTIVE_SINCE\" IS NULL");
        }
        if (query.onlyRoot()) {
            whereConditions.add("\"PROJECT\".\"PARENT_PROJECT_ID\" IS NULL");
        }
        if (query.searchText() != null) {
            whereConditions.add(/* language=SQL */ """
                    (
                      LOWER("PROJECT"."NAME") LIKE ('%' || LOWER(:searchTextLike) || '%') ESCAPE '!'
                      OR EXISTS (
                        SELECT 1
                          FROM "PROJECTS_TAGS"
                         INNER JOIN "TAG"
                            ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                         WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                           AND "TAG"."NAME" = :searchText
                      )
                    )""");
            queryParams.put("searchText", query.searchText());
            queryParams.put("searchTextLike", escapeLikePattern(query.searchText()));
        }

        return withJitDisabled(() -> {
            // Count is run separately so the LATERAL fan-out and per-row SubPlans
            // in the page query stay bounded to the page rows. Without this, the
            // `COUNT(*) OVER()` window function would force materialization of
            // every filtered row through the LATERAL.
            final TotalCount totalCount = getBoundedTotalCountWithProjectAcl(
                    "FROM \"PROJECT\" WHERE " + String.join(" AND ", whereConditions),
                    queryParams,
                    /* threshold */ null,
                    "\"PROJECT\".\"ID\"");

            final List<ListProjectsRowV1> rows = getProjects(
                    whereConditions,
                    queryParams,
                    query.includeMetrics(),
                    COLLECTION_METRICS_SUBQUERY,
                    LEAF_METRICS_SUBQUERY);

            return new Page<>(
                    rows, /* nextPageToken */ null, new TotalCount(totalCount.value(), TotalCount.Type.EXACT));
        });
    }

    default Page<ListProjectsRowV2> listAllProjects(ListAllProjectsQuery query) {
        if (query.parentUuid() != null && !Boolean.TRUE.equals(isAccessible(query.parentUuid()))) {
            return Page.empty();
        }
        if (query.ancestorUuid() != null && !Boolean.TRUE.equals(isAccessible(query.ancestorUuid()))) {
            return Page.empty();
        }

        final PageTokenEncoder pageTokenEncoder =
                getHandle().getConfig(PaginationConfig.class).getPageTokenEncoder();
        final var decodedPageToken = pageTokenEncoder.decode(query.pageToken(), ListAllProjectsQuery.PageToken.class);

        final var whereConditions = new ArrayList<String>();
        final var queryParams = new HashMap<String, Object>();
        whereConditions.add("TRUE");

        if (query.nameContains() != null) {
            whereConditions.add("LOWER(\"PROJECT\".\"NAME\") LIKE ('%' || LOWER(:nameContains) || '%') ESCAPE '!'");
            queryParams.put("nameContains", escapeLikePattern(query.nameContains()));
        }
        if (query.versionContains() != null) {
            whereConditions.add(
                    "LOWER(\"PROJECT\".\"VERSION\") LIKE ('%' || LOWER(:versionContains) || '%') ESCAPE '!'");
            queryParams.put("versionContains", escapeLikePattern(query.versionContains()));
        }
        if (query.tags() != null && !query.tags().isEmpty()) {
            for (int i = 0; i < query.tags().size(); i++) {
                final String paramName = "tagFilter" + i;
                whereConditions.add("""
                        EXISTS (
                          SELECT 1
                            FROM "PROJECTS_TAGS"
                           INNER JOIN "TAG"
                              ON "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                           WHERE "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                             AND LOWER("TAG"."NAME") = LOWER(:%s)
                        )""".formatted(paramName));
                queryParams.put(paramName, query.tags().get(i));
            }
        }
        if (query.teams() != null && !query.teams().isEmpty()) {
            whereConditions.add("""
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT_ACCESS_TEAMS"
                       INNER JOIN "TEAM"
                          ON "TEAM"."ID" = "PROJECT_ACCESS_TEAMS"."TEAM_ID"
                       WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                         AND LOWER("TEAM"."NAME") = ANY(:teams)
                    )""");
            queryParams.put(
                    "teams",
                    query.teams().stream()
                            .map(name -> name.toLowerCase(Locale.ROOT))
                            .toArray(String[]::new));
        }
        if (query.parentUuid() != null) {
            whereConditions.add("""
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT" AS "PARENT_PROJECT"
                       WHERE "PARENT_PROJECT"."ID" = "PROJECT"."PARENT_PROJECT_ID"
                         AND "PARENT_PROJECT"."UUID" = :parentUuid
                    )""");
            queryParams.put("parentUuid", query.parentUuid());
        }
        if (query.ancestorUuid() != null) {
            whereConditions.add("""
                    EXISTS (
                      SELECT 1
                        FROM "PROJECT_HIERARCHY"
                       INNER JOIN "PROJECT" AS "ANCESTOR_PROJECT"
                          ON "ANCESTOR_PROJECT"."ID" = "PROJECT_HIERARCHY"."PARENT_PROJECT_ID"
                       WHERE "ANCESTOR_PROJECT"."UUID" = :ancestorUuid
                         AND "PROJECT_HIERARCHY"."CHILD_PROJECT_ID" = "PROJECT"."ID"
                         AND "PROJECT_HIERARCHY"."DEPTH" > 0
                    )""");
            queryParams.put("ancestorUuid", query.ancestorUuid());
        }
        if (Boolean.TRUE.equals(query.onlyRoot())) {
            whereConditions.add("\"PROJECT\".\"PARENT_PROJECT_ID\" IS NULL");
        }
        if (query.isActive() != null) {
            whereConditions.add(
                    query.isActive()
                            ? "\"PROJECT\".\"INACTIVE_SINCE\" IS NULL"
                            : "\"PROJECT\".\"INACTIVE_SINCE\" IS NOT NULL");
        }
        if (query.isLatest() != null) {
            whereConditions.add(query.isLatest() ? "\"PROJECT\".\"IS_LATEST\"" : "NOT \"PROJECT\".\"IS_LATEST\"");
        }
        if (query.lastBomImportSince() != null || query.lastBomImportBefore() != null) {
            whereConditions.add("\"PROJECT\".\"LAST_BOM_IMPORTED\" IS NOT NULL");
            if (query.lastBomImportSince() != null) {
                whereConditions.add("\"PROJECT\".\"LAST_BOM_IMPORTED\" >= :lastBomImportSince");
                queryParams.put("lastBomImportSince", query.lastBomImportSince());
            }
            if (query.lastBomImportBefore() != null) {
                whereConditions.add("\"PROJECT\".\"LAST_BOM_IMPORTED\" < :lastBomImportBefore");
                queryParams.put("lastBomImportBefore", query.lastBomImportBefore());
            }
        }
        if (query.classifiers() != null && !query.classifiers().isEmpty()) {
            whereConditions.add("\"PROJECT\".\"CLASSIFIER\" = ANY(:classifiers)");
            queryParams.put("classifiers", query.classifiers().toArray(String[]::new));
        }

        return withJitDisabled(() -> {
            final TotalCount totalCount;
            final ListAllProjectsQuery.SortBy effectiveSortBy;
            final SortDirection effectiveSortDirection;

            if (decodedPageToken != null) {
                totalCount = decodedPageToken.totalCount();
                effectiveSortBy = decodedPageToken.sortBy() != null
                        ? decodedPageToken.sortBy()
                        : ListAllProjectsQuery.SortBy.NAME;
                effectiveSortDirection = decodedPageToken.sortDirection();
                queryParams.put(
                        "lastSortValue",
                        switch (effectiveSortBy) {
                            case NAME -> decodedPageToken.lastName();
                            case GROUP -> decodedPageToken.lastGroup();
                            case LAST_BOM_IMPORTED ->
                                decodedPageToken.lastBomImport() != null
                                        ? Instant.ofEpochMilli(decodedPageToken.lastBomImport())
                                        : null;
                            case LAST_RISKSCORE -> decodedPageToken.lastInheritedRiskScore();
                        });
            } else {
                totalCount = getBoundedTotalCountWithProjectAcl(
                        "FROM \"PROJECT\" WHERE " + String.join(" AND ", whereConditions),
                        queryParams,
                        500,
                        "\"PROJECT\".\"ID\"");
                effectiveSortBy = query.sortBy() != null ? query.sortBy() : ListAllProjectsQuery.SortBy.NAME;
                effectiveSortDirection = query.sortDirection() != null ? query.sortDirection() : SortDirection.ASC;
            }

            final List<ListProjectsRowV2> rows = listAllProjects(
                    whereConditions,
                    queryParams,
                    query.limit() + 1,
                    query.includeMetrics(),
                    query.includeParent(),
                    query.includeTeams(),
                    decodedPageToken != null ? decodedPageToken.lastId() : null,
                    effectiveSortBy,
                    effectiveSortDirection,
                    decodedPageToken != null,
                    COLLECTION_METRICS_SUBQUERY,
                    LEAF_METRICS_SUBQUERY);

            final List<ListProjectsRowV2> resultRows =
                    rows.size() > query.limit() ? rows.subList(0, query.limit()) : rows;

            final ListAllProjectsQuery.PageToken nextPageToken;
            if (rows.size() > query.limit()) {
                final ListProjectsRowV2 lastRow = resultRows.getLast();
                nextPageToken = new ListAllProjectsQuery.PageToken(
                        lastRow.id(),
                        effectiveSortBy == ListAllProjectsQuery.SortBy.NAME ? lastRow.name() : null,
                        effectiveSortBy == ListAllProjectsQuery.SortBy.GROUP ? lastRow.group() : null,
                        effectiveSortBy == ListAllProjectsQuery.SortBy.LAST_BOM_IMPORTED
                                        && lastRow.lastBomImport() != null
                                ? lastRow.lastBomImport().getTime()
                                : null,
                        effectiveSortBy == ListAllProjectsQuery.SortBy.LAST_RISKSCORE
                                ? lastRow.lastInheritedRiskScore()
                                : null,
                        effectiveSortBy,
                        effectiveSortDirection,
                        totalCount);
            } else {
                nextPageToken = null;
            }

            return new Page<>(resultRows, pageTokenEncoder.encode(nextPageToken), totalCount);
        });
    }

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="includeMetrics" type="boolean" -->
            <#-- @ftlvariable name="includeParent" type="boolean" -->
            <#-- @ftlvariable name="includeTeams" type="boolean" -->
            <#-- @ftlvariable name="whereConditions" type="java.util.Collection<String>" -->
            <#-- @ftlvariable name="collectionMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="leafMetricsSubquery" type="String" -->
            <#-- @ftlvariable name="sortByColumn" type="org.dependencytrack.persistence.jdbi.query.ListAllProjectsQuery.SortBy" -->
            <#-- @ftlvariable name="sortDirection" type="org.dependencytrack.common.pagination.SortDirection" -->
            <#-- @ftlvariable name="hasCursor" type="boolean" -->
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            <#assign lastInheritedRiskScoreExpression>
                CASE
                  WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                  THEN cm."inheritedRiskScore"
                  ELSE "PROJECT"."LAST_RISKSCORE"
                END
            </#assign>
            SELECT "PROJECT"."ID"
                 , "PROJECT"."CLASSIFIER" AS "classifier"
                 , "PROJECT"."GROUP" AS "group"
                 , "PROJECT"."LAST_BOM_IMPORTED" AS "lastBomImport"
                 , "PROJECT"."LAST_BOM_IMPORTED_FORMAT" AS "lastBomImportFormat"
                 , ${lastInheritedRiskScoreExpression} AS "lastInheritedRiskScore"
                 , (
                     SELECT EXISTS(
                       SELECT 1
                         FROM "PROJECT" AS "CHILD_PROJECT"
                        WHERE "CHILD_PROJECT"."PARENT_PROJECT_ID" = "PROJECT"."ID")
                   ) AS "hasChildren"
                 , "PROJECT"."NAME" AS "name"
                 , "PROJECT"."UUID"
                 , "PROJECT"."VERSION" AS "version"
                 , "PROJECT"."IS_LATEST" AS "isLatest"
                 , "PROJECT"."INACTIVE_SINCE" AS "inactiveSince"
                 , "PROJECT"."COLLECTION_LOGIC"
                 , collection_tag."NAME" AS "collectionTagName"
                 , (
                     SELECT ARRAY_AGG("TAG"."NAME")
                       FROM "TAG"
                      INNER JOIN "PROJECTS_TAGS"
                         ON "PROJECTS_TAGS"."PROJECT_ID" = "PROJECT"."ID"
                      WHERE "TAG"."ID" = "PROJECTS_TAGS"."TAG_ID"
                   ) AS "tagNames"
            <#if includeTeams>
                 , (
                     SELECT ARRAY_AGG("TEAM"."NAME")
                       FROM "TEAM"
                      INNER JOIN "PROJECT_ACCESS_TEAMS"
                         ON "PROJECT_ACCESS_TEAMS"."TEAM_ID" = "TEAM"."ID"
                      WHERE "PROJECT_ACCESS_TEAMS"."PROJECT_ID" = "PROJECT"."ID"
                   ) AS "teamNames"
            </#if>
            <#if includeMetrics>
                 , CASE
                     WHEN "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
                     THEN TO_JSONB(cm.*)
                     ELSE (SELECT TO_JSONB(m) FROM (${leafMetricsSubquery}) AS m)
                   END AS "metricsJson"
            </#if>
            <#if includeParent>
                 , parent."UUID" AS "parentUuid"
                 , parent."NAME" AS "parentName"
                 , parent."VERSION" AS "parentVersion"
            </#if>
              FROM "PROJECT"
            <#if includeParent>
              LEFT JOIN "PROJECT" AS parent
                ON "PROJECT"."PARENT_PROJECT_ID" IS NOT NULL
               AND parent."ID" = "PROJECT"."PARENT_PROJECT_ID"
            </#if>
              LEFT JOIN LATERAL (${collectionMetricsSubquery}) AS cm
                ON "PROJECT"."COLLECTION_LOGIC" IS NOT NULL
              LEFT JOIN "TAG" AS collection_tag
                ON collection_tag."ID" = "PROJECT"."COLLECTION_TAG_ID"
             WHERE ${apiProjectAclCondition}
               AND ${whereConditions?join(" AND ")}
            <#assign castedLastSortValue>
                <#if sortByColumn?has_content && sortByColumn == "LAST_BOM_IMPORTED">CAST(:lastSortValue AS TIMESTAMPTZ)
                <#elseif sortByColumn?has_content && sortByColumn == "LAST_RISKSCORE">CAST(:lastSortValue AS DOUBLE PRECISION)
                <#else>CAST(:lastSortValue AS TEXT)
                </#if>
            </#assign>
            <#assign sortByExpression>
                <#if sortByColumn?has_content && sortByColumn == "LAST_RISKSCORE">
                    ${lastInheritedRiskScoreExpression}
                <#elseif sortByColumn?has_content>
                    "PROJECT"."${sortByColumn}"
                <#else>
                    NULL
                </#if>
            </#assign>
            <#if hasCursor && sortByColumn?has_content>
               <#if sortDirection == "DESC">
                   AND ((${castedLastSortValue} IS NULL AND (${sortByExpression}) IS NULL AND "PROJECT"."ID" > :lastId)
                        OR (${castedLastSortValue} IS NULL AND (${sortByExpression}) IS NOT NULL)
                        OR (${castedLastSortValue} IS NOT NULL AND (${sortByExpression}) IS NOT NULL
                            AND ((${sortByExpression}) < ${castedLastSortValue}
                                 OR ((${sortByExpression}) = ${castedLastSortValue} AND "PROJECT"."ID" > :lastId))))
               <#else>
                   AND ((${castedLastSortValue} IS NULL AND (${sortByExpression}) IS NULL AND "PROJECT"."ID" > :lastId)
                        OR (${castedLastSortValue} IS NOT NULL AND (${sortByExpression}) IS NOT NULL
                            AND ((${sortByExpression}) > ${castedLastSortValue}
                                 OR ((${sortByExpression}) = ${castedLastSortValue} AND "PROJECT"."ID" > :lastId)))
                        OR (${castedLastSortValue} IS NOT NULL AND (${sortByExpression}) IS NULL))
               </#if>
            <#elseif hasCursor>
               AND "PROJECT"."ID" > :lastId
            </#if>
            <#if sortByColumn?has_content>
             ORDER BY (${sortByExpression}) ${sortDirection!"ASC"}, "PROJECT"."ID" ASC
            <#else>
             ORDER BY "PROJECT"."NAME" ASC, "PROJECT"."ID" ASC
            </#if>
             LIMIT :limit
            """)
    @RegisterConstructorMapper(ListProjectsRowV2.class)
    @AllowUnusedBindings
    List<ListProjectsRowV2> listAllProjects(
            @Define ArrayList<String> whereConditions,
            @BindMap Map<String, Object> queryParams,
            @Bind int limit,
            @Define boolean includeMetrics,
            @Define boolean includeParent,
            @Define boolean includeTeams,
            @Bind Long lastId,
            @Define ListAllProjectsQuery.SortBy sortByColumn,
            @Define SortDirection sortDirection,
            @Define boolean hasCursor,
            @Define @CompileTimeConstant String collectionMetricsSubquery,
            @Define @CompileTimeConstant String leafMetricsSubquery);

    @SqlUpdate("""
            DELETE
              FROM "PROJECT"
             WHERE "UUID" = :projectUuid
            """)
    int deleteProject(@Bind final UUID projectUuid);

    /**
     * Deletes accessible projects and returns a row for each removed project,
     * including descendants removed by {@code ON DELETE CASCADE}.
     * {@code ancestorUuid} is {@code null} for explicitly requested projects;
     * otherwise it is the closest requested ancestor.
     */
    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            WITH
            cte_locked AS (
              SELECT "ID"
                FROM "PROJECT"
               WHERE ${apiProjectAclCondition}
                 AND "UUID" = ANY(:projectUuids)
               ORDER BY "ID"
                 FOR UPDATE
            ),
            cte_deleted AS (
              DELETE
                FROM "PROJECT"
               WHERE "ID" IN (SELECT "ID" FROM cte_locked)
              RETURNING "ID"
            )
            SELECT DISTINCT ON (project."ID")
                   project."UUID" AS "UUID"
                 , project."NAME" AS "NAME"
                 , project."VERSION" AS "VERSION"
                 , CASE WHEN ph."DEPTH" = 0 THEN NULL ELSE ancestor."UUID" END AS "ANCESTOR_UUID"
                 , ARRAY(
                     SELECT bom."ORIGINAL_FILE_METADATA"
                       FROM "BOM" AS bom
                      WHERE bom."PROJECT_ID" = project."ID"
                        AND bom."ORIGINAL_FILE_METADATA" IS NOT NULL
                   ) AS "ORIGINAL_BOM_FILES_METADATA"
              FROM "PROJECT_HIERARCHY" AS ph
             INNER JOIN "PROJECT" AS ancestor
                ON ancestor."ID" = ph."PARENT_PROJECT_ID"
             INNER JOIN "PROJECT" AS project
                ON project."ID" = ph."CHILD_PROJECT_ID"
             WHERE ph."PARENT_PROJECT_ID" IN (SELECT "ID" FROM cte_deleted)
             ORDER BY project."ID"
                    , ph."DEPTH"
            """)
    @RegisterConstructorMapper(DeletedProjectRow.class)
    List<DeletedProjectRow> deleteProjects(@Bind Collection<UUID> projectUuids);

    record DeletedProjectRow(
            UUID uuid,
            String name,
            @Nullable String version,
            @Nullable UUID ancestorUuid,
            List<byte[]> originalBomFilesMetadata) {}

    /**
     * Deletes accessible projects and returns both the deleted projects and
     * retained original BOM file metadata that requires cleanup.
     *
     * <p>File cleanup must be performed after the deletion transaction commits.</p>
     */
    default ProjectDeletionResult<DeletedProjectRow> deleteProjectsWithOriginalBomFiles(
            final Collection<UUID> projectUuids) {
        final List<DeletedProjectRow> deletedProjects = deleteProjects(projectUuids);
        final List<OriginalBomFileMetadataRow> filesToDelete = deletedProjects.stream()
                .flatMap(project -> project.originalBomFilesMetadata().stream()
                        .map(metadata -> new OriginalBomFileMetadataRow(project.uuid(), metadata)))
                .toList();

        return new ProjectDeletionResult<>(deletedProjects, filesToDelete);
    }

    record ProjectDeletionResult<T>(List<T> deletedProjects, List<OriginalBomFileMetadataRow> originalBomFiles) {}

    record OriginalBomFileMetadataRow(
            @ColumnName("PROJECT_UUID") UUID projectUuid,
            @ColumnName("ORIGINAL_FILE_METADATA") byte[] serializedFileMetadata) {}

    record DeletedProject(
            @ColumnName("NAME") String name,
            @ColumnName("VERSION") String version,
            @ColumnName("INACTIVE_SINCE") Instant inactiveSince,
            @ColumnName("UUID") UUID uuid,
            List<byte[]> originalBomFilesMetadata) {}

    default ProjectDeletionResult<DeletedProject> deleteInactiveProjectsWithOriginalBomFiles(
            final Instant retentionCutOff, final int batchSize, final int componentBatchSize)
            throws InterruptedException {
        final List<UUID> projectUuids = getInactiveProjectUuidsForDeletion(retentionCutOff, batchSize);

        return deleteMaintenanceProjectsWithOriginalBomFiles(projectUuids, componentBatchSize);
    }

    default ProjectDeletionResult<DeletedProject> deleteExcessProjectVersionsWithOriginalBomFiles(
            final int versionCountThreshold, final int batchSize, final int componentBatchSize)
            throws InterruptedException {
        final List<UUID> projectUuids = getExcessProjectVersionUuidsForDeletion(versionCountThreshold, batchSize);

        return deleteMaintenanceProjectsWithOriginalBomFiles(projectUuids, componentBatchSize);
    }

    private ProjectDeletionResult<DeletedProject> deleteMaintenanceProjectsWithOriginalBomFiles(
            final List<UUID> projectUuids, final int componentBatchSize) throws InterruptedException {
        if (projectUuids.isEmpty()) {
            return new ProjectDeletionResult<>(List.of(), List.of());
        }

        // Deleting the projects alone would cascade to all of their components in a single, unbounded statement.
        final List<Long> componentIds = getMaintenanceProjectComponentIds(projectUuids);
        for (final List<Long> batch : (Iterable<List<Long>>) () -> componentIds.stream()
                .gather(Gatherers.windowFixed(componentBatchSize))
                .iterator()) {
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted before all components could be deleted");
            }

            deleteComponents(batch);
        }

        final List<DeletedProject> deletedProjects = deleteMaintenanceProjects(projectUuids);
        final List<OriginalBomFileMetadataRow> originalBomFiles = deletedProjects.stream()
                .flatMap(project -> project.originalBomFilesMetadata().stream()
                        .map(metadata -> new OriginalBomFileMetadataRow(project.uuid(), metadata)))
                .toList();

        return new ProjectDeletionResult<>(
                deletedProjects.stream()
                        .filter(project -> projectUuids.contains(project.uuid()))
                        .toList(),
                originalBomFiles);
    }

    @SqlQuery("""
              SELECT "UUID"
                FROM "PROJECT"
               WHERE "INACTIVE_SINCE" < :retentionCutOff
               ORDER BY "INACTIVE_SINCE"
                      , "ID"
               LIMIT :batchSize
                 FOR UPDATE
            """)
    List<UUID> getInactiveProjectUuidsForDeletion(@Bind Instant retentionCutOff, @Bind int batchSize);

    @SqlQuery("""
              WITH cte_ranked AS (
                SELECT "ID"
                     , ROW_NUMBER() OVER (
                             PARTITION BY "NAME"
                             ORDER BY "INACTIVE_SINCE" DESC
                                    , "ID" DESC
                       ) AS row_number
                  FROM "PROJECT"
                 WHERE "INACTIVE_SINCE" IS NOT NULL
              ),
              cte_candidates AS (
                SELECT "ID"
                  FROM cte_ranked
                 WHERE row_number > :versionCountThreshold
                 ORDER BY "ID"
                 LIMIT :batchSize
              )
              SELECT project."UUID"
                FROM "PROJECT" AS project
               INNER JOIN cte_candidates AS candidate
                  ON candidate."ID" = project."ID"
               ORDER BY project."ID"
                 FOR UPDATE OF project
            """)
    List<UUID> getExcessProjectVersionUuidsForDeletion(@Bind int versionCountThreshold, @Bind int batchSize);

    @SqlQuery("""
            SELECT component."ID"
              FROM "COMPONENT" AS component
             INNER JOIN "PROJECT" AS project
                ON project."ID" = component."PROJECT_ID"
             -- Descendants are not locked and could still be detached, so their components are left to the cascade.
             WHERE project."UUID" = ANY(:projectUuids)
             -- Rows are deleted in ID order, like in BOM imports, to keep the order of row locks consistent.
             ORDER BY component."ID"
            """)
    List<Long> getMaintenanceProjectComponentIds(@Bind Collection<UUID> projectUuids);

    @SqlUpdate("""
            DELETE
              FROM "COMPONENT"
             WHERE "ID" = ANY(:componentIds)
            """)
    void deleteComponents(@Bind Collection<Long> componentIds);

    @SqlQuery("""
            WITH cte_deleted AS (
              DELETE
                FROM "PROJECT"
               WHERE "UUID" = ANY(:projectUuids)
              RETURNING "ID"
            )
            SELECT project."NAME"
                 , project."VERSION"
                 , project."INACTIVE_SINCE"
                 , project."UUID"
                 , ARRAY(
                     SELECT bom."ORIGINAL_FILE_METADATA"
                       FROM "BOM" AS bom
                      WHERE bom."PROJECT_ID" = project."ID"
                        AND bom."ORIGINAL_FILE_METADATA" IS NOT NULL
                   ) AS "ORIGINAL_BOM_FILES_METADATA"
              FROM "PROJECT" AS project
             WHERE project."ID" IN (
                     SELECT ph."CHILD_PROJECT_ID"
                       FROM "PROJECT_HIERARCHY" AS ph
                      WHERE ph."PARENT_PROJECT_ID" IN (SELECT "ID" FROM cte_deleted)
                   )
             ORDER BY project."ID"
            """)
    @RegisterConstructorMapper(DeletedProject.class)
    List<DeletedProject> deleteMaintenanceProjects(@Bind Collection<UUID> projectUuids);

    record ProjectInfoRow(long id, boolean isCollection) {}

    @SqlQuery("""
            SELECT "ID"
                 , "COLLECTION_LOGIC" IS NOT NULL AS is_collection
              FROM "PROJECT"
             WHERE "UUID" = :projectUuid
            """)
    @RegisterConstructorMapper(ProjectInfoRow.class)
    @Nullable
    ProjectInfoRow getProjectInfo(@Bind UUID projectUuid);

    default @Nullable Long getProjectId(UUID projectUuid) {
        final ProjectInfoRow info = getProjectInfo(projectUuid);
        return info != null ? info.id() : null;
    }

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            SELECT ${apiProjectAclCondition}
              FROM "PROJECT"
             WHERE "UUID" = :projectUuid
            """)
    Boolean isAccessible(@Bind UUID projectUuid);

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            SELECT "UUID"
              FROM "PROJECT"
             WHERE "UUID" = ANY(:projectUuids)
               AND ${apiProjectAclCondition}
            """)
    Set<UUID> getAccessibleProjectUuids(@Bind Collection<UUID> projectUuids);

    /**
     * @param command The clone command.
     * @return The {@link UUID} of the cloned project.
     * @throws NoSuchElementException When the source project does not exist.
     * @throws AlreadyExistsException When a project with the target version already exists.
     * @since 5.0.0
     */
    default UUID cloneProject(final CloneProjectCommand command) {
        final Query query = getHandle().createQuery(/* language=SQL */ """
                SELECT clone_project(
                  :sourceProjectUuid
                , :targetProjectVersion
                , :targetProjectVersionIsLatest
                , :includeAcl
                , :includeComponents
                , :includeFindings
                , :includeFindingsAuditHistory
                , :includePolicyViolations
                , :includePolicyViolationsAuditHistory
                , :includeProperties
                , :includeServices
                , :includeTags
                );
                """);

        try {
            return query.bindMethods(command).mapTo(UUID.class).one();
        } catch (UnableToExecuteStatementException e) {
            if (e.getCause() instanceof final PSQLException pe
                    && pe.getServerErrorMessage() != null
                    && pe.getServerErrorMessage().getMessage() != null) {
                if (pe.getServerErrorMessage().getMessage().startsWith("Source project does not exist")) {
                    throw new NoSuchElementException(pe.getServerErrorMessage().getMessage(), pe);
                } else if (pe.getServerErrorMessage()
                        .getMessage()
                        .startsWith("Target project version already exists")) {
                    throw new AlreadyExistsException(pe.getServerErrorMessage().getMessage(), pe);
                }
            }

            throw e;
        }
    }

    /**
     * @since 5.0.0
     */
    @SqlUpdate("""
            UPDATE "PROJECT"
               SET "LAST_VULNERABILITY_ANALYSIS" = NOW()
             WHERE "UUID" = :uuid
            """)
    void updateLastVulnAnalysis(@Bind UUID uuid);

    record ExclusiveActivationPreconditions(
            boolean hasInaccessibleSibling, boolean hasSiblingWithActiveChildren, boolean hasInactiveAncestor) {}

    /// Acquires a transaction-scoped advisory lock serializing exclusive activation
    /// for all versions of the given project name.
    ///
    /// Must be called within an active transaction before mutating project rows
    /// to prevent deadlocks and write-skew anomalies between concurrent uploads.
    default void acquireExclusiveActivationLock(String projectName) {
        try {
            if (getHandle().getConnection().getAutoCommit()) {
                throw new IllegalStateException("Advisory locks can only be acquired within a transaction");
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to verify transaction state before acquiring advisory lock", e);
        }
        getHandle().createQuery("""
                        SELECT PG_ADVISORY_XACT_LOCK(HASHTEXTEXTENDED('project-active-exclusively|' || :projectName, 0))
                        """).bind("projectName", projectName).mapToMap().list();
    }

    @SqlQuery("""
            SELECT "NAME"
              FROM "PROJECT"
             WHERE "ID" = :projectId
               AND "NAME" = :expectedName
               FOR UPDATE
            """)
    @Nullable
    String lockProjectNameIfUnchanged(@Bind long projectId, @Bind String expectedName);

    @SqlQuery("""
            SELECT "NAME"
              FROM "PROJECT"
             WHERE "ID" = :projectId
            """)
    @Nullable
    String getProjectName(@Bind long projectId);

    /// Acquires the exclusive activation advisory lock for the project's current name
    /// and row-locks the target project row, retrying if the project is concurrently renamed
    /// before the lock is acquired.
    ///
    /// Always acquires the advisory lock before taking the row lock (and filters by the
    /// expected name so no row lock is acquired on mismatch), preventing deadlocks with
    /// name-based exclusive activations.
    ///
    /// @return The verified current project name, or `null` if the project no longer exists.
    default @Nullable String lockProjectForExclusiveActivation(long projectId, String initialProjectName) {
        String candidateName = initialProjectName;
        for (int attempt = 0; attempt < 5; attempt++) {
            acquireExclusiveActivationLock(candidateName);
            final String lockedName = lockProjectNameIfUnchanged(projectId, candidateName);
            if (lockedName != null) {
                return lockedName;
            }
            final String currentName = getProjectName(projectId);
            if (currentName == null) {
                return null;
            }
            candidateName = currentName;
        }
        throw new IllegalStateException(
                "Project %d was renamed concurrently too many times while acquiring exclusive activation lock"
                        .formatted(projectId));
    }

    @SqlQuery(/* language=InjectedFreeMarker */ """
            <#-- @ftlvariable name="apiProjectAclCondition" type="String" -->
            SELECT COALESCE(BOOL_OR(NOT (${apiProjectAclCondition})), FALSE) AS has_inaccessible_sibling
                 , COALESCE(BOOL_OR(EXISTS (
                     SELECT 1
                       FROM "PROJECT_HIERARCHY" AS ph
                      INNER JOIN "PROJECT" AS child_project
                         ON child_project."ID" = ph."CHILD_PROJECT_ID"
                      WHERE ph."PARENT_PROJECT_ID" = "PROJECT"."ID"
                        AND ph."DEPTH" > 0
                        AND (
                          (child_project."INACTIVE_SINCE" IS NULL AND child_project."NAME" != :projectName)
                          OR child_project."ID" = :projectId
                        )
                   )), FALSE) AS has_sibling_with_active_children
                 , EXISTS (
                     SELECT 1
                       FROM "PROJECT_HIERARCHY" AS ph
                      INNER JOIN "PROJECT" AS parent_project
                         ON parent_project."ID" = ph."PARENT_PROJECT_ID"
                      WHERE ph."CHILD_PROJECT_ID" = :projectId
                        AND ph."DEPTH" > 0
                        AND parent_project."INACTIVE_SINCE" IS NOT NULL
                   ) AS has_inactive_ancestor
              FROM "PROJECT"
             WHERE "PROJECT"."NAME" = :projectName
               AND "PROJECT"."ID" != :projectId
               AND "PROJECT"."INACTIVE_SINCE" IS NULL
            """)
    @RegisterConstructorMapper(ExclusiveActivationPreconditions.class)
    ExclusiveActivationPreconditions checkExclusiveActivationPreconditions(
            @Bind String projectName, @Bind long projectId);

    @SqlUpdate("""
            UPDATE "PROJECT"
               SET "INACTIVE_SINCE" = CASE
                     WHEN "ID" = :projectId THEN NULL
                     ELSE NOW()
                   END
             WHERE "NAME" = :projectName
               AND (
                 ("ID" = :projectId AND "INACTIVE_SINCE" IS NOT NULL)
                 OR ("ID" != :projectId AND "INACTIVE_SINCE" IS NULL)
               )
            """)
    int activateProjectExclusively(@Bind String projectName, @Bind long projectId);
}
