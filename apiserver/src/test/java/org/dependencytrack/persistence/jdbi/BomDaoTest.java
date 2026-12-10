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

import alpine.model.ManagedUser;
import alpine.model.auth.UserPrincipal;
import alpine.model.auth.UserType;
import alpine.resources.AlpineRequest;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.common.pagination.Page.TotalCount;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.Project;
import org.dependencytrack.persistence.jdbi.BomDao.ProjectBomRow;
import org.dependencytrack.persistence.jdbi.ProjectDao.OriginalBomFileMetadataRow;
import org.jdbi.v3.core.Handle;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.openJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

public class BomDaoTest extends PersistenceCapableTest {

    private Handle jdbiHandle;
    private BomDao dao;

    @BeforeEach
    void beforeEach() {
        jdbiHandle = openJdbiHandle();
        dao = jdbiHandle.attach(BomDao.class);
    }

    @AfterEach
    void afterEach() {
        if (jdbiHandle != null) {
            jdbiHandle.close();
        }
    }

    @Test
    void clearOlderOriginalFileMetadataShouldOnlyClearOlderFilesOfSameProject() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("acme-other", null, "1.0", null, null, null, null, false);

        final long olderA = persistBom(project, fileMetadata("older-a"));
        final long olderB = persistBom(project, fileMetadata("older-b"));
        final long notRetained = persistBom(project, null);
        final long otherProjectBom = persistBom(otherProject, fileMetadata("other-project"));
        final long boundary = persistBom(project, fileMetadata("current"));
        final long newer = persistBom(project, fileMetadata("newer"));

        final List<OriginalBomFileMetadataRow> clearedRows = dao.clearOlderOriginalFileMetadata(boundary);

        assertThat(clearedRows)
                .extracting(OriginalBomFileMetadataRow::projectUuid)
                .containsOnly(project.getUuid());
        assertThat(clearedRows)
                .extracting(OriginalBomFileMetadataRow::serializedFileMetadata)
                .containsExactlyInAnyOrder(
                        fileMetadata("older-a").toByteArray(),
                        fileMetadata("older-b").toByteArray());

        assertThat(getOriginalFileMetadata(olderA)).isNull();
        assertThat(getOriginalFileMetadata(olderB)).isNull();
        assertThat(getOriginalFileMetadata(notRetained)).isNull();
        assertThat(getOriginalFileMetadata(boundary))
                .isEqualTo(fileMetadata("current").toByteArray());
        assertThat(getOriginalFileMetadata(newer))
                .isEqualTo(fileMetadata("newer").toByteArray());
        assertThat(getOriginalFileMetadata(otherProjectBom))
                .isEqualTo(fileMetadata("other-project").toByteArray());

        assertThat(countBoms()).isEqualTo(6);
    }

    @Test
    void clearOlderOriginalFileMetadataShouldKeepFileSharedWithBoundary() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final FileMetadata current = fileMetadata("current");

        final long duplicate = persistBom(project, current);
        final long boundary = persistBom(project, current);

        assertThat(dao.clearOlderOriginalFileMetadata(boundary)).isEmpty();
        assertThat(getOriginalFileMetadata(duplicate)).isEqualTo(current.toByteArray());
    }

    @Test
    void clearOlderOriginalFileMetadataShouldReturnNothingWhenRepeated() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        persistBom(project, fileMetadata("older"));
        final long boundary = persistBom(project, fileMetadata("current"));

        assertThat(dao.clearOlderOriginalFileMetadata(boundary)).hasSize(1);
        assertThat(dao.clearOlderOriginalFileMetadata(boundary)).isEmpty();
    }

    @Test
    void clearExpiredOriginalFileMetadataShouldOnlyClearFilesImportedAtOrBeforeCutoff() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("acme-other", null, "1.0", null, null, null, null, false);
        final Instant cutoff = Instant.parse("2026-01-10T00:00:00Z");

        final long beforeCutoff =
                persistBomImportedAt(project, fileMetadata("before"), cutoff.minus(Duration.ofDays(1)));
        final long atCutoff = persistBomImportedAt(project, fileMetadata("at"), cutoff);
        final long afterCutoff = persistBomImportedAt(project, fileMetadata("after"), cutoff.plusSeconds(1));
        final long notRetained = persistBomImportedAt(project, null, cutoff.minus(Duration.ofDays(1)));
        final long otherProjectOnlyBom =
                persistBomImportedAt(otherProject, fileMetadata("other"), cutoff.minus(Duration.ofDays(1)));

        final List<OriginalBomFileMetadataRow> clearedRows = dao.clearExpiredOriginalFileMetadata(cutoff, 10);

        assertThat(clearedRows)
                .extracting(OriginalBomFileMetadataRow::serializedFileMetadata)
                .containsExactlyInAnyOrder(
                        fileMetadata("before").toByteArray(), fileMetadata("at").toByteArray());
        assertThat(clearedRows)
                .extracting(OriginalBomFileMetadataRow::projectUuid)
                .containsOnly(project.getUuid());

        assertThat(getOriginalFileMetadata(beforeCutoff)).isNull();
        assertThat(getOriginalFileMetadata(atCutoff)).isNull();
        assertThat(getOriginalFileMetadata(notRetained)).isNull();
        assertThat(getOriginalFileMetadata(afterCutoff))
                .isEqualTo(fileMetadata("after").toByteArray());
        assertThat(getOriginalFileMetadata(otherProjectOnlyBom))
                .isEqualTo(fileMetadata("other").toByteArray());

        assertThat(countBoms()).isEqualTo(5);
    }

    @Test
    void clearExpiredOriginalFileMetadataShouldClearAtMostBatchSize() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant cutoff = Instant.parse("2026-01-10T00:00:00Z");
        persistBomImportedAt(project, fileMetadata("expired-1"), cutoff.minus(Duration.ofDays(3)));
        persistBomImportedAt(project, fileMetadata("expired-2"), cutoff.minus(Duration.ofDays(2)));
        persistBomImportedAt(project, fileMetadata("expired-3"), cutoff.minus(Duration.ofDays(1)));
        persistBomImportedAt(project, fileMetadata("current"), cutoff.plusSeconds(60));

        assertThat(dao.clearExpiredOriginalFileMetadata(cutoff, 2)).hasSize(2);
        assertThat(dao.clearExpiredOriginalFileMetadata(cutoff, 2)).hasSize(1);
        assertThat(dao.clearExpiredOriginalFileMetadata(cutoff, 2)).isEmpty();
    }

    @Test
    void clearExpiredOriginalFileMetadataShouldKeepFileReferencedByNonExpiredBom() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant cutoff = Instant.parse("2026-01-10T00:00:00Z");
        final FileMetadata shared = fileMetadata("shared");

        final long expired = persistBomImportedAt(project, shared, cutoff.minus(Duration.ofDays(1)));
        persistBomImportedAt(project, shared, cutoff.plusSeconds(60));

        assertThat(dao.clearExpiredOriginalFileMetadata(cutoff, 10)).isEmpty();
        assertThat(getOriginalFileMetadata(expired)).isEqualTo(shared.toByteArray());
    }

    @Test
    void clearExpiredOriginalFileMetadataShouldKeepNewestRetainedBomEvenWhenExpired() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant cutoff = Instant.parse("2026-01-10T00:00:00Z");

        final long older = persistBomImportedAt(project, fileMetadata("older"), cutoff.minus(Duration.ofDays(2)));
        final long newestRetained =
                persistBomImportedAt(project, fileMetadata("newest"), cutoff.minus(Duration.ofDays(1)));
        final long newerNotRetained = persistBomImportedAt(project, null, cutoff.plusSeconds(60));

        assertThat(dao.clearExpiredOriginalFileMetadata(cutoff, 10))
                .extracting(OriginalBomFileMetadataRow::serializedFileMetadata)
                .containsExactly(fileMetadata("older").toByteArray());

        assertThat(getOriginalFileMetadata(older)).isNull();
        assertThat(getOriginalFileMetadata(newestRetained))
                .isEqualTo(fileMetadata("newest").toByteArray());
        assertThat(getOriginalFileMetadata(newerNotRetained)).isNull();
    }

    @Test
    void listProjectBomsShouldReturnBomsOfProjectNewestFirst() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("acme-other", null, "1.0", null, null, null, null, false);
        final Instant importedAt = Instant.parse("2026-01-01T12:00:00.000Z");

        final long oldest = persistBomImportedAt(project, null, importedAt.minusSeconds(120));
        final long newest = persistBomImportedAt(project, null, importedAt);
        final long middle = persistBomImportedAt(project, null, importedAt.minusSeconds(60));
        persistBomImportedAt(otherProject, null, importedAt.plusSeconds(60));

        final Page<ProjectBomRow> page = listProjectBoms(project.getUuid(), 10, null);

        assertThat(page.items()).extracting(ProjectBomRow::id).containsExactly(newest, middle, oldest);
        assertThat(page.nextPageToken()).isNull();
        assertThat(page.totalCount()).isEqualTo(new TotalCount(3, TotalCount.Type.EXACT));
    }

    @Test
    void listProjectBomsShouldOrderBomsImportedAtSameTimeByOrderOfImport() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant importedAt = Instant.parse("2026-01-01T12:00:00.000Z");

        final long first = persistBomImportedAt(project, null, importedAt);
        final long second = persistBomImportedAt(project, null, importedAt);
        final long third = persistBomImportedAt(project, null, importedAt);

        final Page<ProjectBomRow> page = listProjectBoms(project.getUuid(), 10, null);

        assertThat(page.items()).extracting(ProjectBomRow::id).containsExactly(third, second, first);
    }

    @Test
    void listProjectBomsShouldPaginateAcrossBomsImportedAtSameTime() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant importedAt = Instant.parse("2026-01-01T12:00:00.000Z");

        final long a = persistBomImportedAt(project, null, importedAt.minusSeconds(60));
        final long b = persistBomImportedAt(project, null, importedAt);
        final long c = persistBomImportedAt(project, null, importedAt);
        final long d = persistBomImportedAt(project, null, importedAt);
        final long e = persistBomImportedAt(project, null, importedAt.plusSeconds(60));

        // With a limit of 2, the first page ends between d and c, and the second page
        // ends between c and b, i.e. both page boundaries fall within the same import timestamp.
        final var pages = new ArrayList<Page<ProjectBomRow>>();
        @Nullable String pageToken = null;
        do {
            final Page<ProjectBomRow> page = listProjectBoms(project.getUuid(), 2, pageToken);
            pages.add(page);
            pageToken = page.nextPageToken();
        } while (pageToken != null && pages.size() < 10);

        assertThat(pages).hasSize(3);
        assertThat(pages.stream()
                        .flatMap(page -> page.items().stream())
                        .map(ProjectBomRow::id)
                        .toList())
                .containsExactly(e, d, c, b, a);
        assertThat(pages).extracting(page -> page.totalCount()).containsOnly(new TotalCount(5, TotalCount.Type.EXACT));
    }

    @Test
    void listProjectBomsShouldMapBomFieldsAndOnlyIncludeRetainedFileMetadata() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Instant importedAt = Instant.parse("2026-01-01T12:00:00.000Z");

        final long retained = persistBomImportedAt(project, fileMetadata("retained"), importedAt.minusSeconds(60));
        final long notRetained = persistBomImportedAt(project, null, importedAt);

        final Page<ProjectBomRow> page = listProjectBoms(project.getUuid(), 10, null);

        assertThat(page.items())
                .satisfiesExactly(
                        row -> {
                            assertThat(row.id()).isEqualTo(notRetained);
                            assertThat(row.uuid()).isEqualTo(getBomUuid(notRetained));
                            assertThat(row.imported()).isEqualTo(importedAt);
                            assertThat(row.originalFileMetadata()).isNull();
                        },
                        row -> {
                            assertThat(row.id()).isEqualTo(retained);
                            assertThat(row.uuid()).isEqualTo(getBomUuid(retained));
                            assertThat(row.imported()).isEqualTo(importedAt.minusSeconds(60));
                            assertThat(row.bomFormat()).isEqualTo("CycloneDX");
                            assertThat(row.specVersion()).isEqualTo("1.6");
                            assertThat(row.serialNumber()).isNull();
                            assertThat(row.bomVersion()).isEqualTo(1);
                            assertThat(row.originalFileMetadata())
                                    .isEqualTo(fileMetadata("retained").toByteArray());
                        });
    }

    @Test
    void listProjectBomsShouldReturnEmptyPageWhenProjectHasNoBoms() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("acme-other", null, "1.0", null, null, null, null, false);
        persistBom(otherProject, fileMetadata("other-project"));

        final Page<ProjectBomRow> page = listProjectBoms(project.getUuid(), 10, null);

        assertThat(page.items()).isEmpty();
        assertThat(page.nextPageToken()).isNull();
        assertThat(page.totalCount()).isEqualTo(new TotalCount(0, TotalCount.Type.EXACT));

        assertThat(listProjectBoms(UUID.randomUUID(), 10, null).items()).isEmpty();
    }

    @Test
    void listProjectBomsShouldReturnNothingWhenPrincipalHasNoProjectAccess() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        persistBom(project, fileMetadata("retained"));
        persistBom(project, null);

        // Without an API request, the project ACL condition is TRUE and the BOMs are visible.
        assertThat(listProjectBoms(project.getUuid(), 10, null).items()).hasSize(2);

        final ManagedUser user = qm.createManagedUser("username", "passwordHash");
        final var request = new AlpineRequest(
                /* principal */ new UserPrincipal(
                        user.getId(), user.getUsername(), UserType.MANAGED, List.of(), Set.of()),
                /* pagination */ null,
                /* filter */ null,
                /* orderBy */ null,
                /* orderDirection */ null,
                /* portfolioAccessControlEnabled */ true);

        final Page<ProjectBomRow> page = withJdbiHandle(
                request, handle -> handle.attach(BomDao.class).listProjectBoms(project.getUuid(), 10, null));

        assertThat(page.items()).isEmpty();
        assertThat(page.totalCount()).isEqualTo(new TotalCount(0, TotalCount.Type.EXACT));
    }

    @Test
    void getProjectBomOriginalFileMetadataShouldReturnMetadataOfRetainedBom() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final long retained = persistBom(project, fileMetadata("retained"));
        persistBom(project, fileMetadata("newer"));

        assertThat(dao.getProjectBomOriginalFileMetadata(project.getUuid(), getBomUuid(retained)))
                .isEqualTo(fileMetadata("retained").toByteArray());
    }

    @Test
    void getProjectBomOriginalFileMetadataShouldReturnNullWhenNotRetained() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final long notRetained = persistBom(project, null);

        assertThat(dao.getProjectBomOriginalFileMetadata(project.getUuid(), getBomUuid(notRetained)))
                .isNull();
    }

    @Test
    void getProjectBomOriginalFileMetadataShouldReturnNullForBomOfOtherProject() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("acme-other", null, "1.0", null, null, null, null, false);
        final UUID otherProjectBomUuid = getBomUuid(persistBom(otherProject, fileMetadata("other-project")));

        assertThat(dao.getProjectBomOriginalFileMetadata(project.getUuid(), otherProjectBomUuid))
                .isNull();
        assertThat(dao.getProjectBomOriginalFileMetadata(otherProject.getUuid(), otherProjectBomUuid))
                .isEqualTo(fileMetadata("other-project").toByteArray());
    }

    @Test
    void getProjectBomOriginalFileMetadataShouldReturnNullForUnknownBom() {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        persistBom(project, fileMetadata("retained"));

        assertThat(dao.getProjectBomOriginalFileMetadata(project.getUuid(), UUID.randomUUID()))
                .isNull();
    }

    /// Lists BOMs in system context, i.e. without a principal, where the project ACL condition resolves to `TRUE`.
    ///
    /// Uses `JdbiFactory.withJdbiHandle` rather than the shared handle,
    /// because only request-aware handles define `apiProjectAclCondition`.
    private static Page<ProjectBomRow> listProjectBoms(
            final UUID projectUuid, final int limit, final @Nullable String pageToken) {
        return withJdbiHandle(handle -> handle.attach(BomDao.class).listProjectBoms(projectUuid, limit, pageToken));
    }

    private long persistBom(final Project project, final @Nullable FileMetadata fileMetadata) {
        return persistBomImportedAt(project, fileMetadata, Instant.now());
    }

    private long persistBomImportedAt(
            final Project project, final @Nullable FileMetadata fileMetadata, final Instant importedAt) {
        return jdbiHandle
                .createQuery(/* language=SQL */ """
                        INSERT INTO "BOM" (
                          "PROJECT_ID", "UUID", "BOM_FORMAT", "SPEC_VERSION", "BOM_VERSION", "IMPORTED", "ORIGINAL_FILE_METADATA"
                        )
                        VALUES (:projectId, GEN_RANDOM_UUID(), 'CycloneDX', '1.6', 1, :imported, :originalFileMetadata)
                        RETURNING "ID"
                        """)
                .bind("projectId", project.getId())
                .bind("imported", Date.from(importedAt))
                .bind("originalFileMetadata", fileMetadata != null ? fileMetadata.toByteArray() : null)
                .mapTo(long.class)
                .one();
    }

    private static FileMetadata fileMetadata(final String name) {
        return FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///%s.json".formatted(name))
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest(name)
                .build();
    }

    private byte @Nullable [] getOriginalFileMetadata(final long bomId) {
        return jdbiHandle.createQuery("""
                        SELECT "ORIGINAL_FILE_METADATA" FROM "BOM" WHERE "ID" = :id
                        """).bind("id", bomId).mapTo(byte[].class).one();
    }

    private UUID getBomUuid(final long bomId) {
        return jdbiHandle.createQuery("""
                        SELECT "UUID" FROM "BOM" WHERE "ID" = :id
                        """).bind("id", bomId).mapTo(UUID.class).one();
    }

    private long countBoms() {
        return jdbiHandle.createQuery("""
                        SELECT COUNT(*) FROM "BOM"
                        """).mapTo(long.class).one();
    }
}
