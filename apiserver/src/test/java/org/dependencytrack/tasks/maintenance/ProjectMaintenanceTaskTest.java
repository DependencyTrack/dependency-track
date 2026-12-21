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
package org.dependencytrack.tasks.maintenance;

import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.Project;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.persistence.jdbi.ProjectDao.ListProjectsRowV1;
import org.dependencytrack.persistence.jdbi.query.ListProjectsQuery;
import org.dependencytrack.proto.internal.workflow.v1.DeleteFilesArgument;
import org.dependencytrack.util.DateUtil;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.dependencytrack.model.ConfigPropertyConstants.MAINTENANCE_PROJECTS_RETENTION_DAYS;
import static org.dependencytrack.model.ConfigPropertyConstants.MAINTENANCE_PROJECTS_RETENTION_TYPE;
import static org.dependencytrack.model.ConfigPropertyConstants.MAINTENANCE_PROJECTS_RETENTION_VERSIONS;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigProperty;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigPropertyWithDefaultValue;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.tasks.maintenance.ProjectMaintenanceTask.COMPONENT_BATCH_SIZE;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class ProjectMaintenanceTaskTest extends PersistenceCapableTest {

    private final MemoryFileStorage fileStorage = new MemoryFileStorage();
    private final DexEngine dexEngine = mock(DexEngine.class);

    @Test
    void testWithRetentionTypeAge() {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "AGE");

        createConfigPropertyWithDefaultValue(MAINTENANCE_PROJECTS_RETENTION_DAYS);

        final var projectA = new Project();
        projectA.setName("acme-app-A");
        projectA.setInactiveSince(Date.from(Instant.now().minus(Duration.ofDays(40))));

        final var projectB = new Project();
        projectB.setName("acme-app-B");
        projectB.setInactiveSince(new Date());
        qm.persist(projectA, projectB);

        // Delete projects older than default 30 days
        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);

        final Page<ListProjectsRowV1> projectsPage =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjects(new ListProjectsQuery()));

        assertThat(projectsPage.items())
                .satisfiesExactly(
                        retainedProject -> assertThat(retainedProject.name()).isEqualTo("acme-app-B"));
    }

    @Test
    void testWithRetentionTypeAgeSchedulesOriginalBomFileDeletion() throws Exception {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "AGE");
        createConfigPropertyWithDefaultValue(MAINTENANCE_PROJECTS_RETENTION_DAYS);

        final var expiredProject = new Project();
        expiredProject.setName("expired-project");
        expiredProject.setInactiveSince(Date.from(Instant.now().minus(Duration.ofDays(40))));
        qm.persist(expiredProject);

        final var childProject = new Project();
        childProject.setName("child-project");
        childProject.setParent(expiredProject);
        qm.persist(childProject);

        final var retainedProject = new Project();
        retainedProject.setName("retained-project");
        retainedProject.setInactiveSince(new Date());
        qm.persist(retainedProject);

        final FileMetadata expiredFileMetadata = storeOriginalBom(expiredProject, "maintenance/age-expired");
        final FileMetadata childFileMetadata = storeOriginalBom(childProject, "maintenance/age-child");
        final FileMetadata retainedFileMetadata = storeOriginalBom(retainedProject, "maintenance/age-retained");

        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);

        verify(dexEngine).createRun(argThat(request -> {
            assertThat(request.workflowName()).isEqualTo("delete-files");
            assertThat(((DeleteFilesArgument) request.argument()).getFileMetadataList())
                    .containsExactlyInAnyOrder(expiredFileMetadata, childFileMetadata);
            return true;
        }));
        try (final var inputStream = fileStorage.get(retainedFileMetadata)) {
            assertThat(inputStream).hasBinaryContent("maintenance/age-retained".getBytes(StandardCharsets.UTF_8));
        }
    }

    @Test
    void testCleanupSchedulingFailureDoesNotUndoProjectDeletion() throws Exception {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "AGE");
        createConfigPropertyWithDefaultValue(MAINTENANCE_PROJECTS_RETENTION_DAYS);

        final var expiredProject = new Project();
        expiredProject.setName("expired-project");
        expiredProject.setInactiveSince(Date.from(Instant.now().minus(Duration.ofDays(40))));
        qm.persist(expiredProject);

        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///maintenance/cleanup-failure")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("cleanup-failure")
                .build();
        persistOriginalBom(expiredProject, fileMetadata);

        doThrow(new IllegalStateException("Dex unavailable")).when(dexEngine).createRun(any());

        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);

        verify(dexEngine).createRun(any());
        final Long deletedProjectId =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjectId(expiredProject.getUuid()));
        assertThat(deletedProjectId).isNull();
    }

    @Test
    void shouldDeleteComponentsOfInactiveProjectsInBatches() {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "AGE");
        createConfigPropertyWithDefaultValue(MAINTENANCE_PROJECTS_RETENTION_DAYS);

        final var project = new Project();
        project.setName("acme-app");
        project.setInactiveSince(Date.from(Instant.now().minus(Duration.ofDays(40))));
        qm.persist(project);

        useJdbiHandle(handle -> handle.createUpdate(/* language=SQL */ """
                        INSERT INTO "COMPONENT" ("NAME", "PROJECT_ID", "UUID")
                        SELECT 'acme-lib-' || i
                             , :projectId
                             , GEN_RANDOM_UUID()
                          FROM GENERATE_SERIES(1, :componentCount) AS i
                        """)
                .bind("projectId", project.getId())
                .bind("componentCount", COMPONENT_BATCH_SIZE + 1)
                .execute());

        // Stands in for the query timeout, which a statement that deletes too many components exceeds.
        useJdbiTransaction(handle -> handle.execute("""
                CREATE FUNCTION test_reject_large_component_deletion() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                BEGIN
                  IF (SELECT COUNT(*) FROM deleted_components) > %d THEN
                    RAISE EXCEPTION 'too many components deleted in a single statement';
                  END IF;
                  RETURN NULL;
                END;
                $$;
                CREATE TRIGGER test_reject_large_component_deletion AFTER DELETE ON "COMPONENT"
                REFERENCING OLD TABLE AS deleted_components
                FOR EACH STATEMENT EXECUTE FUNCTION test_reject_large_component_deletion();
                """.formatted(COMPONENT_BATCH_SIZE)));
        try {
            final var task = new ProjectMaintenanceTask(dexEngine);
            assertThatNoException().isThrownBy(task::run);
        } finally {
            useJdbiTransaction(
                    handle -> handle.execute("DROP FUNCTION test_reject_large_component_deletion() CASCADE"));
        }

        final Long deletedProjectId =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjectId(project.getUuid()));
        assertThat(deletedProjectId).isNull();
    }

    @Test
    void testWithRetentionTypeVersionsForSameProject() {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "VERSIONS");

        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_VERSIONS, "2");

        var project = new Project();
        project.setName("acme-app-A");
        project.setVersion("1.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250105"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-A");
        project.setVersion("2.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250106"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-A");
        project.setVersion("3.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250107"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-A");
        project.setVersion("4.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250108"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-A");
        project.setVersion("5.0.0");
        qm.persist(project);

        // Retain all active and last 2 inactive versions of a project and delete rest
        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);
        final Page<ListProjectsRowV1> projectsPage =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjects(new ListProjectsQuery()));
        assertThat(projectsPage.items())
                .satisfiesExactly(
                        retainedProject -> assertThat(retainedProject.version()).isEqualTo("3.0.0"),
                        retainedProject -> assertThat(retainedProject.version()).isEqualTo("4.0.0"),
                        retainedProject -> assertThat(retainedProject.version()).isEqualTo("5.0.0"));
    }

    @Test
    void testWithRetentionTypeVersionsSchedulesOriginalBomFileDeletion() throws Exception {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "VERSIONS");
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_VERSIONS, "1");

        final var oldestProject = new Project();
        oldestProject.setName("versioned-project");
        oldestProject.setVersion("1.0");
        oldestProject.setInactiveSince(DateUtil.parseShortDate("20250105"));
        qm.persist(oldestProject);

        final var newerProject = new Project();
        newerProject.setName("versioned-project");
        newerProject.setVersion("2.0");
        newerProject.setInactiveSince(DateUtil.parseShortDate("20250106"));
        qm.persist(newerProject);

        final FileMetadata oldestFileMetadata = storeOriginalBom(oldestProject, "maintenance/version-oldest");
        final FileMetadata newerFileMetadata = storeOriginalBom(newerProject, "maintenance/version-newer");

        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);

        verify(dexEngine).createRun(argThat(request -> {
            assertThat(request.workflowName()).isEqualTo("delete-files");
            assertThat(((DeleteFilesArgument) request.argument()).getFileMetadataList())
                    .containsExactly(oldestFileMetadata);
            return true;
        }));
        try (final var inputStream = fileStorage.get(newerFileMetadata)) {
            assertThat(inputStream).hasBinaryContent("maintenance/version-newer".getBytes(StandardCharsets.UTF_8));
        }
    }

    @Test
    void testWithRetentionTypeVersionsForDifferentProjects() {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "VERSIONS");

        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_VERSIONS, "1");

        var project = new Project();
        project.setName("acme-app-A");
        project.setVersion("1.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250105"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-A");
        project.setVersion("2.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250107"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-B");
        project.setVersion("1.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250108"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-B");
        project.setVersion("2.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20250109"));
        qm.persist(project);

        project = new Project();
        project.setName("acme-app-B");
        project.setVersion("3.0.0");
        qm.persist(project);

        // Retain all active and last 2 inactive versions of all projects and delete rest
        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);
        final Page<ListProjectsRowV1> projectsPage =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjects(new ListProjectsQuery()));
        assertThat(projectsPage.items())
                .satisfiesExactlyInAnyOrder(
                        retainedProject -> {
                            assertThat(retainedProject.name()).isEqualTo("acme-app-A");
                            assertThat(retainedProject.version()).isEqualTo("2.0.0");
                        },
                        retainedProject -> {
                            assertThat(retainedProject.name()).isEqualTo("acme-app-B");
                            assertThat(retainedProject.version()).isEqualTo("2.0.0");
                        },
                        retainedProject -> {
                            assertThat(retainedProject.name()).isEqualTo("acme-app-B");
                            assertThat(retainedProject.version()).isEqualTo("3.0.0");
                        });
    }

    @Test
    void testWithProjectRetentionDisabled() {
        createConfigPropertyWithDefaultValue(MAINTENANCE_PROJECTS_RETENTION_TYPE);

        var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20100109"));
        qm.persist(project);

        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);
        final Page<ListProjectsRowV1> projectsPage =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjects(new ListProjectsQuery()));
        assertThat(projectsPage.items()).isNotEmpty();
    }

    @Test
    void testWithProjectRetentionDisabledWithEmptyValue() {
        createConfigProperty(MAINTENANCE_PROJECTS_RETENTION_TYPE, "");

        var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        project.setInactiveSince(DateUtil.parseShortDate("20100109"));
        qm.persist(project);

        final var task = new ProjectMaintenanceTask(dexEngine);
        assertThatNoException().isThrownBy(task::run);
        final Page<ListProjectsRowV1> projectsPage =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).getProjects(new ListProjectsQuery()));
        assertThat(projectsPage.items()).isNotEmpty();
    }

    private FileMetadata storeOriginalBom(final Project project, final String fileName) throws Exception {
        final FileMetadata fileMetadata = fileStorage.store(
                fileName,
                "application/vnd.cyclonedx+json",
                new ByteArrayInputStream(fileName.getBytes(StandardCharsets.UTF_8)));
        persistOriginalBom(project, fileMetadata);
        return fileMetadata;
    }

    private void persistOriginalBom(final Project project, final FileMetadata fileMetadata) {
        useJdbiHandle(handle -> handle.createUpdate(/* language=SQL */ """
                        INSERT INTO "BOM" (
                          "PROJECT_ID", "UUID", "BOM_FORMAT", "SPEC_VERSION", "BOM_VERSION", "IMPORTED", "ORIGINAL_FILE_METADATA"
                        )
                        VALUES (:projectId, GEN_RANDOM_UUID(), 'CycloneDX', '1.6', 1, NOW(), :originalFileMetadata)
                        """)
                .bind("projectId", project.getId())
                .bind("originalFileMetadata", fileMetadata.toByteArray())
                .execute());
    }
}
