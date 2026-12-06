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

import alpine.model.ApiKey;
import alpine.model.Team;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.Project;
import org.dependencytrack.parser.cyclonedx.CycloneDXExporter;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectResult;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.file.NoSuchFileException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class SbomExportMaintenanceTaskTest extends PersistenceCapableTest {

    private final MemoryFileStorage fileStorage = new MemoryFileStorage();

    private record CompletedExport(UUID id, FileMetadata file) {}

    @Test
    void shouldDeleteExpiredExportsAndExportsWithoutOwnerTogetherWithTheirFiles() throws Exception {
        final Team team = qm.createTeam("Exporters");
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final ApiKey ownerKey = qm.createApiKey(team);
        final ApiKey deletedOwnerKey = qm.createApiKey(team);

        final CompletedExport expiredExport =
                createCompletedExport(ownerKey, project, Instant.now().minus(Duration.ofMinutes(1)));
        final CompletedExport unexpiredExport =
                createCompletedExport(ownerKey, project, Instant.now().plus(Duration.ofHours(1)));
        final CompletedExport orphanedExport =
                createCompletedExport(deletedOwnerKey, project, Instant.now().plus(Duration.ofHours(1)));
        useJdbiHandle(handle ->
                handle.createUpdate("""
                        DELETE
                          FROM "APIKEY"
                         WHERE "ID" = :id
                        """).bind("id", deletedOwnerKey.getId()).execute());

        new SbomExportMaintenanceTask(fileStorage).run();

        assertThat(exportExists(expiredExport.id())).isFalse();
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(expiredExport.file()));

        assertThat(exportExists(orphanedExport.id())).isFalse();
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(orphanedExport.file()));

        assertThat(exportExists(unexpiredExport.id())).isTrue();
        assertThatNoException()
                .isThrownBy(() -> fileStorage.get(unexpiredExport.file()).close());
    }

    private CompletedExport createCompletedExport(ApiKey ownerKey, Project project, Instant expiresAt)
            throws Exception {
        final UUID exportId = UUID.randomUUID();
        final FileMetadata file = fileStorage.store(
                "test/" + exportId, "application/vnd.cyclonedx+json", new ByteArrayInputStream("{}".getBytes()));

        useJdbiTransaction(handle -> {
            final var dao = handle.attach(SbomExportDao.class);
            dao.createExport(
                    exportId,
                    new SbomExportOwner(null, ownerKey.getId()),
                    SbomExportDao.Format.JSON,
                    CycloneDXExporter.Variant.INVENTORY,
                    "1.5");
            dao.setProjectsTotal(exportId, dao.addProjectsByUuid(exportId, List.of(project.getUuid())));
            dao.updateProjectResults(
                    exportId,
                    List.of(new ProjectResult(project.getId(), ProjectStatus.EXPORTED, file.toByteArray(), null)));
            dao.addProgress(exportId, 1, 0, 0);
            dao.finishExport(exportId, null, expiresAt);
        });

        return new CompletedExport(exportId, file);
    }

    private static boolean exportExists(UUID exportId) {
        return withJdbiHandle(handle -> handle.attach(SbomExportDao.class).exportExists(exportId));
    }
}
