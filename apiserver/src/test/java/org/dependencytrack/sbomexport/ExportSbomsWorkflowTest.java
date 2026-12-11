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

import alpine.model.Team;
import io.github.resilience4j.core.IntervalFunction;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.datasource.DataSourceRegistry;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.TaskType;
import org.dependencytrack.dex.engine.api.TaskWorkerOptions;
import org.dependencytrack.dex.engine.api.WorkflowRunStatus;
import org.dependencytrack.dex.engine.api.request.CreateTaskQueueRequest;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.dex.testing.WorkflowTestExtension;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.parser.cyclonedx.CycloneDXExporter;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchArg;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchRes;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomsArg;
import org.dependencytrack.proto.internal.workflow.v1.FinishSbomExportArg;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportRow;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.dependencytrack.dex.api.payload.PayloadConverters.protoConverter;
import static org.dependencytrack.dex.api.payload.PayloadConverters.voidConverter;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class ExportSbomsWorkflowTest extends PersistenceCapableTest {

    @RegisterExtension
    private final WorkflowTestExtension workflowTest =
            new WorkflowTestExtension(DataSourceRegistry.getInstance().getDefault());

    private MemoryFileStorage fileStorage;
    private SbomExportOwner owner;

    @BeforeEach
    void beforeEach() {
        fileStorage = new MemoryFileStorage();

        final DexEngine engine = workflowTest.getEngine();
        // Small batches and runs, so that a handful of projects exercises batching and continue-as-new.
        engine.registerWorkflow(
                new ExportSbomsWorkflow(/* maxBatchesPerRun */ 2),
                protoConverter(ExportSbomsArg.class),
                voidConverter(),
                Duration.ofSeconds(5));
        engine.registerActivity(
                new ExportSbomBatchActivity(fileStorage, /* batchSize */ 2),
                protoConverter(ExportSbomBatchArg.class),
                protoConverter(ExportSbomBatchRes.class));
        engine.registerActivity(
                new FinishSbomExportActivity(Duration.ofHours(1)),
                protoConverter(FinishSbomExportArg.class),
                voidConverter());

        engine.createTaskQueue(new CreateTaskQueueRequest(TaskType.WORKFLOW, "default", 1));
        engine.createTaskQueue(new CreateTaskQueueRequest(TaskType.ACTIVITY, "default", 1));
        engine.registerTaskWorker(new TaskWorkerOptions(TaskType.WORKFLOW, "workflow-worker", "default", 1)
                .withMinPollInterval(Duration.ofMillis(25))
                .withPollBackoffFunction(IntervalFunction.of(25)));
        engine.registerTaskWorker(new TaskWorkerOptions(TaskType.ACTIVITY, "activity-worker", "default", 1)
                .withMinPollInterval(Duration.ofMillis(25))
                .withPollBackoffFunction(IntervalFunction.of(25)));
        engine.start();

        final Team team = qm.createTeam("Exporters");
        owner = new SbomExportOwner(null, qm.createApiKey(team).getId());
    }

    @Test
    void shouldExportAllProjectsAcrossBatchesAndRuns() throws Exception {
        final var projects = new ArrayList<Project>();
        for (int i = 0; i < 5; i++) {
            final Project project = qm.createProject("acme-app-" + i, null, "1." + i, null, null, null, null, false);
            final var component = new Component();
            component.setProject(project);
            component.setName("acme-lib-" + i);
            component.setVersion("2." + i);
            qm.createComponent(component, false);
            projects.add(project);
        }
        final UUID exportId = createExport(projects, "1.6");

        // Deleted after the export was created: must be skipped, not failed.
        final Project deletedProject = projects.get(2);
        useJdbiHandle(handle -> handle.attach(ProjectDao.class).deleteProject(deletedProject.getUuid()));

        final UUID runId = startRun(exportId);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.COMPLETED);

        final SbomExportRow export = getExport(exportId);
        assertThat(export.status()).isEqualTo(SbomExportDao.Status.COMPLETED);
        assertThat(export.projectsTotal()).isEqualTo(5);
        assertThat(export.projectsExported()).isEqualTo(4);
        assertThat(export.projectsSkipped()).isEqualTo(1);
        assertThat(export.projectsFailed()).isZero();
        assertThat(export.startedAt()).isNotNull();
        assertThat(export.completedAt()).isNotNull();
        assertThat(export.expiresAt()).isAfter(export.completedAt());

        final List<SbomExportProjectRow> exportProjects =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getProjects(exportId, 0, 10));
        assertThat(exportProjects)
                .extracting(SbomExportProjectRow::projectName, SbomExportProjectRow::status)
                .containsExactlyInAnyOrder(
                        tuple("acme-app-0", ProjectStatus.EXPORTED),
                        tuple("acme-app-1", ProjectStatus.EXPORTED),
                        tuple("acme-app-2", ProjectStatus.SKIPPED),
                        tuple("acme-app-3", ProjectStatus.EXPORTED),
                        tuple("acme-app-4", ProjectStatus.EXPORTED));

        final SbomExportProjectRow firstProject = exportProjects.stream()
                .filter(row -> row.projectName().equals("acme-app-0"))
                .findFirst()
                .orElseThrow();
        assertThat(firstProject.fileMetadata()).isNotNull();
        try (final InputStream sbomInputStream = fileStorage.get(FileMetadata.parseFrom(firstProject.fileMetadata()))) {
            final String sbom = new String(sbomInputStream.readAllBytes(), StandardCharsets.UTF_8);
            assertThatJson(sbom).inPath("$.specVersion").isEqualTo("\"1.6\"");
            assertThatJson(sbom).inPath("$.metadata.component.name").isEqualTo("\"acme-app-0\"");
            assertThatJson(sbom).inPath("$.components[0].name").isEqualTo("\"acme-lib-0\"");
        }
    }

    @Test
    void shouldExportComponentsAsCsvRowsWithUnsuppressedVulnerabilities() throws Exception {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final var component = new Component();
        component.setProject(project);
        component.setGroup("org.acme");
        component.setName("acme-lib");
        component.setVersion("2.0");
        component.setPurl("pkg:maven/org.acme/acme-lib@2.0");
        qm.createComponent(component, false);
        final var otherComponent = new Component();
        otherComponent.setProject(project);
        otherComponent.setName("other-lib");
        qm.createComponent(otherComponent, false);
        for (final String vulnId : List.of("INT-2", "INT-1", "INT-SUPPRESSED")) {
            final var vuln = new Vulnerability();
            vuln.setVulnId(vulnId);
            vuln.setSource(Vulnerability.Source.INTERNAL);
            qm.persist(vuln);
            qm.addVulnerability(vuln, component, "internal");
            if (vulnId.equals("INT-SUPPRESSED")) {
                useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                        .makeAnalysis(new MakeAnalysisCommand(component.getId(), vuln.getId())
                                .withState(AnalysisState.FALSE_POSITIVE)
                                .withSuppress(true)));
            }
        }
        final UUID exportId = createExport(
                List.of(project),
                SbomExportDao.Format.CSV,
                CycloneDXExporter.Variant.INVENTORY_WITH_VULNERABILITIES,
                null);

        final UUID runId = startRun(exportId);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.COMPLETED);

        assertThat(getExport(exportId).status()).isEqualTo(SbomExportDao.Status.COMPLETED);
        final SbomExportProjectRow exportProject = withJdbiHandle(
                        handle -> handle.attach(SbomExportDao.class).getProjects(exportId, 0, 10))
                .getFirst();
        assertThat(exportProject.status()).isEqualTo(ProjectStatus.EXPORTED);
        assertThat(exportProject.fileMetadata()).isNotNull();
        final FileMetadata fileMetadata = FileMetadata.parseFrom(exportProject.fileMetadata());
        assertThat(fileMetadata.getMediaType()).isEqualTo("text/csv");
        try (final InputStream rowsInputStream = fileStorage.get(fileMetadata)) {
            // Rows only: the header is written once when the archive is downloaded.
            assertThat(new String(rowsInputStream.readAllBytes(), StandardCharsets.UTF_8).split("\r\n"))
                    .containsExactlyInAnyOrder(
                            "%s,acme-app,1.0,%s,org.acme,acme-lib,2.0,library,,pkg:maven/org.acme/acme-lib@2.0,,,,,,\"INT-1; INT-2\",2"
                                    .formatted(project.getUuid(), component.getUuid()),
                            "%s,acme-app,1.0,%s,,other-lib,,library,,,,,,,,,0"
                                    .formatted(project.getUuid(), otherComponent.getUuid()));
        }
    }

    @Test
    void shouldFailExportWhenBatchCannotBeProcessed() throws Exception {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        // A version that the exporter does not support makes every attempt of the batch fail.
        final UUID exportId = createExport(List.of(project), "9.9");

        final UUID runId = startRun(exportId);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.COMPLETED);

        final SbomExportRow export = getExport(exportId);
        assertThat(export.status()).isEqualTo(SbomExportDao.Status.FAILED);
        assertThat(export.failureReason()).isNotBlank();
        assertThat(export.expiresAt()).isNotNull();
    }

    private UUID createExport(List<Project> projects, String specVersion) {
        return createExport(projects, SbomExportDao.Format.JSON, CycloneDXExporter.Variant.INVENTORY, specVersion);
    }

    private UUID createExport(
            List<Project> projects,
            SbomExportDao.Format format,
            CycloneDXExporter.Variant variant,
            @Nullable String specVersion) {
        final UUID exportId = UUID.randomUUID();
        useJdbiTransaction(handle -> {
            final var dao = handle.attach(SbomExportDao.class);
            dao.createExport(exportId, owner, format, variant, specVersion);
            final int added = dao.addProjectsByUuid(
                    exportId, projects.stream().map(Project::getUuid).toList());
            dao.setProjectsTotal(exportId, added);
        });
        return exportId;
    }

    private UUID startRun(UUID exportId) {
        return workflowTest
                .getEngine()
                .createRun(new CreateWorkflowRunRequest<>(ExportSbomsWorkflow.class)
                        .withArgument(ExportSbomsArg.newBuilder()
                                .setExportId(exportId.toString())
                                .build()));
    }

    private static SbomExportRow getExport(UUID exportId) {
        final SbomExportRow export =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getExportById(exportId));
        assertThat(export).isNotNull();
        return export;
    }
}
