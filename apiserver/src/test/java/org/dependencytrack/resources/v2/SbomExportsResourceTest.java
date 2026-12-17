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

import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.Project;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomsArg;
import org.dependencytrack.sbomexport.SbomExportDao;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectResult;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.glassfish.hk2.utilities.binding.AbstractBinder;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.Response;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SbomExportsResourceTest extends ResourceTest {

    private static final DexEngine DEX_ENGINE_MOCK = mock(DexEngine.class);
    private static final FileStorage FILE_STORAGE = new MemoryFileStorage();
    private static final UUID RUN_ID = UUID.fromString("8f1c9c3e-1c39-4f0e-9b7e-6a1c0b3f2d10");

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(new ResourceConfig().register(new AbstractBinder() {
        @Override
        protected void configure() {
            bind(DEX_ENGINE_MOCK).to(DexEngine.class);
            bind(FILE_STORAGE).to(FileStorage.class);
        }
    }));

    @BeforeEach
    void beforeEach() {
        reset(DEX_ENGINE_MOCK);
        when(DEX_ENGINE_MOCK.createRun(any())).thenReturn(RUN_ID);
    }

    @Test
    void createSbomExportShouldSelectProjectsByUuid() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project app = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project lib = qm.createProject("acme-lib", null, "2.0", null, null, null, null, false);
        qm.createProject("not-selected", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s", "%s"],
                          "format": "XML",
                          "spec_version": "1.4"
                        }
                        """.formatted(app.getUuid(), lib.getUuid())));

        assertThat(response.getStatus()).isEqualTo(202);
        final String responseBody = getPlainTextBody(response);
        assertThatJson(responseBody).isEqualTo(/* language=JSON */ """
                {
                  "uuid": "${json-unit.any-string}",
                  "status": "QUEUED",
                  "format": "XML",
                  "variant": "INVENTORY",
                  "spec_version": "1.4",
                  "projects_total": 2,
                  "projects_exported": 0,
                  "projects_skipped": 0,
                  "projects_failed": 0,
                  "created_at": "${json-unit.any-number}"
                }
                """);

        final UUID exportId = UUID.fromString(
                Json.createReader(new StringReader(responseBody)).readObject().getString("uuid"));
        assertThat(response.getLocation().getPath()).endsWith("/sbom-exports/" + exportId);
        assertThat(getExportProjects(exportId))
                .extracting(SbomExportProjectRow::projectName)
                .containsExactlyInAnyOrder("acme-app", "acme-lib");

        @SuppressWarnings("unchecked")
        final ArgumentCaptor<CreateWorkflowRunRequest<ExportSbomsArg>> requestCaptor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK).createRun(requestCaptor.capture());
        assertThat(requestCaptor.getValue().concurrencyKey()).isEqualTo("export-sboms");
        assertThat(requestCaptor.getValue().argument()).isNotNull();
        assertThat(requestCaptor.getValue().argument().getExportId()).isEqualTo(exportId.toString());
    }

    @Test
    void createSbomExportShouldSelectProjectsMatchingFilter() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        qm.createProject("acme-lib", null, "1.0", null, null, null, null, false);
        qm.createProject("acme-old", null, "1.0", null, null, null, new Date(), false);
        qm.createProject("other", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "filter": {
                            "name_contains": " ACME ",
                            "state": "ACTIVE"
                          }
                        }
                        """));

        assertThat(response.getStatus()).isEqualTo(202);
        final UUID exportId = UUID.fromString(parseJsonObject(response).getString("uuid"));
        assertThat(getExportProjects(exportId))
                .extracting(SbomExportProjectRow::projectName)
                .containsExactlyInAnyOrder("acme-app", "acme-lib");
    }

    @Test
    void createSbomExportShouldOnlySelectAccessibleProjectsWhenPortfolioAccessControlIsEnabled() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();
        final Project accessible = qm.createProject("accessible", null, "1.0", null, null, null, null, false);
        accessible.addAccessTeam(team);
        qm.createProject("inaccessible", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "filter": {}
                        }
                        """));

        assertThat(response.getStatus()).isEqualTo(202);
        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson.getInt("projects_total")).isEqualTo(1);
        assertThat(getExportProjects(UUID.fromString(responseJson.getString("uuid"))))
                .extracting(SbomExportProjectRow::projectName)
                .containsExactly("accessible");
    }

    @Test
    void createSbomExportShouldRejectProjectsThatAreNotAccessible() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();
        final Project inaccessible = qm.createProject("inaccessible", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"]
                        }
                        """.formatted(inaccessible.getUuid())));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "about:blank",
                  "status": 400,
                  "title": "Bad Request",
                  "detail": "1 of the given projects do not exist or are not accessible"
                }
                """);
        verify(DEX_ENGINE_MOCK, never()).createRun(any());
    }

    @Test
    void createSbomExportShouldRejectRequestWithoutExactlyOneSelection() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response neitherResponse = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json("{}"));
        assertThat(neitherResponse.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(neitherResponse))
                .inPath("$.detail")
                .isEqualTo("\"Exactly one of project_uuids and filter must be set\"");

        final Response bothResponse = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "filter": {}
                        }
                        """.formatted(project.getUuid())));
        assertThat(bothResponse.getStatus()).isEqualTo(400);
    }

    @Test
    void createSbomExportShouldRejectSelectionThatMatchesNoProject() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "filter": {
                            "name_contains": "does-not-exist"
                          }
                        }
                        """));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.detail")
                .isEqualTo("\"The selection does not match any project\"");
    }

    @Test
    void createSbomExportShouldRequireVulnerabilityPermissionForVariantsWithVulnerabilities() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "variant": "VDR"
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void createSbomExportShouldRejectSpecVersionThatDoesNotSupportFormat() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "format": "JSON",
                          "spec_version": "1.1"
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.detail")
                .isEqualTo("\"CycloneDX version 1.1 does not support the JSON format\"");
    }

    @Test
    void createSbomExportShouldCreateCsvExportWithoutSpecVersion() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "format": "CSV"
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(202);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "uuid": "${json-unit.any-string}",
                  "status": "QUEUED",
                  "format": "CSV",
                  "variant": "INVENTORY",
                  "projects_total": 1,
                  "projects_exported": 0,
                  "projects_skipped": 0,
                  "projects_failed": 0,
                  "created_at": "${json-unit.any-number}"
                }
                """);
    }

    @Test
    void createSbomExportShouldRejectSpecVersionForCsv() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "format": "CSV",
                          "spec_version": "1.6"
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.detail")
                .isEqualTo("\"spec_version does not apply to the CSV format\"");
        verify(DEX_ENGINE_MOCK, never()).createRun(any());
    }

    @Test
    void createSbomExportShouldRejectVdrVariantForCsvRegardlessOfPermissions() {
        // Without a vulnerability permission, which VDR would otherwise require.
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"],
                          "format": "CSV",
                          "variant": "VDR"
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.detail")
                .isEqualTo("\"The VDR variant is not available in the CSV format\"");
        verify(DEX_ENGINE_MOCK, never()).createRun(any());
    }

    @Test
    void createSbomExportShouldRejectSecondExportWhileFirstIsQueued() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        createExport(apiKey, project);

        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"]
                        }
                        """.formatted(project.getUuid())));

        assertThat(response.getStatus()).isEqualTo(409);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "/problems/sbom-export-already-active",
                  "status": 409,
                  "title": "Conflict",
                  "detail": "Another SBOM export of yours is queued or running. Wait for it to finish, or delete it."
                }
                """);

        // Other principals are not affected.
        final String otherApiKey = qm.createApiKey(team).getKey();
        final Response otherResponse = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, otherApiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "project_uuids": ["%s"]
                        }
                        """.formatted(project.getUuid())));
        assertThat(otherResponse.getStatus()).isEqualTo(202);
    }

    @Test
    void listSbomExportsShouldListOwnExportsNewestFirst() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID firstExportId = createExport(apiKey, project);
        finishExport(firstExportId);
        final UUID secondExportId = createExport(apiKey, project);
        finishExport(secondExportId);
        final UUID thirdExportId = createExport(apiKey, project);
        createExport(qm.createApiKey(team).getKey(), project);

        final Response firstPageResponse = jersey.target("/sbom-exports")
                .queryParam("limit", 2)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(firstPageResponse.getStatus()).isEqualTo(200);
        final JsonObject firstPage = parseJsonObject(firstPageResponse);
        assertThat(firstPage.getJsonObject("total").getInt("count")).isEqualTo(3);
        assertThat(firstPage.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(thirdExportId.toString(), secondExportId.toString());

        final Response secondPageResponse = jersey.target("/sbom-exports")
                .queryParam("limit", 2)
                .queryParam("page_token", firstPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(secondPageResponse.getStatus()).isEqualTo(200);
        final JsonObject secondPage = parseJsonObject(secondPageResponse);
        assertThat(secondPage.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(firstExportId.toString());
        assertThat(secondPage.containsKey("next_page_token")).isFalse();
    }

    @Test
    void sbomExportShouldNotBeDisclosedToOtherPrincipals() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID exportId = createExport(apiKey, project);
        final String otherApiKey = qm.createApiKey(team).getKey();

        assertThat(jersey.target("/sbom-exports/" + exportId)
                        .request()
                        .header(X_API_KEY, otherApiKey)
                        .get()
                        .getStatus())
                .isEqualTo(404);
        assertThat(jersey.target("/sbom-exports/" + exportId + "/content")
                        .request()
                        .header(X_API_KEY, otherApiKey)
                        .get()
                        .getStatus())
                .isEqualTo(404);
        assertThat(jersey.target("/sbom-exports/" + exportId)
                        .request()
                        .header(X_API_KEY, otherApiKey)
                        .delete()
                        .getStatus())
                .isEqualTo(404);
        final boolean exportExists =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).exportExists(exportId));
        assertThat(exportExists).isTrue();
    }

    @Test
    void deleteSbomExportShouldCancelAndDeleteQueuedExport() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID exportId = createExport(apiKey, project);

        final Response response = jersey.target("/sbom-exports/" + exportId)
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(204);
        verify(DEX_ENGINE_MOCK).requestRunCancellation(eq(RUN_ID), anyString());
        final boolean exportExists =
                withJdbiHandle(handle -> handle.attach(SbomExportDao.class).exportExists(exportId));
        assertThat(exportExists).isFalse();
    }

    @Test
    void deleteSbomExportShouldDeleteFilesOfCompletedExport() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID exportId = createExport(apiKey, project);
        final FileMetadata sbomFile = storeSbom("{}");
        recordResult(exportId, project, ProjectStatus.EXPORTED, sbomFile, null);
        finishExport(exportId);

        final Response response = jersey.target("/sbom-exports/" + exportId)
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(204);
        verify(DEX_ENGINE_MOCK, never()).requestRunCancellation(any(), any());
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> FILE_STORAGE.get(sbomFile));
    }

    @Test
    void getSbomExportContentShouldRejectUnfinishedExport() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID exportId = createExport(apiKey, project);

        final Response response = jersey.target("/sbom-exports/" + exportId + "/content")
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(409);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.type")
                .isEqualTo("\"/problems/sbom-export-not-completed\"");
    }

    @Test
    void getSbomExportContentShouldStreamSbomsAndManifest() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project app = qm.createProject("acme app", null, "1.0", null, null, null, null, false);
        final Project lib = qm.createProject("acme-lib", null, null, null, null, null, null, false);
        final UUID exportId = createExport(apiKey, app, lib);
        recordResult(exportId, app, ProjectStatus.EXPORTED, storeSbom("{\"bomFormat\":\"CycloneDX\"}"), null);
        recordResult(exportId, lib, ProjectStatus.FAILED, null, "Broken");
        finishExport(exportId);

        final Response response = jersey.target("/sbom-exports/" + exportId + "/content")
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getMediaType().toString()).isEqualTo("application/zip");
        assertThat(response.getHeaderString("Content-Disposition"))
                .isEqualTo("attachment; filename=\"sbom-export-%s.zip\"".formatted(exportId));

        final Map<String, String> entries = readZipEntries(response.readEntity(InputStream.class));
        final String sbomEntryName = "sboms/acme_app_1.0_%s.cdx.json".formatted(app.getUuid());
        assertThat(entries).containsOnlyKeys(sbomEntryName, "manifest.json");
        assertThat(entries.get(sbomEntryName)).isEqualTo("{\"bomFormat\":\"CycloneDX\"}");
        assertThatJson(entries.get("manifest.json"))
                .isEqualTo(/* language=JSON */ """
                {
                  "export": {
                    "uuid": "%s",
                    "format": "JSON",
                    "variant": "INVENTORY",
                    "spec_version": "1.5",
                    "projects_total": 2,
                    "projects_exported": 1,
                    "projects_skipped": 0,
                    "projects_failed": 1,
                    "created_at": "${json-unit.any-number}",
                    "completed_at": "${json-unit.any-number}"
                  },
                  "projects": [
                    {
                      "uuid": "%s",
                      "name": "acme app",
                      "version": "1.0",
                      "status": "exported",
                      "file": "%s",
                      "exported_at": "${json-unit.any-number}"
                    },
                    {
                      "uuid": "%s",
                      "name": "acme-lib",
                      "version": null,
                      "status": "failed",
                      "file": null,
                      "failure_reason": "Broken"
                    }
                  ]
                }
                """.formatted(exportId, app.getUuid(), sbomEntryName, lib.getUuid()));
    }

    @Test
    void getSbomExportContentShouldReportSbomsWhoseFileNoLongerExists() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final UUID exportId = createExport(apiKey, project);
        final FileMetadata sbomFile = storeSbom("{}");
        recordResult(exportId, project, ProjectStatus.EXPORTED, sbomFile, null);
        finishExport(exportId);
        FILE_STORAGE.delete(sbomFile);

        final Response response = jersey.target("/sbom-exports/" + exportId + "/content")
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final Map<String, String> entries = readZipEntries(response.readEntity(InputStream.class));
        assertThat(entries).containsOnlyKeys("manifest.json");
        assertThatJson(entries.get("manifest.json"))
                .inPath("$.projects[0]")
                .isEqualTo(/* language=JSON */ """
                {
                  "uuid": "%s",
                  "name": "acme-app",
                  "version": "1.0",
                  "status": "missing",
                  "file": null,
                  "failure_reason": "The exported file no longer exists.",
                  "exported_at": "${json-unit.any-number}"
                }
                """.formatted(project.getUuid()));
    }

    @Test
    void getSbomExportContentShouldStreamCombinedCsvAndManifest() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project app = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);
        final Project lib = qm.createProject("acme-lib", null, "2.0", null, null, null, null, false);
        final Project broken = qm.createProject("acme-broken", null, null, null, null, null, null, false);
        final Project expired = qm.createProject("acme-expired", null, null, null, null, null, null, false);
        final UUID exportId = createExport(apiKey, "CSV", app, lib, broken, expired);
        recordResult(exportId, app, ProjectStatus.EXPORTED, storeFile("text/csv", "app-row-1\r\napp-row-2\r\n"), null);
        recordResult(exportId, lib, ProjectStatus.EXPORTED, storeFile("text/csv", "lib-row-1\r\n"), null);
        recordResult(exportId, broken, ProjectStatus.FAILED, null, "Broken");
        final FileMetadata expiredRows = storeFile("text/csv", "expired-row-1\r\n");
        recordResult(exportId, expired, ProjectStatus.EXPORTED, expiredRows, null);
        finishExport(exportId);
        FILE_STORAGE.delete(expiredRows);

        final Response response = jersey.target("/sbom-exports/" + exportId + "/content")
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final Map<String, String> entries = readZipEntries(response.readEntity(InputStream.class));
        assertThat(entries).containsOnlyKeys("components.csv", "manifest.json");
        assertThat(entries.get("components.csv").split("\r\n"))
                .containsExactly(
                        "\uFEFFproject_uuid,project_name,project_version,component_uuid,group,name,version,type,scope,"
                                + "purl,cpe,licenses,sha256,supplier,author",
                        "app-row-1",
                        "app-row-2",
                        "lib-row-1");
        assertThatJson(entries.get("manifest.json")).inPath("$.export.format").isEqualTo("\"CSV\"");
        assertThatJson(entries.get("manifest.json"))
                .inPath("$.export.spec_version")
                .isNull();
        assertThatJson(entries.get("manifest.json"))
                .inPath("$.projects[*].file")
                .isEqualTo(/* language=JSON */ """
                        ["components.csv", "components.csv", null, null]
                        """);
        assertThatJson(entries.get("manifest.json"))
                .inPath("$.projects[*].status")
                .isEqualTo(/* language=JSON */ """
                        ["exported", "exported", "failed", "missing"]
                        """);
    }

    private UUID createExport(String apiKey, Project... projects) {
        return createExport(apiKey, "JSON", projects);
    }

    private UUID createExport(String apiKey, String format, Project... projects) {
        final String projectUuids = String.join(
                ", ",
                Arrays.stream(projects)
                        .map(project -> "\"" + project.getUuid() + "\"")
                        .toList());
        final Response response = jersey.target("/sbom-exports")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json("{\"project_uuids\": [%s], \"format\": \"%s\"}".formatted(projectUuids, format)));
        assertThat(response.getStatus()).isEqualTo(202);
        return UUID.fromString(parseJsonObject(response).getString("uuid"));
    }

    private static List<SbomExportProjectRow> getExportProjects(UUID exportId) {
        return withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getProjects(exportId, 0, 100));
    }

    /// Records the outcome of one project the way the export workflow does.
    private static void recordResult(
            UUID exportId,
            Project project,
            ProjectStatus status,
            @Nullable FileMetadata sbomFile,
            @Nullable String failureReason) {
        useJdbiTransaction(handle -> {
            final var dao = handle.attach(SbomExportDao.class);
            dao.updateProjectResults(
                    exportId,
                    List.of(new ProjectResult(
                            project.getId(), status, sbomFile != null ? sbomFile.toByteArray() : null, failureReason)));
            dao.addProgress(
                    exportId,
                    status == ProjectStatus.EXPORTED ? 1 : 0,
                    status == ProjectStatus.SKIPPED ? 1 : 0,
                    status == ProjectStatus.FAILED ? 1 : 0);
        });
    }

    private static void finishExport(UUID exportId) {
        useJdbiTransaction(handle -> handle.attach(SbomExportDao.class)
                .finishExport(exportId, null, Instant.now().plus(Duration.ofHours(1))));
    }

    private static FileMetadata storeSbom(String content) throws Exception {
        return storeFile("application/vnd.cyclonedx+json", content);
    }

    private static FileMetadata storeFile(String mediaType, String content) throws Exception {
        return FILE_STORAGE.store(
                "test/" + UUID.randomUUID(),
                mediaType,
                new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8)));
    }

    private static Map<String, String> readZipEntries(InputStream inputStream) throws Exception {
        final var entries = new LinkedHashMap<String, String>();
        try (final var zipInputStream = new ZipInputStream(inputStream)) {
            ZipEntry entry;
            while ((entry = zipInputStream.getNextEntry()) != null) {
                entries.put(entry.getName(), new String(zipInputStream.readAllBytes(), StandardCharsets.UTF_8));
            }
        }
        return entries;
    }
}
