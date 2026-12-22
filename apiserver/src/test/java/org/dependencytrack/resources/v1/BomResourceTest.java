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
package org.dependencytrack.resources.v1;

import alpine.common.util.UuidUtil;
import alpine.model.IConfigProperty;
import alpine.model.ManagedUser;
import alpine.model.Team;
import alpine.server.auth.SessionTokenService;
import alpine.server.filters.ApiFilter;
import alpine.server.filters.AuthFeature;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.github.luben.zstd.ZstdOutputStream;
import net.javacrumbs.jsonunit.core.Option;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.apache.http.HttpStatus;
import org.cyclonedx.CycloneDxMediaType;
import org.cyclonedx.model.Bom;
import org.cyclonedx.parsers.JsonParser;
import org.cyclonedx.parsers.XmlParser;
import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.common.ConfigKeys;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.WorkflowRunMetadata;
import org.dependencytrack.dex.engine.api.WorkflowRunStatus;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.dex.engine.api.request.ListWorkflowRunsRequest;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.BomValidationMode;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentOccurrence;
import org.dependencytrack.model.ComponentProperty;
import org.dependencytrack.model.OrganizationalContact;
import org.dependencytrack.model.OrganizationalEntity;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ProjectCollectionLogic;
import org.dependencytrack.model.ProjectMetadata;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Tag;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.notification.proto.v1.BomValidationFailedSubject;
import org.dependencytrack.parser.cyclonedx.CycloneDxValidator;
import org.dependencytrack.parser.cyclonedx.util.ModelConverter;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.ProjectPropertyDao;
import org.dependencytrack.persistence.jdbi.ProjectPropertyDao.ProjectPropertyRow;
import org.dependencytrack.proto.internal.workflow.v1.ImportBomArg;
import org.dependencytrack.resources.v1.vo.BomSubmitRequest;
import org.dependencytrack.support.config.source.memory.MemoryConfigSource;
import org.glassfish.jersey.client.ClientConfig;
import org.glassfish.jersey.client.HttpUrlConnectorProvider;
import org.glassfish.jersey.inject.hk2.AbstractBinder;
import org.glassfish.jersey.media.multipart.FormDataMultiPart;
import org.glassfish.jersey.media.multipart.MultiPartFeature;
import org.glassfish.jersey.server.ResourceConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import jakarta.json.JsonObject;
import jakarta.ws.rs.client.ClientBuilder;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.GZIPOutputStream;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static net.javacrumbs.jsonunit.assertj.JsonAssertions.json;
import static org.apache.commons.io.IOUtils.resourceToByteArray;
import static org.apache.commons.io.IOUtils.resourceToString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.dependencytrack.dex.DexWorkflowLabels.WF_LABEL_BOM_UPLOAD_TOKEN;
import static org.dependencytrack.dex.DexWorkflowLabels.WF_LABEL_PROJECT_UUID;
import static org.dependencytrack.model.ConfigPropertyConstants.BOM_ORIGINAL_RETENTION_ENABLED;
import static org.dependencytrack.model.ConfigPropertyConstants.BOM_VALIDATION_MODE;
import static org.dependencytrack.model.ConfigPropertyConstants.BOM_VALIDATION_TAGS_EXCLUSIVE;
import static org.dependencytrack.model.ConfigPropertyConstants.BOM_VALIDATION_TAGS_INCLUSIVE;
import static org.dependencytrack.model.ConfigPropertyConstants.GENERAL_MANUFACTURER_NAME;
import static org.dependencytrack.model.ConfigPropertyConstants.GENERAL_MANUFACTURER_URL;
import static org.dependencytrack.notification.NotificationTestUtil.createCatchAllNotificationRule;
import static org.dependencytrack.notification.NotificationTestUtil.getNotificationOutbox;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_BOM_VALIDATION_FAILED;
import static org.dependencytrack.notification.proto.v1.Level.LEVEL_ERROR;
import static org.dependencytrack.notification.proto.v1.Scope.SCOPE_PORTFOLIO;
import static org.dependencytrack.parser.cyclonedx.CycloneDxBomAssert.assertThatBom;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigProperty;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.hamcrest.CoreMatchers.equalTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

class BomResourceTest extends ResourceTest {

    private static final FileStorage fileStorage = new MemoryFileStorage();
    private static final DexEngine DEX_ENGINE_MOCK = mock(DexEngine.class);

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(new ResourceConfig(BomResource.class)
            .register(ApiFilter.class)
            .register(AuthFeature.class)
            .register(MultiPartFeature.class)
            .register(new AbstractBinder() {
                @Override
                protected void configure() {
                    bindFactory(() -> fileStorage).to(FileStorage.class);
                    bind(DEX_ENGINE_MOCK).to(DexEngine.class);
                }
            }));

    @AfterEach
    void afterEach() {
        reset(DEX_ENGINE_MOCK);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.2", "1.3", "1.4", "1.5", "1.6", ""})
    void exportProjectAsCycloneDxTest(String version) throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        Component component = qm.createComponent(c, false);
        Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", version)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        Assertions.assertTrue(body.startsWith("{"));

        String expectedCdxVersionSpec = version.isEmpty() ? "1.5" : version;
        assertThatJson(body, json -> json.inPath("specVersion").isEqualTo("\"" + expectedCdxVersionSpec + "\""));
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(body.getBytes(StandardCharsets.UTF_8)));
        if (usesModernToolsMetadata(expectedCdxVersionSpec)) {
            assertThatJson(body).node("metadata.tools").isEqualTo(/* language=JSON */ """
                            {
                              "components": [
                                {
                                  "type": "application",
                                  "supplier": {
                                    "name": "OWASP"
                                  },
                                  "name": "Dependency-Track",
                                  "version": "${json-unit.any-string}"
                                }
                              ]
                            }
                            """);
        } else {
            assertThatJson(body).node("metadata.tools").isEqualTo(/* language=JSON */ """
                            [
                              {
                                "vendor": "OWASP",
                                "name": "Dependency-Track",
                                "version": "${json-unit.any-string}"
                              }
                            ]
                            """);
        }
        assertToolsMetadataRoundTrip(
                new JsonParser().parse(body.getBytes(StandardCharsets.UTF_8)), expectedCdxVersionSpec);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", ""})
    void exportProjectAsCycloneDxXMLTest(String version) throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        Component component = qm.createComponent(c, false);

        Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", version)
                .queryParam("format", "xml")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        String body = getPlainTextBody(response);
        final String expectedCdxVersionSpec = version.isEmpty() ? "1.5" : version;
        Assertions.assertEquals(200, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        assertThat(body).startsWith("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
        assertThat(body)
                .contains("version=\"1\" xmlns=\"http://cyclonedx.org/schema/bom/" + expectedCdxVersionSpec + "\"");
        if ("1.0".equals(expectedCdxVersionSpec) || "1.1".equals(expectedCdxVersionSpec)) {
            assertThat(body).doesNotContain("<tools>");
            return;
        }

        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(body.getBytes(StandardCharsets.UTF_8)));
        if (usesModernToolsMetadata(expectedCdxVersionSpec)) {
            assertThat(body)
                    .contains(
                            "<tools>",
                            "<components>",
                            "<component type=\"application\">",
                            "<supplier>",
                            "<name>OWASP</name>");
        } else {
            assertThat(body).contains("<tools>", "<tool>", "<vendor>OWASP</vendor>");
        }
        assertToolsMetadataRoundTrip(
                new XmlParser().parse(body.getBytes(StandardCharsets.UTF_8)), expectedCdxVersionSpec);
    }

    private static boolean usesModernToolsMetadata(final String version) {
        return "1.5".equals(version) || "1.6".equals(version);
    }

    @SuppressWarnings("deprecation")
    private static void assertToolsMetadataRoundTrip(final Bom bom, final String version) {
        assertThat(bom.getMetadata()).isNotNull();
        if (usesModernToolsMetadata(version)) {
            assertThat(bom.getMetadata().getTools()).isNullOrEmpty();
            assertThat(bom.getMetadata().getToolChoice()).isNotNull();
        } else {
            assertThat(bom.getMetadata().getTools()).hasSize(1);
            assertThat(bom.getMetadata().getToolChoice()).isNull();
        }

        final ProjectMetadata importedMetadata = ModelConverter.convertToProjectMetadata(bom.getMetadata());
        assertThat(importedMetadata).isNotNull();
        assertThat(importedMetadata.getTools()).isNotNull();
        assertThat(importedMetadata.getTools().components()).satisfiesExactly(component -> {
            assertThat(component.getSupplier()).isNotNull();
            assertThat(component.getSupplier().getName()).isEqualTo("OWASP");
            assertThat(component.getName()).isEqualTo("Dependency-Track");
            assertThat(component.getVersion()).isNotBlank();
            if (usesModernToolsMetadata(version)) {
                assertThat(component.getClassifier()).isEqualTo(Classifier.APPLICATION);
            }
        });
        assertThat(importedMetadata.getTools().services()).isNull();
    }

    @Test
    void exportProjectAsCycloneDxInvalidTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + UUID.randomUUID())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(404, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        Assertions.assertEquals("The project could not be found.", body);
    }

    @Test
    void exportProjectAsCycloneDxAclTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Supplier<Response> responseSupplier =
                () -> jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                        .queryParam("variant", "inventory")
                        .request()
                        .header(X_API_KEY, apiKey)
                        .get(Response.class);

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
    }

    @Test
    void exportProjectAsCycloneDxAclUserTest() {
        enablePortfolioAccessControl();

        final ManagedUser testUser = qm.createManagedUser("testuser", TEST_USER_PASSWORD_HASH);
        testUser.setPermissions(List.of(qm.createPermission(Permissions.VIEW_PORTFOLIO.name(), null)));
        final String sessionToken = new SessionTokenService().createSession(testUser.getId());

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Supplier<Response> responseSupplier =
                () -> jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                        .queryParam("variant", "inventory")
                        .request()
                        .header("Authorization", "Bearer " + sessionToken)
                        .get(Response.class);

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);
        qm.addUserToTeam(testUser, super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
    }

    @Test
    void exportProjectAsCycloneDxInventoryTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);

        final var projectManufacturer = new OrganizationalEntity();
        projectManufacturer.setName("projectManufacturer");
        final var projectSupplier = new OrganizationalEntity();
        projectSupplier.setName("projectSupplier");

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        project.setManufacturer(projectManufacturer);
        project.setSupplier(projectSupplier);
        List<OrganizationalContact> authors = new ArrayList<>();
        authors.add(new OrganizationalContact() {
            {
                setName("SampleAuthor");
            }
        });
        project.setAuthors(authors);
        qm.createProject(project, null, false);

        useJdbiHandle(handle -> handle.attach(ProjectPropertyDao.class)
                .createProperty(
                        project.getUuid(),
                        new ProjectPropertyRow("foo", "bar", "baz", IConfigProperty.PropertyType.STRING, null)));

        final var bomSupplier = new OrganizationalEntity();
        bomSupplier.setName("bomSupplier");
        final var bomAuthor = new OrganizationalContact();
        bomAuthor.setName("bomAuthor");
        final var projectMetadata = new ProjectMetadata();
        projectMetadata.setProject(project);
        projectMetadata.setAuthors(List.of(bomAuthor));
        projectMetadata.setSupplier(bomSupplier);
        qm.persist(projectMetadata);

        final var componentSupplier = new OrganizationalEntity();
        componentSupplier.setName("componentSupplier");
        var componentWithoutVuln = new Component();
        componentWithoutVuln.setProject(project);
        componentWithoutVuln.setName("acme-lib-a");
        componentWithoutVuln.setVersion("1.0.0");
        componentWithoutVuln.setSupplier(componentSupplier);
        componentWithoutVuln.setDirectDependencies("[]");
        componentWithoutVuln = qm.createComponent(componentWithoutVuln, false);

        // NB: Line, offset, and symbol are only supported since CycloneDX v1.6,
        // and will not show up in this export since it's still in v1.5 format.
        final var componentOccurrence = new ComponentOccurrence();
        componentOccurrence.setComponent(componentWithoutVuln);
        componentOccurrence.setLocation("/foo/bar");
        componentOccurrence.setLine(666);
        componentOccurrence.setOffset(123);
        componentOccurrence.setSymbol("someSymbol");
        qm.persist(componentOccurrence);

        final var componentProperty = new ComponentProperty();
        componentProperty.setComponent(componentWithoutVuln);
        componentProperty.setGroupName("foo");
        componentProperty.setPropertyName("bar");
        componentProperty.setPropertyValue("baz");
        componentProperty.setPropertyType(IConfigProperty.PropertyType.STRING);
        qm.persist(componentProperty);

        var componentWithVuln = new Component();
        componentWithVuln.setProject(project);
        componentWithVuln.setName("acme-lib-b");
        componentWithVuln.setVersion("1.0.0");
        componentWithVuln.setDirectDependencies("[]");
        qm.createComponent(componentWithVuln, false);
        qm.addVulnerability(vulnerability, componentWithVuln, "internal");

        var componentWithVulnAndAnalysis = new Component();
        componentWithVulnAndAnalysis.setProject(project);
        componentWithVulnAndAnalysis.setName("acme-lib-c");
        componentWithVulnAndAnalysis.setVersion("1.0.0");
        componentWithVulnAndAnalysis.setDirectDependencies("[]");
        qm.createComponent(componentWithVulnAndAnalysis, false);
        qm.addVulnerability(vulnerability, componentWithVulnAndAnalysis, "internal");
        final var command = new MakeAnalysisCommand(componentWithVulnAndAnalysis.getId(), vulnerability.getId())
                .withState(AnalysisState.RESOLVED)
                .withResponse(AnalysisResponse.UPDATE)
                .withSuppress(true);
        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class).makeAnalysis(command));

        // Make componentWithoutVuln (acme-lib-a) depend on componentWithVuln (acme-lib-b)
        componentWithoutVuln.setDirectDependencies("""
                [
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithVuln.getUuid()));

        // Make project depend on componentWithoutVuln (acme-lib-a)
        // and componentWithVulnAndAnalysis (acme-lib-c)
        project.setDirectDependencies(
                """
                [
                    {"uuid": "%s"},
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithoutVuln.getUuid(), componentWithVulnAndAnalysis.getUuid()));
        qm.persist(project);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "inventory")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatBom(jsonResponse).isValid().hasUniqueBomRefs();
        assertThatJson(jsonResponse)
                .withOptions(Option.IGNORING_ARRAY_ORDER)
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .withMatcher(
                        "componentWithoutVulnUuid",
                        equalTo(componentWithoutVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnUuid",
                        equalTo(componentWithVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnAndAnalysisUuid",
                        equalTo(componentWithVulnAndAnalysis.getUuid().toString()))
                .isEqualTo(json(/* language=JSON */ """
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "serialNumber": "${json-unit.ignore}",
                            "version": 1,
                            "metadata": {
                                "timestamp": "${json-unit.any-string}",
                                "authors": [
                                  {
                                     "name": "bomAuthor"
                                  }
                                ],
                                "component": {
                                    "type": "application",
                                    "bom-ref": "${json-unit.matches:projectUuid}",
                                    "author": "SampleAuthor",
                                    "supplier": {
                                      "name": "projectSupplier"
                                    },
                                    "name": "acme-app",
                                    "version": "SNAPSHOT"
                                },
                                "manufacture": {
                                  "name": "projectManufacturer"
                                },
                                "supplier": {
                                  "name": "bomSupplier"
                                },
                                "tools": {
                                    "components": [
                                        {
                                            "type": "application",
                                            "supplier": {
                                              "name": "OWASP"
                                            },
                                            "name": "Dependency-Track",
                                            "version": "${json-unit.any-string}"
                                        }
                                    ]
                                }
                            },
                            "components": [
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithoutVulnUuid}",
                                    "supplier": {
                                      "name": "componentSupplier"
                                    },
                                    "name": "acme-lib-a",
                                    "version": "1.0.0",
                                    "evidence": {
                                      "occurrences": [
                                        {
                                          "location": "/foo/bar"
                                        }
                                      ]
                                    },
                                    "properties": [
                                      {
                                        "name": "foo:bar",
                                        "value": "baz"
                                      }
                                    ]
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "name": "acme-lib-b",
                                    "version": "1.0.0"
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "name": "acme-lib-c",
                                    "version": "1.0.0"
                                }
                            ],
                            "dependencies": [
                                {
                                    "ref": "${json-unit.matches:projectUuid}",
                                    "dependsOn": [
                                        "${json-unit.matches:componentWithoutVulnUuid}",
                                        "${json-unit.matches:componentWithVulnAndAnalysisUuid}"
                                    ]
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithoutVulnUuid}",
                                    "dependsOn": [
                                        "${json-unit.matches:componentWithVulnUuid}"
                                    ]
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "dependsOn": []
                                }
                            ]
                        }
                        """));

        // Ensure the dependency graph did not get deleted during export.
        // https://github.com/DependencyTrack/dependency-track/issues/2494
        qm.getPersistenceManager()
                .refreshAll(project, componentWithoutVuln, componentWithVuln, componentWithVulnAndAnalysis);
        assertThat(project.getDirectDependencies()).isNotNull();
        assertThat(componentWithoutVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVulnAndAnalysis.getDirectDependencies()).isNotNull();
    }

    @Test
    void exportProjectAsCycloneDx16ManufacturerFromProjectMetadataTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        // A global default is configured, but the project-specific manufacturer
        // captured from a previously imported BOM must take precedence over it.
        createConfigProperty(GENERAL_MANUFACTURER_NAME, "Global Corp");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var manufacturer = new OrganizationalEntity();
        manufacturer.setName("Project-Specific Manufacturer");
        final var projectMetadata = new ProjectMetadata();
        projectMetadata.setProject(project);
        projectMetadata.setManufacturer(manufacturer);
        qm.persist(projectMetadata);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", "1.6")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(jsonResponse.getBytes()));
        assertThatJson(jsonResponse).node("metadata.manufacturer.name").isEqualTo("Project-Specific Manufacturer");
    }

    @Test
    void exportProjectAsCycloneDx16ManufacturerFromGlobalConfigTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        createConfigProperty(GENERAL_MANUFACTURER_NAME, "Global Corp");
        createConfigProperty(GENERAL_MANUFACTURER_URL, "https://global.example.com");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", "1.6")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(jsonResponse.getBytes()));
        assertThatJson(jsonResponse).node("metadata.manufacturer.name").isEqualTo("Global Corp");
        assertThatJson(jsonResponse)
                .node("metadata.manufacturer.url")
                .isArray()
                .containsExactly("https://global.example.com");
    }

    @Test
    void exportProjectAsCycloneDx15OmitsManufacturerTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        createConfigProperty(GENERAL_MANUFACTURER_NAME, "Global Corp");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        // metadata.manufacturer was introduced in CycloneDX 1.6, so it must not
        // appear in exports using the default (1.5) or any earlier format.
        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(jsonResponse.getBytes()));
        assertThatJson(jsonResponse).node("specVersion").isEqualTo("\"1.5\"");
        assertThatJson(jsonResponse).node("metadata.manufacturer").isAbsent();
    }

    @Test
    void exportProjectAsCycloneDx16ManufacturerAbsentTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", "1.6")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(jsonResponse.getBytes()));
        assertThatJson(jsonResponse).node("metadata.manufacturer").isAbsent();
    }

    @Test
    void exportProjectAsCycloneDxLicenseTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c = new Component();
        Component cExp = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        cExp.setProject(project);
        cExp.setName("sample-component-expression");
        cExp.setVersion("1.0");
        c.setDirectDependencies("[]");
        cExp.setDirectDependencies("[]");
        Component component = qm.createComponent(c, false);
        Component componentExp = qm.createComponent(cExp, false);

        org.dependencytrack.model.License license = new org.dependencytrack.model.License();
        license.setId(1234);
        license.setName("CustomName");
        license.setCustomLicense(true);
        qm.createCustomLicense(license, false);

        final long componentId = component.getId();
        useJdbiHandle(handle -> handle.createUpdate("""
            INSERT INTO "COMPONENTLICENSES" (
                "COMPONENT_ID",
                "LICENSE_ID",
                "ORDINALITY",
                "ACKNOWLEDGEMENT"
            )
            VALUES (:componentId, :licenseId, 1, 'DECLARED')
            """)
                .bind("componentId", component.getId())
                .bind("licenseId", license.getId())
                .execute());
        useJdbiHandle(handle -> handle.createUpdate("""
                INSERT INTO "COMPONENTLICENSES" (
                    "COMPONENT_ID",
                    "LICENSE_EXPRESSION",
                    "ORDINALITY",
                    "ACKNOWLEDGEMENT"
                )
                VALUES (:componentId, :licenseExpression, 1, 'DECLARED')
                """)
                .bind("componentId", componentExp.getId())
                .bind("licenseExpression", "Apache-2.0 OR MIT")
                .execute());

        qm.persist(project);
        Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);

        final String jsonResponse = getPlainTextBody(response);
        assertThatBom(jsonResponse).isValid().hasUniqueBomRefs();
        assertThatJson(jsonResponse)
                .withMatcher("component", equalTo(component.getUuid().toString()))
                .withMatcher(
                        "expressionComponent", equalTo(componentExp.getUuid().toString()))
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .isEqualTo(json("""
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "serialNumber": "${json-unit.ignore}",
                            "version": 1,
                            "metadata": {
                                "timestamp": "${json-unit.any-string}",
                                "tools": {
                                    "components": [
                                        {
                                            "type": "application",
                                            "supplier": {
                                              "name": "OWASP"
                                            },
                                            "name": "Dependency-Track",
                                            "version": "${json-unit.any-string}"
                                        }
                                    ]
                                },
                                "component": {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:projectUuid}",
                                    "name": "Acme Example",
                                    "version": "1.0"
                                }
                            },
                            "components": [
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:component}",
                                    "name": "sample-component",
                                    "version": "1.0",
                                    "licenses": [
                                        {
                                            "license": {
                                                "name": "CustomName"
                                            }
                                        }
                                    ]
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:expressionComponent}",
                                    "name": "sample-component-expression",
                                    "version": "1.0",
                                    "licenses": [
                                        {
                                            "expression": "Apache-2.0 OR MIT"
                                        }
                                    ]
                                }
                            ],
                            "dependencies": [
                                {
                                    "ref": "${json-unit.matches:projectUuid}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:component}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:expressionComponent}",
                                    "dependsOn": []
                                }
                            ]
                        }
                        """));
    }

    @Test
    void exportProjectAsCycloneDxShouldOmitLicenseWithOnlyUrl() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var component = new Component();
        component.setProject(project);
        component.setName("sample-component");
        component.setVersion("1.0");
        qm.createComponent(component, false);
        useJdbiHandle(handle ->
                handle.createUpdate("""
                        INSERT INTO "COMPONENTLICENSES" ("COMPONENT_ID", "LICENSE_URL", "ORDINALITY", "ACKNOWLEDGEMENT")
                        VALUES (:componentId, 'https://example.com/license', 1, 'DECLARED')
                        """).bind("componentId", component.getId()).execute());

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);

        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(body.getBytes(StandardCharsets.UTF_8)));
        assertThatJson(body).inPath("components[0].licenses").isAbsent();
    }

    @ParameterizedTest
    @CsvSource({"1.6, json", "1.6, xml", "1.7, json", "1.7, xml"})
    void exportProjectAsCycloneDxWithLicensesAndExpressionTest(String version, String format) {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var component = new Component();
        component.setProject(project);
        component.setName("sample-component");
        component.setVersion("1.0");
        qm.createComponent(component, false);
        useJdbiHandle(handle ->
                handle.createUpdate("""
                        INSERT INTO "COMPONENTLICENSES" (
                          "COMPONENT_ID", "LICENSE", "LICENSE_EXPRESSION", "ORDINALITY", "ACKNOWLEDGEMENT"
                        )
                        VALUES (:componentId, 'License A', NULL, 1, 'DECLARED')
                             , (:componentId, NULL, 'MIT OR Apache-2.0', 2, 'DECLARED')
                             , (:componentId, 'License B', NULL, 3, 'DECLARED')
                        """).bind("componentId", component.getId()).execute());

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("version", version)
                .queryParam("format", format)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);

        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(body.getBytes(StandardCharsets.UTF_8)));
        if ("1.7".equals(version)) {
            assertThat(body).contains("License A", "MIT OR Apache-2.0", "License B");
        } else {
            // Before 1.7, licenses and an expression can't be mixed, and the expression wins.
            assertThat(body).contains("MIT OR Apache-2.0").doesNotContain("License A", "License B");
        }
    }

    @Test
    void exportProjectAsCycloneDxMultipleLicensesTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        org.dependencytrack.model.License license = new org.dependencytrack.model.License();
        license.setId(1234);
        license.setName("CustomName");
        license.setCustomLicense(true);
        qm.createCustomLicense(license, false);
        c.setResolvedLicense(license);
        c.setDirectDependencies("[]");
        Component component = qm.createComponent(c, false);
        final long componentId = component.getId();
        useJdbiHandle(handle -> handle.createUpdate("""
            INSERT INTO "COMPONENTLICENSES" (
                "COMPONENT_ID",
                "LICENSE_ID",
                "LICENSE",
                "LICENSE_URL",
                "ORDINALITY",
                "ACKNOWLEDGEMENT"
            )
            VALUES
                (:componentId, :licenseId, NULL, :customLicenseUrl, 2, 'DECLARED'),
                (:componentId, NULL, :firstLicense, :firstLicenseUrl, 1, 'DECLARED'),
                (:componentId, NULL, :thirdLicense, NULL, 3, 'DECLARED')
            """)
                .bind("componentId", c.getId())
                .bind("licenseId", license.getId())
                .bind("customLicenseUrl", "https://example.com/custom")
                .bind("firstLicense", "First license")
                .bind("firstLicenseUrl", "https://example.com/first")
                .bind("thirdLicense", "Third license")
                .execute());
        qm.persist(project);
        Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);

        final String jsonResponse = getPlainTextBody(response);
        assertThatBom(jsonResponse).isValid().hasUniqueBomRefs();
        assertThatJson(jsonResponse)
                .withMatcher("component", equalTo(component.getUuid().toString()))
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .isEqualTo(json("""
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "serialNumber": "${json-unit.ignore}",
                            "version": 1,
                            "metadata": {
                                "timestamp": "${json-unit.any-string}",
                                "tools": {
                                    "components": [
                                        {
                                            "type": "application",
                                            "supplier": {
                                              "name": "OWASP"
                                            },
                                            "name": "Dependency-Track",
                                            "version": "${json-unit.any-string}"
                                        }
                                    ]
                                },
                                "component": {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:projectUuid}",
                                    "name": "Acme Example",
                                    "version": "1.0"
                                }
                            },
                            "components": [
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:component}",
                                    "name": "sample-component",
                                    "version": "1.0",
                                    "licenses": [
                                          {
                                            "license": {
                                              "name": "First license",
                                              "url": "https://example.com/first"
                                            }
                                          },
                                          {
                                            "license": {
                                              "name": "CustomName",
                                              "url": "https://example.com/custom"
                                            }
                                          },
                                          {
                                            "license": {
                                              "name": "Third license"
                                            }
                                          }
                                        ]
                                }
                            ],
                            "dependencies": [
                                {
                                    "ref": "${json-unit.matches:projectUuid}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:component}",
                                    "dependsOn": []
                                }
                            ]
                        }
                        """));
    }

    @Test
    void exportProjectAsCycloneDxInventoryWithVulnerabilitiesTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO, Permissions.VIEW_VULNERABILITY);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        qm.createProject(project, null, false);

        var componentWithoutVuln = new Component();
        componentWithoutVuln.setProject(project);
        componentWithoutVuln.setName("acme-lib-a");
        componentWithoutVuln.setVersion("1.0.0");
        componentWithoutVuln.setDirectDependencies("[]");
        qm.createComponent(componentWithoutVuln, false);

        var componentWithVuln = new Component();
        componentWithVuln.setProject(project);
        componentWithVuln.setName("acme-lib-b");
        componentWithVuln.setVersion("1.0.0");
        componentWithVuln.setDirectDependencies("[]");
        componentWithVuln = qm.createComponent(componentWithVuln, false);
        qm.addVulnerability(vulnerability, componentWithVuln, "internal");

        var componentWithVulnAndAnalysis = new Component();
        componentWithVulnAndAnalysis.setProject(project);
        componentWithVulnAndAnalysis.setName("acme-lib-c");
        componentWithVulnAndAnalysis.setVersion("1.0.0");
        componentWithVulnAndAnalysis.setDirectDependencies("[]");
        qm.createComponent(componentWithVulnAndAnalysis, false);
        qm.addVulnerability(vulnerability, componentWithVulnAndAnalysis, "internal");
        final var command = new MakeAnalysisCommand(componentWithVulnAndAnalysis.getId(), vulnerability.getId())
                .withState(AnalysisState.RESOLVED)
                .withResponse(AnalysisResponse.UPDATE)
                .withSuppress(true);
        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class).makeAnalysis(command));

        // Make componentWithoutVuln (acme-lib-a) depend on componentWithVuln (acme-lib-b)
        componentWithoutVuln.setDirectDependencies("""
                [
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithVuln.getUuid()));

        // Make project depend on componentWithoutVuln (acme-lib-a)
        // and componentWithVulnAndAnalysis (acme-lib-c)
        project.setDirectDependencies(
                """
                [
                    {"uuid": "%s"},
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithoutVuln.getUuid(), componentWithVulnAndAnalysis.getUuid()));
        qm.persist(project);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "withVulnerabilities")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatBom(jsonResponse).isValid().hasUniqueBomRefs();
        assertThatJson(jsonResponse)
                .withOptions(Option.IGNORING_ARRAY_ORDER)
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .withMatcher(
                        "componentWithoutVulnUuid",
                        equalTo(componentWithoutVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnUuid",
                        equalTo(componentWithVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnAndAnalysisUuid",
                        equalTo(componentWithVulnAndAnalysis.getUuid().toString()))
                .isEqualTo(json("""
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "serialNumber": "${json-unit.ignore}",
                            "version": 1,
                            "metadata": {
                                "timestamp": "${json-unit.any-string}",
                                "component": {
                                    "type": "application",
                                    "bom-ref": "${json-unit.matches:projectUuid}",
                                    "name": "acme-app",
                                    "version": "SNAPSHOT"
                                },
                                "tools": {
                                    "components": [
                                        {
                                            "type": "application",
                                            "supplier": {
                                              "name": "OWASP"
                                            },
                                            "name": "Dependency-Track",
                                            "version": "${json-unit.any-string}"
                                        }
                                    ]
                                }
                            },
                            "components": [
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithoutVulnUuid}",
                                    "name": "acme-lib-a",
                                    "version": "1.0.0"
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "name": "acme-lib-b",
                                    "version": "1.0.0"
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "name": "acme-lib-c",
                                    "version": "1.0.0"
                                }
                            ],
                            "dependencies": [
                                {
                                    "ref": "${json-unit.matches:projectUuid}",
                                    "dependsOn": [
                                        "${json-unit.matches:componentWithoutVulnUuid}",
                                        "${json-unit.matches:componentWithVulnAndAnalysisUuid}"
                                    ]
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithoutVulnUuid}",
                                    "dependsOn": [
                                        "${json-unit.matches:componentWithVulnUuid}"
                                    ]
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "dependsOn": []
                                }
                            ],
                            "vulnerabilities": [
                                {
                                    "id": "INT-001",
                                    "source": {
                                        "name": "INTERNAL"
                                    },
                                    "ratings": [
                                        {
                                            "source": {
                                                "name": "INTERNAL"
                                            },
                                            "severity": "high",
                                            "method": "other"
                                        }
                                    ],
                                    "affects": [
                                        {
                                            "ref": "${json-unit.matches:componentWithVulnUuid}"
                                        },
                                        {
                                            "ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}"
                                        }
                                    ]
                                }
                            ]
                        }
                        """));

        // Ensure the dependency graph did not get deleted during export.
        // https://github.com/DependencyTrack/dependency-track/issues/2494
        qm.getPersistenceManager()
                .refreshAll(project, componentWithoutVuln, componentWithVuln, componentWithVulnAndAnalysis);
        assertThat(project.getDirectDependencies()).isNotNull();
        assertThat(componentWithoutVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVulnAndAnalysis.getDirectDependencies()).isNotNull();
    }

    @Test
    void exportProjectAsCycloneDxInventoryWithVulnerabilitiesWithInsufficientPermissionsTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        qm.createProject(project, null, false);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "withVulnerabilities")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void exportProjectAsCycloneDxVdrTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO, Permissions.VIEW_VULNERABILITY);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        qm.createProject(project, null, false);

        var componentWithoutVuln = new Component();
        componentWithoutVuln.setProject(project);
        componentWithoutVuln.setName("acme-lib-a");
        componentWithoutVuln.setVersion("1.0.0");
        componentWithoutVuln.setDirectDependencies("[]");
        qm.createComponent(componentWithoutVuln, false);

        var componentWithVuln = new Component();
        componentWithVuln.setProject(project);
        componentWithVuln.setName("acme-lib-b");
        componentWithVuln.setVersion("1.0.0");
        componentWithVuln.setDirectDependencies("[]");
        qm.createComponent(componentWithVuln, false);
        qm.addVulnerability(vulnerability, componentWithVuln, "internal");

        var componentWithVulnAndAnalysis = new Component();
        componentWithVulnAndAnalysis.setProject(project);
        componentWithVulnAndAnalysis.setName("acme-lib-c");
        componentWithVulnAndAnalysis.setVersion("1.0.0");
        componentWithVulnAndAnalysis.setDirectDependencies("[]");
        qm.createComponent(componentWithVulnAndAnalysis, false);
        qm.addVulnerability(vulnerability, componentWithVulnAndAnalysis, "internal");
        final var command = new MakeAnalysisCommand(componentWithVulnAndAnalysis.getId(), vulnerability.getId())
                .withState(AnalysisState.RESOLVED)
                .withResponse(AnalysisResponse.UPDATE)
                .withSuppress(true);
        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class).makeAnalysis(command));

        // Make componentWithoutVuln (acme-lib-a) depend on componentWithVuln (acme-lib-b)
        componentWithoutVuln.setDirectDependencies("""
                [
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithVuln.getUuid()));

        // Make project depend on componentWithoutVuln (acme-lib-a)
        // and componentWithVulnAndAnalysis (acme-lib-c)
        project.setDirectDependencies(
                """
                [
                    {"uuid": "%s"},
                    {"uuid": "%s"}
                ]
                """.formatted(componentWithoutVuln.getUuid(), componentWithVulnAndAnalysis.getUuid()));
        qm.persist(project);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "vdr")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        final String jsonResponse = getPlainTextBody(response);
        assertThatBom(jsonResponse).isValid().hasUniqueBomRefs();
        assertThatJson(jsonResponse)
                .withOptions(Option.IGNORING_ARRAY_ORDER)
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .withMatcher(
                        "componentWithoutVulnUuid",
                        equalTo(componentWithoutVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnUuid",
                        equalTo(componentWithVuln.getUuid().toString()))
                .withMatcher(
                        "componentWithVulnAndAnalysisUuid",
                        equalTo(componentWithVulnAndAnalysis.getUuid().toString()))
                .isEqualTo(json("""
                        {
                            "bomFormat": "CycloneDX",
                            "specVersion": "1.5",
                            "serialNumber": "${json-unit.ignore}",
                            "version": 1,
                            "metadata": {
                                "timestamp": "${json-unit.any-string}",
                                "component": {
                                    "type": "application",
                                    "bom-ref": "${json-unit.matches:projectUuid}",
                                    "name": "acme-app",
                                    "version": "SNAPSHOT"
                                },
                                "tools": {
                                    "components": [
                                        {
                                            "type": "application",
                                            "supplier": {
                                              "name": "OWASP"
                                            },
                                            "name": "Dependency-Track",
                                            "version": "${json-unit.any-string}"
                                        }
                                    ]
                                }
                            },
                            "components": [
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "name": "acme-lib-b",
                                    "version": "1.0.0"
                                },
                                {
                                    "type": "library",
                                    "bom-ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "name": "acme-lib-c",
                                    "version": "1.0.0"
                                }
                            ],
                            "dependencies": [
                                {
                                    "ref": "${json-unit.matches:projectUuid}",
                                    "dependsOn": [
                                        "${json-unit.matches:componentWithVulnAndAnalysisUuid}"
                                    ]
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnUuid}",
                                    "dependsOn": []
                                },
                                {
                                    "ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}",
                                    "dependsOn": []
                                }
                            ],
                            "vulnerabilities": [
                                {
                                    "id": "INT-001",
                                    "source": {
                                        "name": "INTERNAL"
                                    },
                                    "ratings": [
                                        {
                                            "source": {
                                                "name": "INTERNAL"
                                            },
                                            "severity": "high",
                                            "method": "other"
                                        }
                                    ],
                                    "affects": [
                                        {
                                            "ref": "${json-unit.matches:componentWithVulnUuid}"
                                        }
                                    ]
                                },
                                {
                                    "id": "INT-001",
                                    "source": {
                                        "name": "INTERNAL"
                                    },
                                    "ratings": [
                                        {
                                            "source": {
                                                "name": "INTERNAL"
                                            },
                                            "severity": "high",
                                            "method": "other"
                                        }
                                    ],
                                    "affects": [
                                        {
                                            "ref": "${json-unit.matches:componentWithVulnAndAnalysisUuid}"
                                        }
                                    ],
                                    "analysis": {
                                        "state": "resolved",
                                        "response": [
                                            "update"
                                        ]
                                    }
                                }
                            ]
                        }
                        """));

        // Ensure the dependency graph did not get deleted during export.
        // https://github.com/DependencyTrack/dependency-track/issues/2494
        qm.getPersistenceManager()
                .refreshAll(project, componentWithoutVuln, componentWithVuln, componentWithVulnAndAnalysis);
        assertThat(project.getDirectDependencies()).isNotNull();
        assertThat(componentWithoutVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVuln.getDirectDependencies()).isNotNull();
        assertThat(componentWithVulnAndAnalysis.getDirectDependencies()).isNotNull();
    }

    @Test
    void shouldExcludeComponentsWithOnlyInactiveFindingsFromVdr() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO, Permissions.VIEW_VULNERABILITY);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        qm.createProject(project, null, false);

        var componentWithActiveFinding = new Component();
        componentWithActiveFinding.setProject(project);
        componentWithActiveFinding.setName("acme-lib-active");
        componentWithActiveFinding.setVersion("1.0.0");
        componentWithActiveFinding.setDirectDependencies("[]");
        qm.createComponent(componentWithActiveFinding, false);
        qm.addVulnerability(vulnerability, componentWithActiveFinding, "internal");

        var componentWithInactiveFinding = new Component();
        componentWithInactiveFinding.setProject(project);
        componentWithInactiveFinding.setName("acme-lib-inactive");
        componentWithInactiveFinding.setVersion("1.0.0");
        componentWithInactiveFinding.setDirectDependencies("[]");
        qm.createComponent(componentWithInactiveFinding, false);
        qm.addVulnerability(vulnerability, componentWithInactiveFinding, "internal");

        final long inactiveComponentId = componentWithInactiveFinding.getId();
        final long inactiveVulnerabilityId = vulnerability.getId();
        useJdbiHandle(handle -> handle.createUpdate(/* language=SQL */ """
                        UPDATE "FINDINGATTRIBUTION"
                           SET "DELETED_AT" = NOW()
                         WHERE "COMPONENT_ID" = :componentId
                           AND "VULNERABILITY_ID" = :vulnerabilityId
                        """)
                .bind("componentId", inactiveComponentId)
                .bind("vulnerabilityId", inactiveVulnerabilityId)
                .execute());

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "vdr")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

        assertThatJson(getPlainTextBody(response))
                .inPath("$.components[*].name")
                .isArray()
                .containsExactly("acme-lib-active");
    }

    @Test
    void exportProjectAsCycloneDxVdrWithInsufficientPermissionsTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        var project = new Project();
        project.setName("acme-app");
        project.setClassifier(Classifier.APPLICATION);
        qm.createProject(project, null, false);

        final Response response = jersey.target(V1_BOM + "/cyclonedx/project/" + project.getUuid())
                .queryParam("variant", "vdr")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.2", "1.3", "1.4", "1.5", "1.6", ""})
    void exportComponentAsCycloneDx(String version) {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, null, null, null, null, null, false);
        Component c = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        Component component = qm.createComponent(c, false);
        Response response = jersey.target(V1_BOM + "/cyclonedx/component/" + component.getUuid())
                .queryParam("version", version)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        Assertions.assertTrue(body.startsWith("{"));

        String expectedCdxVersionSpec = version.isEmpty() ? "1.5" : version;
        assertThatJson(body).withMatcher("specVersion", equalTo(expectedCdxVersionSpec));
    }

    @ParameterizedTest
    @ValueSource(strings = {"99", "-15", "1.9", " 0.9", "invalidString"})
    void exportComponentAsCycloneDxInvalidVersion(String version) {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Project project = qm.createProject("Acme Example", null, null, null, null, null, null, false);
        Component c = new Component();
        c.setProject(project);
        c.setName("sample-component");
        c.setVersion("1.0");
        Component component = qm.createComponent(c, false);

        Response response = jersey.target(V1_BOM + "/cyclonedx/component/" + component.getUuid())
                .queryParam("version", version)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(400, response.getStatus(), 0);
        String body = getPlainTextBody(response);
        Assertions.assertEquals("Invalid BOM version specified.", body);
    }

    @Test
    void exportComponentAsCycloneDxInvalid() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Response response = jersey.target(V1_BOM + "/cyclonedx/component/" + UUID.randomUUID())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(404, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        Assertions.assertEquals("The component could not be found.", body);
    }

    @Test
    void exportComponentAsCycloneDxAclTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        final Supplier<Response> responseSupplier =
                () -> jersey.target(V1_BOM + "/cyclonedx/component/" + component.getUuid())
                        .queryParam("variant", "inventory")
                        .request()
                        .header(X_API_KEY, apiKey)
                        .get(Response.class);

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
    }

    @Test
    void uploadBomTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        assertThatJson(json.toString())
                .withMatcher("projectUuid", equalTo(project.getUuid().toString()))
                .isEqualTo(/* language=JSON */ """
                        {
                          "token": "${json-unit.any-string}",
                          "projectUuid": "${json-unit.matches:projectUuid}"
                        }
                        """);
    }

    @ParameterizedTest
    @CsvSource({", false", "false, false", "true, true", "invalid, false"})
    void uploadBomSetsOriginalRetentionFlag(String configuredValue, boolean expectedRetention) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        if (configuredValue != null) {
            createConfigProperty(BOM_ORIGINAL_RETENTION_ENABLED, configuredValue);
        }

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final var request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(200);

        @SuppressWarnings("unchecked")
        final ArgumentCaptor<CreateWorkflowRunRequest<?>> captor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK).createRun(captor.capture());

        final CreateWorkflowRunRequest<?> workflowRequest = captor.getValue();
        final var workflowArg = (ImportBomArg) workflowRequest.argument();

        assertThat(workflowArg.getRetainBomFile()).isEqualTo(expectedRetention);
        assertThat(workflowRequest.concurrencyKey()).isEqualTo("import-bom:" + project.getUuid());
        assertThat(workflowRequest.labels())
                .containsEntry(WF_LABEL_PROJECT_UUID, project.getUuid().toString())
                .containsEntry(WF_LABEL_BOM_UPLOAD_TOKEN, workflowArg.getBomUploadToken());
    }

    @ParameterizedTest
    @CsvSource({
        "/unit/bom-1.xml, application/vnd.cyclonedx+xml",
        "/unit/cyclonedx/valid-bom-1.5.json, application/vnd.cyclonedx+json"
    })
    void uploadBomSetsCycloneDxMediaType(String resourcePath, String expectedMediaType) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray(resourcePath));
        final var request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(200);

        @SuppressWarnings("unchecked")
        final ArgumentCaptor<CreateWorkflowRunRequest<?>> captor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK).createRun(captor.capture());

        final var workflowArg = (ImportBomArg) captor.getValue().argument();

        assertThat(workflowArg.getBomFileMetadata().getMediaType()).isEqualTo(expectedMediaType);
    }

    @Test
    void uploadBomCleansUpFileWhenWorkflowStartFailsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        createConfigProperty(BOM_ORIGINAL_RETENTION_ENABLED, "true");

        doThrow(new IllegalStateException("Workflow start failed"))
                .when(DEX_ENGINE_MOCK)
                .createRun(any());

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final var request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(500);

        @SuppressWarnings("unchecked")
        final ArgumentCaptor<CreateWorkflowRunRequest<?>> captor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK).createRun(captor.capture());

        final var workflowArg = (ImportBomArg) captor.getValue().argument();

        assertThatExceptionOfType(NoSuchFileException.class)
                .isThrownBy(() -> fileStorage.get(workflowArg.getBomFileMetadata()));
    }

    @Test
    void uploadNonCycloneDxBomTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        String bomString = Base64.getEncoder().encodeToString("""
                SPDXVersion: SPDX-2.2
                DataLicense: CC0-1.0
                """.getBytes());
        BomSubmitRequest request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(400, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response)).isEqualTo("""
                {
                  "status":400,
                  "title": "The uploaded BOM is invalid",
                  "detail": "BOM is neither valid JSON nor XML"
                }
                """);
    }

    @Test
    void uploadInvalidCycloneDxBomTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        String bomString = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "components": [
                    {
                      "version": "1.2.3"
                    }
                  ]
                }
                """.getBytes());
        BomSubmitRequest request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(400, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response))
                .withOptions(Option.IGNORING_ARRAY_ORDER)
                .isEqualTo("""
                        {
                          "status": 400,
                          "title": "The uploaded BOM is invalid",
                          "detail": "Schema validation failed",
                          "errors": [
                            "required property 'version' not found",
                            "/components/0: required property 'type' not found",
                            "/components/0: required property 'name' not found"
                          ]
                        }
                        """);
    }

    @Test
    void uploadInvalidFormatBomTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        File file = new File(IOUtils.resourceToURL("/unit/bom-invalid.json").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(400, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response)).isEqualTo("""
                {
                  "status": 400,
                  "title": "The uploaded BOM is invalid",
                  "detail": "BOM is neither valid JSON nor XML"
                }
                """);
    }

    @Test
    void uploadBomInvalidProjectTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(UUID.randomUUID().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(404, response.getStatus(), 0);
        Assertions.assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        Assertions.assertEquals("The project could not be found.", body);
    }

    @Test
    void uploadBomAutoCreateTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(null, "Acme Example", "1.0", null, true, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        Assertions.assertTrue(UuidUtil.isValidUUID(json.getString("token")));
        Project project = qm.getProject("Acme Example", "1.0");
        Assertions.assertNotNull(project);
    }

    @Test
    void uploadBomUnauthorizedTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(null, "Acme Example", "1.0", null, true, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(401, response.getStatus(), 0);
        String body = getPlainTextBody(response);
        Assertions.assertEquals("The principal does not have permission to create project.", body);
    }

    @ParameterizedTest
    @MethodSource("uploadBomIsLatestTestParameters")
    void uploadBomIsLatestTest(Boolean isLatestProjectVersion, Boolean isLatest, boolean expectedIsLatest)
            throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        var project = new Project();
        project.setName("uploadBomIsLatest");
        project.setVersion("1.0.0");
        project.setIsLatest(true);
        qm.persist(project);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{");
        jsonBuilder.append("\"projectName\": \"uploadBomIsLatest\",");
        jsonBuilder.append("\"projectVersion\": \"1.0.1\",");
        jsonBuilder.append("\"autoCreate\": true,");
        jsonBuilder.append("\"bom\": \"").append(bomString).append("\"");
        if (isLatestProjectVersion != null) {
            jsonBuilder.append(",\"isLatestProjectVersion\": ").append(isLatestProjectVersion);
        }
        if (isLatest != null) {
            jsonBuilder.append(",\"isLatest\": ").append(isLatest);
        }
        jsonBuilder.append("}");
        String jsonRequest = jsonBuilder.toString();

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(jsonRequest, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        project = qm.getProject("uploadBomIsLatest", "1.0.1");
        Assertions.assertNotNull(project);
        Assertions.assertEquals(expectedIsLatest, project.isLatest());
    }

    private static Object[] uploadBomIsLatestTestParameters() {
        return new Object[] {
            new Object[] {true, null, true},
            new Object[] {true, true, true},
            new Object[] {true, false, false},
            new Object[] {false, null, false},
            new Object[] {false, true, true},
            new Object[] {false, false, false},
            new Object[] {null, null, false},
            new Object[] {null, true, true},
            new Object[] {null, false, false},
        };
    }

    @Test
    void uploadBomAutoCreateIsLatestPreviousLatestInaccessibleTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var previousLatest = new Project();
        previousLatest.setName("acme-app");
        previousLatest.setVersion("1.0.0");
        previousLatest.setIsLatest(true);
        qm.persist(previousLatest);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isLatest": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the previous latest project version is forbidden"
                }
                """);

        qm.getPersistenceManager().refresh(previousLatest);
        assertThat(previousLatest.isLatest()).isTrue();
        assertThat(qm.getProject("acme-app", "2.0.0")).isNull();
    }

    @Test
    void uploadBomAutoCreateTestWithParentTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        // Upload parent project
        BomSubmitRequest request = new BomSubmitRequest(null, "Acme Parent", "1.0", null, true, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Project parent = qm.getProject("Acme Parent", "1.0");
        Assertions.assertNotNull(parent);
        String parentUUID = parent.getUuid().toString();

        // Upload first child, search parent by UUID
        request = new BomSubmitRequest(
                null, "Acme Example", "1.0", null, true, parentUUID, null, null, false, true, null, bomString);
        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        Assertions.assertTrue(UuidUtil.isValidUUID(json.getString("token")));
        Project child = qm.getProject("Acme Example", "1.0");
        Assertions.assertNotNull(child);
        Assertions.assertNotNull(child.getParent());
        Assertions.assertEquals(parentUUID, child.getParent().getUuid().toString());

        // Upload second child, search parent by name+ver
        request = new BomSubmitRequest(
                null, "Acme Example", "2.0", null, true, null, "Acme Parent", "1.0", false, true, null, bomString);
        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        Assertions.assertTrue(UuidUtil.isValidUUID(json.getString("token")));
        child = qm.getProject("Acme Example", "2.0");
        Assertions.assertNotNull(child);
        Assertions.assertNotNull(child.getParent());
        Assertions.assertEquals(parentUUID, child.getParent().getUuid().toString());

        // Upload third child, specify parent's UUID, name, ver. Name and ver are ignored when UUID is specified.
        request = new BomSubmitRequest(
                null,
                "Acme Example",
                "3.0",
                null,
                true,
                parentUUID,
                "Non-existent parent",
                "1.0",
                false,
                true,
                null,
                bomString);
        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        Assertions.assertTrue(UuidUtil.isValidUUID(json.getString("token")));
        child = qm.getProject("Acme Example", "3.0");
        Assertions.assertNotNull(child);
        Assertions.assertNotNull(child.getParent());
        Assertions.assertEquals(parentUUID, child.getParent().getUuid().toString());
    }

    @Test
    void uploadBomInvalidParentTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request = new BomSubmitRequest(
                null,
                "Acme Example",
                "1.0",
                null,
                true,
                UUID.randomUUID().toString(),
                null,
                null,
                false,
                true,
                null,
                bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(404, response.getStatus(), 0);
        String body = getPlainTextBody(response);
        Assertions.assertEquals("The parent project could not be found.", body);

        request = new BomSubmitRequest(
                null,
                "Acme Example",
                "2.0",
                null,
                true,
                null,
                "Non-existent parent",
                null,
                false,
                true,
                null,
                bomString);
        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(404, response.getStatus(), 0);
        body = getPlainTextBody(response);
        Assertions.assertEquals("The parent project could not be found.", body);
    }

    @SuppressWarnings("unused")
    private static Object[] uploadBomSchemaValidationTestParameters() throws Exception {
        final PathMatcher pathMatcherJson = FileSystems.getDefault().getPathMatcher("glob:**/valid-bom-*.json");
        final PathMatcher pathMatcherXml = FileSystems.getDefault().getPathMatcher("glob:**/valid-bom-*.xml");
        final var bomFilePaths = new ArrayList<Path>();

        Files.walkFileTree(Paths.get("./src/test/resources"), new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(final Path file, final BasicFileAttributes attrs) throws IOException {
                if (pathMatcherJson.matches(file) || pathMatcherXml.matches(file)) {
                    bomFilePaths.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });

        return bomFilePaths.stream().sorted().toArray();
    }

    @ParameterizedTest
    @MethodSource("uploadBomSchemaValidationTestParameters")
    void uploadBomSchemaValidationTest(final Path filePath) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        File file = filePath.toFile();
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        BomSubmitRequest request =
                new BomSubmitRequest(project.getUuid().toString(), null, null, null, false, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void uploadBomInvalidJsonTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "foo",
                      "name": "acme-library",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response)).isEqualTo("""
                {
                  "status": 400,
                  "title": "The uploaded BOM is invalid",
                  "detail": "Schema validation failed",
                  "errors": [
                    "/components/0/type: does not have a value in the enumeration [\\"application\\", \\"framework\\", \\"library\\", \\"container\\", \\"operating-system\\", \\"device\\", \\"firmware\\", \\"file\\"]"
                  ]
                }
                """);

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_VALIDATION_FAILED);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_ERROR);
            assertThat(notification.getTitle()).isEqualTo("Bill of Materials Validation Failed");
            assertThat(notification.getContent()).isEqualTo("An error occurred while validating a BOM");
            assertThat(notification.getSubject().is(BomValidationFailedSubject.class))
                    .isTrue();

            final var subject = notification.getSubject().unpack(BomValidationFailedSubject.class);
            assertThat(subject.getBom().getFormat()).isEmpty();
            assertThat(subject.getBom().getSpecVersion()).isEmpty();
            assertThat(subject.getBom().getContent()).isEqualTo("(Omitted)");
            assertThat(subject.getErrorsList()).containsOnly("""
                    /components/0/type: does not have a value in the enumeration \
                    ["application", "framework", "library", "container", "operating-system", \
                    "device", "firmware", "file"]""");
        });
    }

    @Test
    void uploadBomInvalidXmlTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final String encodedBom = Base64.getEncoder().encodeToString("""
                <?xml version="1.0"?>
                <bom serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="1" xmlns="http://cyclonedx.org/schema/bom/1.2">
                    <components>
                        <component type="foo">
                            <name>acme-library</name>
                            <version>1.0.0</version>
                        </component>
                    </components>
                </bom>
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response)).isEqualTo("""
                {
                  "status": 400,
                  "title": "The uploaded BOM is invalid",
                  "detail": "Schema validation failed",
                  "errors": [
                    "cvc-enumeration-valid: Value 'foo' is not facet-valid with respect to enumeration '[application, framework, library, container, operating-system, device, firmware, file]'. It must be a value from the enumeration.",
                    "cvc-attribute.3: The value 'foo' of attribute 'type' on element 'component' is not valid with respect to its type, 'classification'."
                  ]
                }
                """);

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_VALIDATION_FAILED);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_ERROR);
            assertThat(notification.getTitle()).isEqualTo("Bill of Materials Validation Failed");
            assertThat(notification.getContent()).isEqualTo("An error occurred while validating a BOM");
            assertThat(notification.getSubject().is(BomValidationFailedSubject.class))
                    .isTrue();

            final var subject = notification.getSubject().unpack(BomValidationFailedSubject.class);
            assertThat(subject.getBom().getFormat()).isEmpty();
            assertThat(subject.getBom().getSpecVersion()).isEmpty();
            assertThat(subject.getBom().getContent()).isEqualTo("(Omitted)");
            assertThat(subject.getErrorsList())
                    .containsExactlyInAnyOrder(
                            "cvc-enumeration-valid: Value 'foo' is not facet-valid with respect to enumeration '[application, framework, library, container, operating-system, device, firmware, file]'. It must be a value from the enumeration.",
                            "cvc-attribute.3: The value 'foo' of attribute 'type' on element 'component' is not valid with respect to its type, 'classification'.");
        });
    }

    @Test
    void uploadBomTooLargeViaPutTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final String bom = "a".repeat(StreamReadConstraints.DEFAULT_MAX_STRING_LEN + 1);

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(bom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
        assertThatJson(getPlainTextBody(response)).isEqualTo("""
                {
                  "status": 400,
                  "title": "The provided JSON payload could not be mapped",
                  "detail": "The BOM is too large to be transmitted safely via Base64 encoded JSON value. Please use the \\"POST /api/v1/bom\\" endpoint with Content-Type \\"multipart/form-data\\" instead. Original cause: String value length (20000001) exceeds the maximum allowed (20000000, from `StreamReadConstraints.getMaxStringLength()`) (through reference chain: org.dependencytrack.resources.v1.vo.BomSubmitRequest[\\"bom\\"])"
                }
                """);
    }

    @Test
    void uploadBomAutoCreateWithTagsMultipartTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "Acme Example")
                .field("projectVersion", "1.0")
                .field("projectTags", "tag1,tag2")
                .field("autoCreate", "true");

        // NB: The GrizzlyConnectorProvider doesn't work with MultiPart requests.
        // https://github.com/eclipse-ee4j/jersey/issues/5094
        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "token": "${json-unit.any-string}",
                  "projectUuid": "${json-unit.any-string}"
                }
                """);

        final Project project = qm.getProject("Acme Example", "1.0");
        assertThat(project).isNotNull();
        assertThat(project.getTags()).extracting(Tag::getName).containsExactlyInAnyOrder("tag1", "tag2");
    }

    @Test
    void uploadBomAutoCreateWithTagsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        File file = new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI());
        String bomString = Base64.getEncoder().encodeToString(FileUtils.readFileToByteArray(file));
        List<Tag> tags = Stream.of("tag1", "tag2")
                .map(name -> {
                    Tag tag = new Tag();
                    tag.setName(name);
                    return tag;
                })
                .collect(Collectors.toList());
        BomSubmitRequest request =
                new BomSubmitRequest(null, "Acme Example", "1.0", tags, true, false, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        Assertions.assertTrue(UuidUtil.isValidUUID(json.getString("token")));
        Project project = qm.getProject("Acme Example", "1.0");
        Assertions.assertNotNull(project);
        assertThat(project.getTags()).extracting(Tag::getName).containsExactlyInAnyOrder("tag1", "tag2");
    }

    @Test
    void validateCycloneDxBomWithMultipleNamespacesTest() throws Exception {
        byte[] bom = resourceToByteArray("/unit/bom-issue4008.xml");
        assertThatNoException()
                .isThrownBy(() -> CycloneDxValidator.getInstance().validate(bom));
    }

    @Test
    void uploadBomWithValidationModeDisabledTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        createConfigProperty(BOM_VALIDATION_MODE, BomValidationMode.DISABLED.name());

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "foo",
                      "name": "acme-library",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void uploadBomWithValidationModeEnabledForTagsTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        createConfigProperty(BOM_VALIDATION_MODE, BomValidationMode.ENABLED_FOR_TAGS.name());
        createConfigProperty(BOM_VALIDATION_TAGS_INCLUSIVE, "[\"foo\"]");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "foo",
                      "name": "acme-library",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(400);

        qm.bind(project, Collections.emptyList());

        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void uploadBomWithValidationModeDisabledForTagsTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        createConfigProperty(BOM_VALIDATION_MODE, BomValidationMode.DISABLED_FOR_TAGS.name());
        createConfigProperty(BOM_VALIDATION_TAGS_EXCLUSIVE, "[\"foo\"]");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "foo",
                      "name": "acme-library",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.bind(project, Collections.emptyList());

        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(400);
    }

    @Test
    void uploadBomWithValidationTagsInvalidTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        createConfigProperty(BOM_VALIDATION_MODE, BomValidationMode.ENABLED_FOR_TAGS.name());
        createConfigProperty(BOM_VALIDATION_TAGS_INCLUSIVE, "invalid");

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "foo",
                      "name": "acme-library",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());

        // With validation mode ENABLED_FOR_TAGS, and invalid tags,
        // should fall back to NOT validating.
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.bind(project, Collections.emptyList());

        // Removal of the project tag should not make a difference.
        response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity("""
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom), MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void uploadBomAutoCreateLatestWithAclTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var accessLatestProject = new Project();
        accessLatestProject.setName("acme-app-a");
        accessLatestProject.setVersion("1.0.0");
        accessLatestProject.setIsLatest(true);
        accessLatestProject.setAccessTeams(Set.of(team));
        qm.persist(accessLatestProject);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        BomSubmitRequest request =
                new BomSubmitRequest(null, accessLatestProject.getName(), "1.0.1", null, true, true, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
    }

    @Test
    void uploadBomAutoCreateLatestWithAclNoAccessTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var noAccessLatestProject = new Project();
        noAccessLatestProject.setName("acme-app-a");
        noAccessLatestProject.setVersion("1.0.0");
        noAccessLatestProject.setIsLatest(true);
        qm.persist(noAccessLatestProject);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        BomSubmitRequest request =
                new BomSubmitRequest(null, noAccessLatestProject.getName(), "1.0.1", null, true, true, true, bomString);
        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(request, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(403, response.getStatus(), 0);
    }

    @Test
    void shouldAutoAssignApiKeyTeamWhenAutoCreatingProjectWithAclEnabled() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        assertThat(qm.getProject("acme-app", "1.0.0"))
                .satisfies(project -> assertThat(project.getAccessTeams())
                        .extracting(Team::getName)
                        .containsOnly(team.getName()));
    }

    @Test
    void shouldAssignAccessTeamsByNameWhenAutoCreatingProject() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{"name": "%s"}],
                          "bom": "%s"
                        }
                        """.formatted(team.getName(), bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        assertThat(qm.getProject("acme-app", "1.0.0"))
                .satisfies(project -> assertThat(project.getAccessTeams())
                        .extracting(Team::getName)
                        .containsOnly(team.getName()));
    }

    @Test
    void shouldAssignAccessTeamsByUuidWhenAutoCreatingProject() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{"uuid": "%s"}],
                          "bom": "%s"
                        }
                        """.formatted(team.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        assertThat(qm.getProject("acme-app", "1.0.0"))
                .satisfies(project -> assertThat(project.getAccessTeams())
                        .extracting(Team::getName)
                        .containsOnly(team.getName()));
    }

    @Test
    void shouldAssignAccessTeamsNotMemberOfWhenAutoCreatingProjectWithAccessManagementPermission() throws Exception {
        initializeWithPermissions(
                Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD, Permissions.ACCESS_MANAGEMENT);
        enablePortfolioAccessControl();

        final Team otherTeam = qm.createTeam("other-team");

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{"uuid": "%s"}],
                          "bom": "%s"
                        }
                        """.formatted(otherTeam.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        // The API key's own team is still auto-assigned in addition to the requested team.
        assertThat(qm.getProject("acme-app", "1.0.0"))
                .satisfies(project -> assertThat(project.getAccessTeams())
                        .extracting(Team::getName)
                        .containsExactlyInAnyOrder("other-team", team.getName()));
    }

    @Test
    void shouldReturnBadRequestWhenAutoCreatingProjectWithAccessTeamNotMemberOf() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Team otherTeam = qm.createTeam("other-team");

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{"uuid": "%s"}],
                          "bom": "%s"
                        }
                        """.formatted(otherTeam.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(response)).isEqualTo("""
                The team with UUID %s can not be assigned because it does not exist, \
                or is not accessible to the authenticated principal.""".formatted(otherTeam.getUuid()));

        assertThat(qm.getProject("acme-app", "1.0.0")).isNull();
    }

    @Test
    void shouldReturnBadRequestWhenAutoCreatingProjectWithAccessTeamWithoutIdentifier() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{}],
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(response)).startsWith("accessTeams must either specify a UUID or a name");

        assertThat(qm.getProject("acme-app", "1.0.0")).isNull();
    }

    @Test
    void shouldIgnoreAccessTeamsWhenUploadingToExistingProject() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final var existing = new Project();
        existing.setName("acme-app");
        existing.setVersion("1.0.0");
        qm.persist(existing);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "accessTeams": [{"name": "%s"}],
                          "bom": "%s"
                        }
                        """.formatted(team.getName(), bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().refresh(existing);
        assertThat(existing.getAccessTeams()).isEmpty();
    }

    @Test
    void shouldAssignAccessTeamsWhenAutoCreatingProjectViaMultipart() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "acme-app")
                .field("projectVersion", "1.0.0")
                .field("autoCreate", "true")
                .field("accessTeams", /* language=JSON */ """
                        [{"name": "%s"}]
                        """.formatted(team.getName()));

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(200);

        assertThat(qm.getProject("acme-app", "1.0.0"))
                .satisfies(project -> assertThat(project.getAccessTeams())
                        .extracting(Team::getName)
                        .containsOnly(team.getName()));
    }

    @Test
    void shouldReturnBadRequestWhenAutoCreatingProjectViaMultipartWithInvalidAccessTeams() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "acme-app")
                .field("projectVersion", "1.0.0")
                .field("autoCreate", "true")
                .field("accessTeams", "not-json");

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(response))
                .isEqualTo("accessTeams must be a JSON array of teams, each specifying either a UUID or a name.");

        assertThat(qm.getProject("acme-app", "1.0.0")).isNull();
    }

    @Test
    void shouldReturnForbiddenWhenAutoCreateButProjectExistsInaccessible() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var existing = new Project();
        existing.setName("acme-app");
        existing.setVersion("1.0.0");
        qm.persist(existing);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(403);

        final Project found = qm.getProject("acme-app", "1.0.0");
        assertThat(found).isNotNull();
        assertThat(found.getUuid()).isEqualTo(existing.getUuid());
    }

    @Test
    void shouldReturnForbiddenWhenMultipartAutoCreateButProjectExistsInaccessible() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var existing = new Project();
        existing.setName("Acme Example");
        existing.setVersion("1.0");
        qm.persist(existing);

        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "Acme Example")
                .field("projectVersion", "1.0")
                .field("autoCreate", "true");

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(403);

        final Project found = qm.getProject("Acme Example", "1.0");
        assertThat(found).isNotNull();
        assertThat(found.getUuid()).isEqualTo(existing.getUuid());
    }

    @Test
    void shouldMatchExistingProjectWhenNameAndVersionContainSurroundingWhitespace() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final var existing = new Project();
        existing.setName("acme-app");
        existing.setVersion("1.0.0");
        qm.persist(existing);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "  acme-app  ",
                          "projectVersion": "  1.0.0  ",
                          "autoCreate": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        final Project found = qm.getProject("acme-app", "1.0.0");
        assertThat(found).isNotNull();
        assertThat(found.getUuid()).isEqualTo(existing.getUuid());
    }

    @Test
    void shouldReturnForbiddenWhenParentProjectByNameIsInaccessible() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var parent = new Project();
        parent.setName("Acme Parent");
        parent.setVersion("1.0");
        qm.persist(parent);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "Acme Example",
                          "projectVersion": "1.0",
                          "parentName": "Acme Parent",
                          "parentVersion": "1.0",
                          "autoCreate": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the specified parent project is forbidden"
                }
                """);

        assertThat(qm.getProject("Acme Example", "1.0")).isNull();
    }

    @Test
    void shouldReturnForbiddenWhenMultipartParentProjectByNameIsInaccessible() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var parent = new Project();
        parent.setName("Acme Parent");
        parent.setVersion("1.0");
        qm.persist(parent);

        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "Acme Example")
                .field("projectVersion", "1.0")
                .field("parentName", "Acme Parent")
                .field("parentVersion", "1.0")
                .field("autoCreate", "true");

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the specified parent project is forbidden"
                }
                """);

        assertThat(qm.getProject("Acme Example", "1.0")).isNull();
    }

    @Test
    void shouldRejectBomUploadForCollectionProject() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        final var project = new Project();
        project.setName("acme-app");
        project.setCollectionLogic(ProjectCollectionLogic.AGGREGATE_DIRECT_CHILDREN);
        qm.createProject(project, List.of(), false);

        final String bomString = Base64.getEncoder()
                .encodeToString(FileUtils.readFileToByteArray(
                        new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI())));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "bom": "%s"
                        }
                        """.formatted(project.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(response)).isEqualTo("BOM cannot be uploaded to a collection project.");
    }

    @Test
    void shouldRejectBomUploadMultipartForCollectionProject() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        final var project = new Project();
        project.setName("acme-app");
        project.setCollectionLogic(ProjectCollectionLogic.AGGREGATE_DIRECT_CHILDREN);
        qm.createProject(project, List.of(), false);

        final var multiPart = new FormDataMultiPart()
                .field("project", project.getUuid().toString())
                .field(
                        "bom",
                        new File(IOUtils.resourceToURL("/unit/bom-1.xml").toURI()),
                        MediaType.APPLICATION_OCTET_STREAM_TYPE);
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(response)).isEqualTo("BOM cannot be uploaded to a collection project.");
    }

    @Test
    void uploadBomUpdateTagsOfExistingProjectWithoutTagsTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PORTFOLIO_MANAGEMENT);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "projectTags": [
                            {
                              "name": "foo"
                            },
                            {
                              "name": "bar"
                            }
                          ],
                          "bom": "%s"
                        }
                        """.formatted(encodedBom)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(project.getTags())
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo("foo"),
                        tag -> assertThat(tag.getName()).isEqualTo("bar"));
    }

    @Test
    void uploadBomUpdateTagsOfExistingProjectWithTagsTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PORTFOLIO_MANAGEMENT);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo"), qm.createTag("bar")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "projectTags": [
                            {
                              "name": "foo"
                            },
                            {
                              "name": "baz"
                            }
                          ],
                          "bom": "%s"
                        }
                        """.formatted(encodedBom)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(project.getTags())
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo("foo"),
                        tag -> assertThat(tag.getName()).isEqualTo("baz"));
    }

    @Test
    void uploadBomNoUpdateTagsOfExistingProjectWithTagsTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PORTFOLIO_MANAGEMENT);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo"), qm.createTag("bar")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "bom": "%s"
                        }
                        """.formatted(encodedBom)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(project.getTags())
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo("foo"),
                        tag -> assertThat(tag.getName()).isEqualTo("bar"));
    }

    @Test
    void uploadBomNoUpdateTagsOfExistingProjectWithTagsWithoutPortfolioManagementPermissionTest() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        qm.bind(project, List.of(qm.createTag("foo"), qm.createTag("bar")));

        final String encodedBom = Base64.getEncoder().encodeToString("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1
                }
                """.getBytes());

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "projectTags": [
                            {
                              "name": "baz"
                            }
                          ],
                          "bom": "%s"
                        }
                        """.formatted(encodedBom)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(project.getTags())
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo("foo"),
                        tag -> assertThat(tag.getName()).isEqualTo("bar"));
    }

    @Test
    void shouldReportTokenBeingProcessedWhenDexRunExistsByLabel() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var runMetadata = new WorkflowRunMetadata(
                UUID.randomUUID(),
                null,
                "import-bom",
                1,
                null,
                "default",
                WorkflowRunStatus.RUNNING,
                null,
                0,
                null,
                null,
                java.time.Instant.now(),
                java.time.Instant.now(),
                null,
                null);
        doReturn(new Page<>(List.of(runMetadata))).when(DEX_ENGINE_MOCK).listRuns(any(ListWorkflowRunsRequest.class));

        final Response response = jersey.target(V1_BOM + "/token/2ff20ad6-587c-4db6-8788-cca7a9b0dc1b")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "processing": true,
                  "status": "RUNNING"
                }
                """);
    }

    @Test
    void shouldReportTokenBeingProcessedWhenDexRunExistsById() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var runId = UUID.fromString("6214c0c2-660c-4615-8b3a-174a64e4abe4");
        final var runMetadata = new WorkflowRunMetadata(
                runId,
                null,
                "import-bom",
                1,
                null,
                "default",
                WorkflowRunStatus.RUNNING,
                null,
                0,
                null,
                null,
                java.time.Instant.now(),
                java.time.Instant.now(),
                null,
                null);
        doReturn(new Page<>(List.of())).when(DEX_ENGINE_MOCK).listRuns(any(ListWorkflowRunsRequest.class));
        doReturn(runMetadata).when(DEX_ENGINE_MOCK).getRunMetadataById(runId);

        final Response response = jersey.target(V1_BOM + "/token/" + runId)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "processing": true,
                  "status": "RUNNING"
                }
                """);
    }

    @Test
    void shouldReportTokenBeingProcessedWhenChildWorkflowRunCompletesBeforeParent() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final var parentRunId = UUID.randomUUID();
        final var parentRunMetadata = new WorkflowRunMetadata(
                parentRunId,
                null,
                "analyze-project",
                1,
                null,
                "default",
                WorkflowRunStatus.RUNNING,
                null,
                0,
                null,
                null,
                java.time.Instant.now(),
                java.time.Instant.now(),
                null,
                null);
        final var childRunMetadata = new WorkflowRunMetadata(
                UUID.randomUUID(),
                parentRunId,
                "vuln-analysis",
                1,
                null,
                "default",
                WorkflowRunStatus.COMPLETED,
                null,
                0,
                null,
                null,
                java.time.Instant.now(),
                java.time.Instant.now(),
                null,
                java.time.Instant.now());

        doReturn(new Page<>(List.of(parentRunMetadata)))
                .when(DEX_ENGINE_MOCK)
                .listRuns(argThat(req -> req != null && req.onlyRootRuns()));
        doReturn(new Page<>(List.of(childRunMetadata)))
                .when(DEX_ENGINE_MOCK)
                .listRuns(argThat(req -> req != null && !req.onlyRootRuns()));

        final Response response = jersey.target(V1_BOM + "/token/2ff20ad6-587c-4db6-8788-cca7a9b0dc1b")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "processing": true,
                  "status": "RUNNING"
                }
                """);
    }

    @Test
    void shouldReportTokenNotBeingProcessed() {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        doReturn(new Page<>(List.of())).when(DEX_ENGINE_MOCK).listRuns(any(ListWorkflowRunsRequest.class));
        doReturn(null).when(DEX_ENGINE_MOCK).getRunMetadataById(any());

        final Response response = jersey.target(V1_BOM + "/token/089dcdbe-31cf-489a-a8f3-0743ea7f3cc5")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "processing": false
                }
                """);
    }

    @Test
    void uploadBomIsActiveNullTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        var project = new Project();
        project.setName("uploadBomIsActive");
        project.setVersion("1.0.0");
        project.setActive(false);
        project.setInactiveSince(new Date());
        qm.persist(project);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{");
        jsonBuilder.append("\"projectName\": \"uploadBomIsActive\",");
        jsonBuilder.append("\"projectVersion\": \"1.0.0\",");
        jsonBuilder.append("\"bom\": \"").append(bomString).append("\"");
        jsonBuilder.append("}");
        String jsonRequest = jsonBuilder.toString();

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(jsonRequest, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        qm.getPersistenceManager().evictAll();
        project = qm.getProject("uploadBomIsActive", "1.0.0");
        Assertions.assertNotNull(project);
        Assertions.assertFalse(project.isActive());
        Assertions.assertNotNull(project.getInactiveSince());
    }

    @Test
    void uploadBomIsActiveToFalseWithAutoCreateTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        var project = new Project();
        project.setName("uploadBomIsActive");
        project.setVersion("1.0.0");
        project.setActive(true);
        qm.persist(project);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{");
        jsonBuilder.append("\"projectName\": \"uploadBomIsActive\",");
        jsonBuilder.append("\"projectVersion\": \"1.0.1\",");
        jsonBuilder.append("\"autoCreate\": true,");
        jsonBuilder.append("\"isActive\": false,");
        jsonBuilder.append("\"bom\": \"").append(bomString).append("\"");
        jsonBuilder.append("}");
        String jsonRequest = jsonBuilder.toString();

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(jsonRequest, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        project = qm.getProject("uploadBomIsActive", "1.0.1");
        Assertions.assertNotNull(project);
        Assertions.assertFalse(project.isActive());
        Assertions.assertNotNull(project.getInactiveSince());
    }

    @Test
    void uploadBomIsActiveToFalseTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        var project = new Project();
        project.setName("uploadBomIsActive");
        project.setVersion("1.0.0");
        project.setActive(true);
        qm.persist(project);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{");
        jsonBuilder.append("\"projectName\": \"uploadBomIsActive\",");
        jsonBuilder.append("\"projectVersion\": \"1.0.0\",");
        jsonBuilder.append("\"isActive\": false,");
        jsonBuilder.append("\"bom\": \"").append(bomString).append("\"");
        jsonBuilder.append("}");
        String jsonRequest = jsonBuilder.toString();

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(jsonRequest, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        qm.getPersistenceManager().evictAll();
        project = qm.getProject("uploadBomIsActive", "1.0.0");
        Assertions.assertNotNull(project);
        Assertions.assertFalse(project.isActive());
        Assertions.assertNotNull(project.getInactiveSince());
    }

    @Test
    void uploadBomIsActiveToTrueTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        var project = new Project();
        project.setName("uploadBomIsActive");
        project.setVersion("1.0.0");
        project.setActive(false);
        project.setInactiveSince(new Date());
        qm.persist(project);

        String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{");
        jsonBuilder.append("\"projectName\": \"uploadBomIsActive\",");
        jsonBuilder.append("\"projectVersion\": \"1.0.0\",");
        jsonBuilder.append("\"isActive\": true,");
        jsonBuilder.append("\"bom\": \"").append(bomString).append("\"");
        jsonBuilder.append("}");
        String jsonRequest = jsonBuilder.toString();

        Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(jsonRequest, MediaType.APPLICATION_JSON));
        Assertions.assertEquals(200, response.getStatus(), 0);
        JsonObject json = parseJsonObject(response);
        Assertions.assertNotNull(json);
        Assertions.assertNotNull(json.getString("token"));
        qm.getPersistenceManager().evictAll();
        project = qm.getProject("uploadBomIsActive", "1.0.0");
        Assertions.assertNotNull(project);
        Assertions.assertTrue(project.isActive());
        Assertions.assertNull(project.getInactiveSince());
    }

    @Test
    void uploadBomIsActiveToFalseMultipartTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "Acme Example")
                .field("projectVersion", "1.0")
                .field("autoCreate", "true")
                .field("isActive", "false");

        // NB: The GrizzlyConnectorProvider doesn't work with MultiPart requests.
        // https://github.com/eclipse-ee4j/jersey/issues/5094
        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "token": "${json-unit.any-string}",
                  "projectUuid": "${json-unit.any-string}"
                }
                """);

        final Project project = qm.getProject("Acme Example", "1.0");
        assertThat(project).isNotNull();
        assertThat(project.isActive()).isFalse();
        assertThat(project.getInactiveSince()).isNotNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"gzip", "zstd"})
    void uploadBomAcceptsCompressedBomTest(String encoding) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        final var project = new Project();
        project.setName("acme-app");
        qm.createProject(project, List.of(), false);

        final var bomBytes = resourceToByteArray("/unit/bom-1.xml");
        var encodedBomStream = new ByteArrayOutputStream();
        final var encoder =
                switch (encoding) {
                    case "gzip" -> new GZIPOutputStream(encodedBomStream);
                    case "zstd" -> new ZstdOutputStream(encodedBomStream);
                    default -> null;
                };

        assertThat(encoder).isNotNull();

        encoder.write(bomBytes);
        encoder.close();

        final var encodedBomBytes = encodedBomStream.toByteArray();

        final var multiPart = new FormDataMultiPart()
                .field("project", project.getUuid().toString())
                .field("bom", encodedBomBytes, new MediaType("application", encoding))
                .field("isActive", "true");

        // NB: The GrizzlyConnectorProvider doesn't work with MultiPart requests.
        // https://github.com/eclipse-ee4j/jersey/issues/5094
        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "token": "${json-unit.any-string}",
                  "projectUuid": "${json-unit.any-string}"
                }
                """);
        @SuppressWarnings("unchecked")
        final ArgumentCaptor<CreateWorkflowRunRequest<?>> captor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK).createRun(captor.capture());

        final var workflowArg = (ImportBomArg) captor.getValue().argument();

        assertThat(workflowArg.getBomFileMetadata().getMediaType())
                .isEqualTo(CycloneDxMediaType.APPLICATION_CYCLONEDX_XML);
    }

    @ParameterizedTest
    @CsvSource({"-1, 413", "0, 200"})
    void uploadBomEnforcesMaxSizeAfterDecompressionTest(int maxSizeOffset, int expectedStatus) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        final var project = new Project();
        project.setName("acme-app");
        qm.createProject(project, List.of(), false);

        final byte[] bomBytes = resourceToByteArray("/unit/bom-1.xml");
        final var encodedBomStream = new ByteArrayOutputStream();
        try (final var encoder = new ZstdOutputStream(encodedBomStream)) {
            encoder.write(bomBytes);
        }

        MemoryConfigSource.setProperty(
                ConfigKeys.BOM_UPLOAD_MAX_SIZE_BYTES, String.valueOf(bomBytes.length + maxSizeOffset));

        final var multiPart = new FormDataMultiPart()
                .field("project", project.getUuid().toString())
                .field("bom", encodedBomStream.toByteArray(), new MediaType("application", "zstd"));

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response;
        try {
            response = client.target(jersey.target(V1_BOM).getUri())
                    .request()
                    .header(X_API_KEY, apiKey)
                    .post(Entity.entity(multiPart, multiPart.getMediaType()));
        } finally {
            MemoryConfigSource.removeProperty(ConfigKeys.BOM_UPLOAD_MAX_SIZE_BYTES);
        }

        assertThat(response.getStatus()).isEqualTo(expectedStatus);
        if (expectedStatus == 413) {
            assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
            assertThatJson(getPlainTextBody(response))
                    .isEqualTo(/* language=JSON */ """
                    {
                      "status": 413,
                      "title": "The uploaded document is too large",
                      "detail": "The uploaded document exceeds the maximum size of %d bytes"
                    }
                    """.formatted(bomBytes.length - 1));
        }
    }

    @ParameterizedTest
    @MethodSource("uploadBomIsActiveExclusivelyDisabledParameters")
    void uploadBomIsActiveExclusivelyDisabledPreservesOtherVersionsTest(Boolean isActiveExclusively) throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project existingActive = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, true, false);
        final Project unrelated = qm.createProject("other-app", null, "1.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final String extraField =
                isActiveExclusively != null ? "\"isActiveExclusively\": %s,".formatted(isActiveExclusively) : "";

        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          %s
                          "bom": "%s"
                        }
                        """.formatted(extraField, bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project created = qm.getProject("acme-app", "2.0.0");
        final Project refreshedExisting = qm.getObjectByUuid(Project.class, existingActive.getUuid());
        final Project refreshedUnrelated = qm.getObjectByUuid(Project.class, unrelated.getUuid());

        assertThat(created).isNotNull();
        assertThat(created.isActive()).isTrue();
        assertThat(refreshedExisting.isActive()).isTrue();
        assertThat(refreshedUnrelated.isActive()).isTrue();
    }

    private static Stream<Boolean> uploadBomIsActiveExclusivelyDisabledParameters() {
        return Stream.of(null, false);
    }

    @Test
    void uploadBomIsActiveExclusivelyDeactivatesAllOtherVersionsRegardlessOfIsLatestTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Date earlierInactiveDate =
                Date.from(Instant.now().minus(5, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS));
        final Project v1Latest = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, true, false);
        final Project v2Active = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);
        final Project v0Inactive =
                qm.createProject("acme-app", null, "0.9.0", null, null, null, earlierInactiveDate, false, false);
        final Project unrelated = qm.createProject("other-app", null, "1.0.0", null, null, null, null, true, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "3.0.0",
                          "autoCreate": true,
                          "isLatest": false,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project v3 = qm.getProject("acme-app", "3.0.0");
        final Project refreshedV1 = qm.getObjectByUuid(Project.class, v1Latest.getUuid());
        final Project refreshedV2 = qm.getObjectByUuid(Project.class, v2Active.getUuid());
        final Project refreshedV0 = qm.getObjectByUuid(Project.class, v0Inactive.getUuid());
        final Project refreshedUnrelated = qm.getObjectByUuid(Project.class, unrelated.getUuid());

        assertThat(v3).isNotNull();
        assertThat(v3.isActive()).isTrue();
        assertThat(v3.isLatest()).isFalse();

        assertThat(refreshedV1.isActive()).isFalse();
        assertThat(refreshedV1.getInactiveSince()).isNotNull();
        assertThat(refreshedV1.isLatest()).isTrue();

        assertThat(refreshedV2.isActive()).isFalse();
        assertThat(refreshedV2.getInactiveSince()).isNotNull();

        assertThat(refreshedV0.isActive()).isFalse();
        assertThat(refreshedV0.getInactiveSince()).isEqualTo(earlierInactiveDate);

        assertThat(refreshedUnrelated.isActive()).isTrue();
        assertThat(refreshedUnrelated.isLatest()).isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithIsLatestTrueTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Latest = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, true, false);
        final Project v2Active = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "3.0.0",
                          "autoCreate": true,
                          "isLatest": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project v3 = qm.getProject("acme-app", "3.0.0");
        final Project refreshedV1 = qm.getObjectByUuid(Project.class, v1Latest.getUuid());
        final Project refreshedV2 = qm.getObjectByUuid(Project.class, v2Active.getUuid());

        assertThat(v3).isNotNull();
        assertThat(v3.isActive()).isTrue();
        assertThat(v3.isLatest()).isTrue();
        assertThat(refreshedV1.isActive()).isFalse();
        assertThat(refreshedV1.isLatest()).isFalse();
        assertThat(refreshedV2.isActive()).isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithNoExistingVersionsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "brand-new-app",
                          "projectVersion": "1.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project created = qm.getProject("brand-new-app", "1.0.0");
        assertThat(created).isNotNull();
        assertThat(created.isActive()).isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyReactivatesExistingProjectByUuidAndIsIdempotentOnRepeatTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project v1Inactive =
                qm.createProject("acme-app", null, "1.0.0", null, null, null, new Date(), false, false);
        final Project v2Active = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);
        final Project unrelated = qm.createProject("other-app", null, "1.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final String payload = /* language=JSON */ """
                {
                  "project": "%s",
                  "isActiveExclusively": true,
                  "bom": "%s"
                }
                """.formatted(v1Inactive.getUuid(), bomString);

        final Response firstResponse =
                jersey.target(V1_BOM).request().header(X_API_KEY, apiKey).put(Entity.json(payload));
        assertThat(firstResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project v1AfterFirst = qm.getObjectByUuid(Project.class, v1Inactive.getUuid());
        final Project v2AfterFirst = qm.getObjectByUuid(Project.class, v2Active.getUuid());
        assertThat(v1AfterFirst.isActive()).isTrue();
        assertThat(v2AfterFirst.isActive()).isFalse();
        final Date v2DeactivatedAt = v2AfterFirst.getInactiveSince();
        assertThat(v2DeactivatedAt).isNotNull();

        // Repeated upload should be idempotent and preserve v2's original inactiveSince timestamp.
        final Response secondResponse =
                jersey.target(V1_BOM).request().header(X_API_KEY, apiKey).put(Entity.json(payload));
        assertThat(secondResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project v1AfterSecond = qm.getObjectByUuid(Project.class, v1Inactive.getUuid());
        final Project v2AfterSecond = qm.getObjectByUuid(Project.class, v2Active.getUuid());
        final Project unrelatedAfter = qm.getObjectByUuid(Project.class, unrelated.getUuid());
        assertThat(v1AfterSecond.isActive()).isTrue();
        assertThat(v2AfterSecond.isActive()).isFalse();
        assertThat(v2AfterSecond.getInactiveSince()).isEqualTo(v2DeactivatedAt);
        assertThat(unrelatedAfter.isActive()).isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyReactivatesExistingProjectByNameAndVersionTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project v1Inactive =
                qm.createProject("acme-app", null, "1.0.0", null, null, null, new Date(), false, false);
        final Project v2Active = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "1.0.0",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v1Inactive.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2Active.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyMultipartTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, true, false);
        final Project unrelated = qm.createProject("other-app", null, "1.0.0", null, null, null, null, false, false);

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        // Auto-create v2.0.0 with isActiveExclusively=true via multipart POST.
        final var createMultiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "acme-app")
                .field("projectVersion", "2.0.0")
                .field("autoCreate", "true")
                .field("isActiveExclusively", "true");

        final Response createResponse = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(createMultiPart, createMultiPart.getMediaType()));
        assertThat(createResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        final Project v2 = qm.getProject("acme-app", "2.0.0");
        assertThat(v2).isNotNull();
        assertThat(v2.isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, unrelated.getUuid()).isActive())
                .isTrue();

        // Reactivate v1.0.0 by project UUID via multipart POST with isActiveExclusively=true.
        final var uuidMultiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("project", v1Active.getUuid().toString())
                .field("isActiveExclusively", "true");

        final Response uuidResponse = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(uuidMultiPart, uuidMultiPart.getMediaType()));
        assertThat(uuidResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2.getUuid()).isActive()).isFalse();
        assertThat(qm.getObjectByUuid(Project.class, unrelated.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveFalseWithIsActiveExclusivelyTrueRejectedTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));

        // PUT /v1/bom
        final Response putResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isActive": false,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(putResponse.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(putResponse))
                .isEqualTo("isActive cannot be false when isActiveExclusively is true.");

        // POST /v1/bom
        final var multiPart = new FormDataMultiPart()
                .field(
                        "bom",
                        resourceToString("/unit/bom-1.xml", StandardCharsets.UTF_8),
                        MediaType.APPLICATION_XML_TYPE)
                .field("projectName", "acme-app")
                .field("projectVersion", "2.0.0")
                .field("autoCreate", "true")
                .field("isActive", "false")
                .field("isActiveExclusively", "true");
        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));
        final Response postResponse = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(postResponse.getStatus()).isEqualTo(400);
        assertThat(getPlainTextBody(postResponse))
                .isEqualTo("isActive cannot be false when isActiveExclusively is true.");

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0")).isNull();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithAclAccessibleSiblingsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var accessibleActive = new Project();
        accessibleActive.setName("acme-app");
        accessibleActive.setVersion("1.0.0");
        accessibleActive.setAccessTeams(Set.of(team));
        qm.persist(accessibleActive);

        // An already-inactive sibling that is NOT accessible should not block exclusive activation.
        final var inaccessibleInactive = new Project();
        inaccessibleInactive.setName("acme-app");
        inaccessibleInactive.setVersion("0.9.0");
        inaccessibleInactive.setInactiveSince(new Date());
        qm.persist(inaccessibleInactive);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0").isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, accessibleActive.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, inaccessibleInactive.getUuid())
                        .isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithAclInaccessibleActiveSiblingRollsBackTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);
        enablePortfolioAccessControl();

        final var accessibleLatest = new Project();
        accessibleLatest.setName("acme-app");
        accessibleLatest.setVersion("1.0.0");
        accessibleLatest.setIsLatest(true);
        accessibleLatest.setAccessTeams(Set.of(team));
        qm.persist(accessibleLatest);

        final var inaccessibleActive = new Project();
        inaccessibleActive.setName("acme-app");
        inaccessibleActive.setVersion("1.5.0");
        qm.persist(inaccessibleActive);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isLatest": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to other active versions of this project is forbidden"
                }
                """);

        // Entire transaction must have rolled back: v2.0.0 not created, v1.0.0 still latest & active, v1.5.0 still
        // active.
        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0")).isNull();
        final Project refreshedAccessible = qm.getObjectByUuid(Project.class, accessibleLatest.getUuid());
        final Project refreshedInaccessible = qm.getObjectByUuid(Project.class, inaccessibleActive.getUuid());
        assertThat(refreshedAccessible.isActive()).isTrue();
        assertThat(refreshedAccessible.isLatest()).isTrue();
        assertThat(refreshedInaccessible.isActive()).isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithAclBypassPermissionTest() throws Exception {
        initializeWithPermissions(
                Permissions.BOM_UPLOAD,
                Permissions.PROJECT_CREATION_UPLOAD,
                Permissions.PORTFOLIO_ACCESS_CONTROL_BYPASS);
        enablePortfolioAccessControl();

        final var otherTeamActive = new Project();
        otherTeamActive.setName("acme-app");
        otherTeamActive.setVersion("1.0.0");
        qm.persist(otherTeamActive);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0").isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, otherTeamActive.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyFailsWithConflictWhenActiveSiblingHasActiveChildTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        qm.createProject("child-app", null, "1.0.0", null, v1Active, null, null, false, false);
        final Project v2Active = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "3.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(409);
        assertThat(getPlainTextBody(response))
                .isEqualTo(
                        "Other active versions of this project cannot be deactivated because active children are present.");

        // Transaction must have rolled back completely.
        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "3.0.0")).isNull();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2Active.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelySucceedsWhenSiblingHasOnlyInactiveChildTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        qm.createProject("child-app", null, "1.0.0", null, v1Active, null, new Date(), false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0").isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyFailsWithConflictWhenAutoCreatedUnderActiveSiblingParentTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "parentUUID": "%s",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(v1Active.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(409);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0")).isNull();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelySucceedsWhenParentAndChildAreBothDeactivatedSiblingsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v2ChildActive =
                qm.createProject("acme-app", null, "2.0.0", null, v1Active, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "3.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "3.0.0").isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, v2ChildActive.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyInvalidPutBomDoesNotDeactivateSiblingsTest() throws Exception {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v2Inactive =
                qm.createProject("acme-app", null, "2.0.0", null, null, null, new Date(), false, false);

        final String invalidBom =
                Base64.getEncoder().encodeToString(/* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "components": [
                    {
                      "type": "invalid",
                      "name": "foo"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8));

        // 1. Existing target project: rejected with 400, BOM_VALIDATION_FAILED emitted, sibling remains active.
        final Response existingResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(v2Inactive.getUuid(), invalidBom)));
        assertThat(existingResponse.getStatus()).isEqualTo(400);
        assertThat(existingResponse.getHeaderString("Content-Type")).isEqualTo("application/problem+json");

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_VALIDATION_FAILED);
        });

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2Inactive.getUuid()).isActive())
                .isFalse();

        // 2. autoCreate target project: rejected with 400, project not created, sibling remains active.
        final Response autoCreateResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "3.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(invalidBom)));
        assertThat(autoCreateResponse.getStatus()).isEqualTo(400);
        assertThat(autoCreateResponse.getHeaderString("Content-Type")).isEqualTo("application/problem+json");

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "3.0.0")).isNull();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyInvalidPostBomDoesNotDeactivateSiblingsTest() throws Exception {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v2Inactive =
                qm.createProject("acme-app", null, "2.0.0", null, null, null, new Date(), false, false);

        final byte[] invalidBomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.2",
                  "components": [
                    {
                      "type": "invalid",
                      "name": "foo"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var multiPart = new FormDataMultiPart()
                .field("project", v2Inactive.getUuid().toString())
                .field("isActiveExclusively", "true")
                .field("bom", invalidBomBytes, MediaType.APPLICATION_JSON_TYPE);

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));
        final Response response = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_VALIDATION_FAILED);
        });

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2Inactive.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyOversizedPostBomDoesNotDeactivateSiblingsTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v2Inactive =
                qm.createProject("acme-app", null, "2.0.0", null, null, null, new Date(), false, false);

        final byte[] bomBytes = resourceToByteArray("/unit/bom-1.xml");
        final var encodedBomStream = new ByteArrayOutputStream();
        try (final var encoder = new ZstdOutputStream(encodedBomStream)) {
            encoder.write(bomBytes);
        }

        MemoryConfigSource.setProperty(ConfigKeys.BOM_UPLOAD_MAX_SIZE_BYTES, String.valueOf(bomBytes.length - 1));

        final var multiPart = new FormDataMultiPart()
                .field("project", v2Inactive.getUuid().toString())
                .field("isActiveExclusively", "true")
                .field("bom", encodedBomStream.toByteArray(), new MediaType("application", "zstd"));

        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));

        final Response response;
        try {
            response = client.target(jersey.target(V1_BOM).getUri())
                    .request()
                    .header(X_API_KEY, apiKey)
                    .post(Entity.entity(multiPart, multiPart.getMediaType()));
        } finally {
            MemoryConfigSource.removeProperty(ConfigKeys.BOM_UPLOAD_MAX_SIZE_BYTES);
        }

        assertThat(response.getStatus()).isEqualTo(413);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v2Inactive.getUuid()).isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyFailsWithConflictWhenParentIsInactiveTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project parentInactive =
                qm.createProject("parent-app", null, "1.0.0", null, null, null, null, false, false);
        final Project childInactive =
                qm.createProject("child-app", null, "2.0.0", null, parentInactive, null, new Date(), false, false);
        parentInactive.setActive(false);
        qm.persist(parentInactive);
        final Project childActiveSibling =
                qm.createProject("child-app", null, "1.0.0", null, null, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(childInactive.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(409);
        assertThat(getPlainTextBody(response))
                .isEqualTo("Project cannot be set to active if an ancestor project is inactive.");

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, parentInactive.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, childInactive.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, childActiveSibling.getUuid())
                        .isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyFailsWithConflictWhenGrandparentIsInactiveTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project grandparent =
                qm.createProject("grandparent-app", null, "1.0.0", null, null, null, null, false, false);
        final Project parent =
                qm.createProject("parent-app", null, "1.0.0", null, grandparent, null, null, false, false);
        final Project grandchildInactive =
                qm.createProject("grandchild-app", null, "2.0.0", null, parent, null, new Date(), false, false);
        final Project grandchildActiveSibling =
                qm.createProject("grandchild-app", null, "1.0.0", null, null, null, null, false, false);

        // Mark only the grandparent inactive (parent remains active) to verify transitive ancestor check (depth > 1).
        useJdbiTransaction(handle ->
                handle.createUpdate("""
                        UPDATE "PROJECT"
                           SET "INACTIVE_SINCE" = NOW()
                         WHERE "ID" = :id
                        """).bind("id", grandparent.getId()).execute());

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response conflictResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(grandchildInactive.getUuid(), bomString)));
        assertThat(conflictResponse.getStatus()).isEqualTo(409);
        assertThat(getPlainTextBody(conflictResponse))
                .isEqualTo("Project cannot be set to active if an ancestor project is inactive.");

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, grandchildInactive.getUuid())
                        .isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, grandchildActiveSibling.getUuid())
                        .isActive())
                .isTrue();

        // Once the grandparent is active again, exclusive activation succeeds.
        useJdbiTransaction(handle ->
                handle.createUpdate("""
                        UPDATE "PROJECT"
                           SET "INACTIVE_SINCE" = NULL
                         WHERE "ID" = :id
                        """).bind("id", grandparent.getId()).execute());

        final Response okResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(grandchildInactive.getUuid(), bomString)));
        assertThat(okResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, grandchildInactive.getUuid())
                        .isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, grandchildActiveSibling.getUuid())
                        .isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithAclByUuidTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);
        enablePortfolioAccessControl();

        final var inaccessibleActive = new Project();
        inaccessibleActive.setName("acme-app");
        inaccessibleActive.setVersion("1.0.0");
        qm.persist(inaccessibleActive);

        final var accessibleInactive = new Project();
        accessibleInactive.setName("acme-app");
        accessibleInactive.setVersion("2.0.0");
        accessibleInactive.setInactiveSince(new Date());
        accessibleInactive.setAccessTeams(Set.of(team));
        qm.persist(accessibleInactive);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response putResponse = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(accessibleInactive.getUuid(), bomString)));
        assertThat(putResponse.getStatus()).isEqualTo(403);

        final var multiPart = new FormDataMultiPart()
                .field("project", accessibleInactive.getUuid().toString())
                .field("isActiveExclusively", "true")
                .field("bom", resourceToByteArray("/unit/bom-1.xml"), MediaType.APPLICATION_XML_TYPE);
        final var client = ClientBuilder.newClient(
                new ClientConfig().register(MultiPartFeature.class).connectorProvider(new HttpUrlConnectorProvider()));
        final Response postResponse = client.target(jersey.target(V1_BOM).getUri())
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(multiPart, multiPart.getMediaType()));
        assertThat(postResponse.getStatus()).isEqualTo(403);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, inaccessibleActive.getUuid())
                        .isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, accessibleInactive.getUuid())
                        .isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyWithAclUserPrincipalTest() throws Exception {
        enablePortfolioAccessControl();

        final ManagedUser testUser = qm.createManagedUser("bom-user", TEST_USER_PASSWORD_HASH);
        testUser.setPermissions(List.of(qm.createPermission(Permissions.BOM_UPLOAD.name(), null)));
        qm.addUserToTeam(testUser, super.team);
        final String sessionToken = new SessionTokenService().createSession(testUser.getId());

        final var inaccessibleActive = new Project();
        inaccessibleActive.setName("acme-app");
        inaccessibleActive.setVersion("1.0.0");
        qm.persist(inaccessibleActive);

        final var accessibleInactive = new Project();
        accessibleInactive.setName("acme-app");
        accessibleInactive.setVersion("2.0.0");
        accessibleInactive.setInactiveSince(new Date());
        accessibleInactive.setAccessTeams(Set.of(super.team));
        qm.persist(accessibleInactive);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Supplier<Response> uploadRequest = () -> jersey.target(V1_BOM)
                .request()
                .header("Authorization", "Bearer " + sessionToken)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(accessibleInactive.getUuid(), bomString)));

        final Response forbiddenResponse = uploadRequest.get();
        assertThat(forbiddenResponse.getStatus()).isEqualTo(403);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, inaccessibleActive.getUuid())
                        .isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, accessibleInactive.getUuid())
                        .isActive())
                .isFalse();

        // Grant the user's team access to the sibling; exclusive activation must now succeed.
        final Project siblingToGrant = qm.getObjectByUuid(Project.class, inaccessibleActive.getUuid());
        siblingToGrant.addAccessTeam(super.team);
        qm.persist(siblingToGrant);

        final Response okResponse = uploadRequest.get();
        assertThat(okResponse.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, accessibleInactive.getUuid())
                        .isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, inaccessibleActive.getUuid())
                        .isActive())
                .isFalse();
    }

    @Test
    void uploadBomIsActiveExclusivelyFailsWithConflictWhenActiveSiblingHasNestedActiveDescendantTest()
            throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD, Permissions.PROJECT_CREATION_UPLOAD);

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v1ChildSameName =
                qm.createProject("acme-app", null, "1.1.0", null, v1Active, null, null, false, false);
        final Project nestedLeafActive =
                qm.createProject("leaf-app", null, "1.0.0", null, v1ChildSameName, null, null, false, false);

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "projectName": "acme-app",
                          "projectVersion": "2.0.0",
                          "autoCreate": true,
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(bomString)));
        assertThat(response.getStatus()).isEqualTo(409);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getProject("acme-app", "2.0.0")).isNull();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v1ChildSameName.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, nestedLeafActive.getUuid()).isActive())
                .isTrue();
    }

    @Test
    void uploadBomIsActiveExclusivelyByUuidAfterRenameUsesCurrentProjectNameTest() throws Exception {
        initializeWithPermissions(Permissions.BOM_UPLOAD);

        final Project oldNameSibling = qm.createProject("app-old", null, "1.0.0", null, null, null, null, false, false);
        final Project target = qm.createProject("app-old", null, "2.0.0", null, null, null, new Date(), false, false);
        final Project newNameSibling = qm.createProject("app-new", null, "1.0.0", null, null, null, null, false, false);

        // Rename target out-of-band before uploading by UUID.
        useJdbiTransaction(
                handle -> handle.createUpdate("""
                        UPDATE "PROJECT"
                           SET "NAME" = 'app-new'
                         WHERE "ID" = :id
                        """).bind("id", target.getId()).execute());

        final String bomString = Base64.getEncoder().encodeToString(resourceToByteArray("/unit/bom-1.xml"));
        final Response response = jersey.target(V1_BOM)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(/* language=JSON */ """
                        {
                          "project": "%s",
                          "isActiveExclusively": true,
                          "bom": "%s"
                        }
                        """.formatted(target.getUuid(), bomString)));
        assertThat(response.getStatus()).isEqualTo(200);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, target.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, newNameSibling.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, oldNameSibling.getUuid()).isActive())
                .isTrue();
    }
}
