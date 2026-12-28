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
package org.dependencytrack.tasks;

import alpine.model.IConfigProperty.PropertyType;
import com.google.errorprone.annotations.CompileTimeConstant;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.datasource.DataSourceRegistry;
import org.dependencytrack.dex.api.ActivityContext;
import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentOccurrence;
import org.dependencytrack.model.ComponentProperty;
import org.dependencytrack.model.License;
import org.dependencytrack.model.OrganizationalEntity;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ProjectMetadata;
import org.dependencytrack.model.Scope;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.notification.proto.v1.BomProcessingFailedSubject;
import org.dependencytrack.notification.proto.v1.Notification;
import org.dependencytrack.persistence.DatabaseSeedingInitTask;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.ComponentLicenseDao;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.persistence.jdbi.command.CloneProjectCommand;
import org.dependencytrack.proto.internal.workflow.v1.ImportBomArg;
import org.jdbi.v3.core.Handle;
import org.jdbi.v3.core.Jdbi;
import org.jdbi.v3.core.mapper.reflect.ConstructorMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import javax.jdo.JDOObjectNotFoundException;
import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.apache.commons.io.IOUtils.resourceToURL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.fail;
import static org.assertj.core.api.Assertions.tuple;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatExceptionOfType;
import static org.awaitility.Awaitility.await;
import static org.dependencytrack.model.ConfigPropertyConstants.ACCEPT_ARTIFACT_CYCLONEDX;
import static org.dependencytrack.model.ConfigPropertyConstants.INTERNAL_COMPONENTS_NAMES_REGEX;
import static org.dependencytrack.notification.NotificationTestUtil.createCatchAllNotificationRule;
import static org.dependencytrack.notification.NotificationTestUtil.getNotificationOutbox;
import static org.dependencytrack.notification.NotificationTestUtil.truncateNotificationOutbox;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_BOM_CONSUMED;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_BOM_PROCESSED;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_BOM_PROCESSING_FAILED;
import static org.dependencytrack.notification.proto.v1.Level.LEVEL_ERROR;
import static org.dependencytrack.notification.proto.v1.Scope.SCOPE_PORTFOLIO;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigProperty;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ImportBomActivityTest extends PersistenceCapableTest {

    private final ActivityContext ctxMock = mock(ActivityContext.class);
    private DexEngine dexEngineMock;
    private FileStorage fileStorage;
    private ImportBomActivity activity;

    @BeforeEach
    void beforeEach() {
        dexEngineMock = mock(DexEngine.class);
        fileStorage = new MemoryFileStorage();

        activity = new ImportBomActivity(fileStorage, dexEngineMock, false);

        // Enable processing of CycloneDX BOMs
        createConfigProperty(ACCEPT_ARTIFACT_CYCLONEDX, "true");

        // Required for notifications to be emitted.
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
    }

    private ImportBomArg buildArg(Project project, FileMetadata bomFileMetadata, UUID bomUploadToken) {
        return ImportBomArg.newBuilder()
                .setProjectUuid(project.getUuid().toString())
                .setProjectName(project.getName())
                .setProjectVersion(project.getVersion() != null ? project.getVersion() : "")
                .setBomUploadToken(bomUploadToken.toString())
                .setBomFileMetadata(bomFileMetadata)
                .build();
    }

    private ImportBomArg buildRetainedArg(Project project, FileMetadata bomFileMetadata) {
        return buildArg(project, bomFileMetadata, UUID.randomUUID()).toBuilder()
                .setRetainBomFile(true)
                .build();
    }

    private static List<byte[]> getOriginalFileMetadataOfBoms(Project project) {
        return withJdbiHandle(handle -> handle.createQuery("""
                        SELECT bom."ORIGINAL_FILE_METADATA"
                          FROM "BOM" AS bom
                         INNER JOIN "PROJECT" AS project
                            ON project."ID" = bom."PROJECT_ID"
                         WHERE project."UUID" = :projectUuid
                         ORDER BY bom."ID"
                        """)
                .bind("projectUuid", project.getUuid())
                .mapTo(byte[].class)
                .list());
    }

    @Test
    void informTest() throws Exception {
        // Required for license resolution.
        useJdbiTransaction(DatabaseSeedingInitTask::seedDefaultLicenses);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-1.xml");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));
        qm.getPersistenceManager().refresh(project);
        assertThat(project.getClassifier()).isEqualTo(Classifier.APPLICATION);
        assertThat(project.getCpe()).isEqualTo("cpe:2.3:a:acme:example:1.0.0:*:*:*:*:*:*:*");
        assertThat(project.getPurl()).asString().isEqualTo("pkg:maven/com.acme/example@1.0.0");
        assertThat(project.getSwidTagId()).isEqualTo("swidgen-242eb18a-503e-ca37-393b-cf156ef09691_9.1.1");
        assertThat(project.getLastBomImport()).isNotNull();
        assertThat(project.getLastBomImportFormat()).isEqualTo("CycloneDX 1.5");
        assertThat(project.getExternalReferences()).isNotNull();
        assertThat(project.getExternalReferences()).hasSize(4);
        assertThat(project.getSupplier()).satisfies(supplier -> {
            assertThat(supplier.getName()).isEqualTo("Foo Incorporated");
            assertThat(supplier.getUrls()).containsOnly("https://foo.bar.com");
            assertThat(supplier.getContacts()).satisfiesExactly(contact -> {
                assertThat(contact.getName()).isEqualTo("Foo Jr.");
                assertThat(contact.getEmail()).isEqualTo("foojr@bar.com");
                assertThat(contact.getPhone()).isEqualTo("123-456-7890");
            });
        });
        assertThat(project.getManufacturer()).satisfies(manufacturer -> {
            assertThat(manufacturer.getName()).isEqualTo("Foo Incorporated");
            assertThat(manufacturer.getUrls()).containsOnly("https://foo.bar.com");
            assertThat(manufacturer.getContacts()).satisfiesExactly(contact -> {
                assertThat(contact.getName()).isEqualTo("Foo Sr.");
                assertThat(contact.getEmail()).isEqualTo("foo@bar.com");
                assertThat(contact.getPhone()).isEqualTo("800-123-4567");
            });
        });

        assertThat(project.getMetadata()).isNotNull();
        assertThat(project.getMetadata().getAuthors()).satisfiesExactly(contact -> {
            assertThat(contact.getName()).isEqualTo("Author");
            assertThat(contact.getEmail()).isEqualTo("author@example.com");
            assertThat(contact.getPhone()).isEqualTo("123-456-7890");
        });
        assertThat(project.getMetadata().getSupplier()).satisfies(manufacturer -> {
            assertThat(manufacturer.getName()).isEqualTo("Foo Incorporated");
            assertThat(manufacturer.getUrls()).containsOnly("https://foo.bar.com");
            assertThat(manufacturer.getContacts()).satisfiesExactly(contact -> {
                assertThat(contact.getName()).isEqualTo("Foo Jr.");
                assertThat(contact.getEmail()).isEqualTo("foojr@bar.com");
                assertThat(contact.getPhone()).isEqualTo("123-456-7890");
            });
        });

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        final Component component = components.get(0);
        assertThat(component.getAuthors().get(0).getName())
                .isEqualTo(
                        "Sometimes this field is long because it is composed of a list of authors......................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................");
        assertThat(component.getPublisher()).isEqualTo("Example Incorporated");
        assertThat(component.getSupplier().getName()).isEqualTo("Foo Incorporated");
        assertThat(component.getGroup()).isEqualTo("com.example");
        assertThat(component.getName()).isEqualTo("xmlutil");
        assertThat(component.getVersion()).isEqualTo("1.0.0");
        assertThat(component.getDescription()).isEqualTo("A makebelieve XML utility library");
        assertThat(component.getCpe()).isEqualTo("cpe:/a:example:xmlutil:1.0.0");
        assertThat(component.getPurl().canonicalize())
                .isEqualTo(
                        "pkg:maven/com.example/xmlutil@1.0.0?download_url=https%3A%2F%2Fon-premises.url%2Frepository%2Fnpm%2F%40babel%2Fhelper-split-export-declaration%2Fhelper-split-export-declaration%2Fhelper-split-export-declaration%2Fhelper-split-export-declaration%2Fhelper-split-export-declaration-7.18.6.tgz");
        assertThat(component.getResolvedLicense()).isNotNull();
        assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo("Apache-2.0");
        assertThat(component.getLicense()).isNull();
        assertThat(component.getLicenseUrl()).isEqualTo("https://www.apache.org/licenses/LICENSE-2.0.txt");
        assertThat(component.getLastInheritedRiskScore()).isZero();

        assertThat(component.getProperties())
                .satisfiesExactlyInAnyOrder(
                        property -> {
                            assertThat(property.getGroupName()).isEqualTo("foo");
                            assertThat(property.getPropertyName()).isEqualTo("bar");
                            assertThat(property.getPropertyValue()).isEqualTo("baz");
                            assertThat(property.getPropertyType()).isEqualTo(PropertyType.STRING);
                            assertThat(property.getDescription()).isNull();
                        },
                        property -> {
                            assertThat(property.getGroupName()).isNull();
                            assertThat(property.getPropertyName()).isEqualTo("foo");
                            assertThat(property.getPropertyValue()).isEqualTo("bar");
                            assertThat(property.getPropertyType()).isEqualTo(PropertyType.STRING);
                            assertThat(property.getDescription()).isNull();
                        },
                        property -> {
                            assertThat(property.getGroupName()).isEqualTo("foo");
                            assertThat(property.getPropertyName()).isEqualTo("bar");
                            assertThat(property.getPropertyValue()).isEqualTo("qux");
                            assertThat(property.getPropertyType()).isEqualTo(PropertyType.STRING);
                            assertThat(property.getDescription()).isNull();
                        },
                        property -> {
                            assertThat(property.getGroupName()).isNull();
                            assertThat(property.getPropertyName()).isEqualTo("long");
                            assertThat(property.getPropertyValue()).isEqualTo("a".repeat(1021) + "...");
                            assertThat(property.getPropertyType()).isEqualTo(PropertyType.STRING);
                            assertThat(property.getDescription()).isNull();
                        });

        assertThat(packageMetadataResolutionStatusForPurl(component.getPurl().canonicalize()))
                .isEqualTo("PENDING");
    }

    @Test
    void informWithCycloneDx17BomTest() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile(/* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.7",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.acme/acme-lib@1.0.0",
                      "hashes": [
                        {
                          "alg": "Streebog-256",
                          "content": "3F539A213E97C802CC229D474C6AA32A825A360B2A933A949FD925208D9CE1BB"
                        },
                        {
                          "alg": "Streebog-512",
                          "content": "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
                        }
                      ],
                      "externalReferences": [
                        {
                          "type": "citation",
                          "url": "https://example.com/citation"
                        },
                        {
                          "type": "patent",
                          "url": "https://example.com/patent"
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8));
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getLastBomImport()).isNotNull();
        assertThat(project.getLastBomImportFormat()).isEqualTo("CycloneDX 1.7");

        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getName()).isEqualTo("acme-lib");

            // NB: Hashes are expected to be normalized to lower case.
            assertThat(component.getStreebog_256())
                    .isEqualTo("3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb");
            assertThat(component.getStreebog_512())
                    .isEqualTo(
                            "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a");

            // NB: patent and citation are external reference types introduced in CycloneDX 1.7.
            assertThat(component.getExternalReferences())
                    .satisfiesExactly(
                            externalReference -> assertThat(externalReference.getType())
                                    .isEqualTo(org.cyclonedx.model.ExternalReference.Type.CITATION),
                            externalReference -> assertThat(externalReference.getType())
                                    .isEqualTo(org.cyclonedx.model.ExternalReference.Type.PATENT));
        });
    }

    @Test
    void informWithEmptyBomTest() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-empty.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));
        qm.getPersistenceManager().refresh(project);
        assertThat(project.getClassifier()).isNull();
        assertThat(project.getLastBomImport()).isNotNull();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).isEmpty();
    }

    @Test
    void informWithInvalidBomTest() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var bomFileMetadata = storeBomFile("bom-invalid.json");
        final var bomUploadToken = UUID.randomUUID();

        assertThatExceptionOfType(TerminalApplicationFailureException.class)
                .isThrownBy(() -> activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken)));

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSING_FAILED);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_ERROR);
            assertThat(notification.getTitle()).isNotEmpty();
            assertThat(notification.getContent()).isNotEmpty();
            assertThat(notification.hasSubject()).isTrue();
            assertThat(notification.getSubject().is(BomProcessingFailedSubject.class))
                    .isTrue();
            final var subject = notification.getSubject().unpack(BomProcessingFailedSubject.class);
            assertThat(subject.hasProject()).isTrue();
            assertThat(subject.getProject().getUuid())
                    .isEqualTo(project.getUuid().toString());
            assertThat(subject.getBom().getContent()).isEqualTo("(Omitted)");
            assertThat(subject.getBom().getFormat()).isEqualTo("CycloneDX");
            assertThat(subject.getBom().getSpecVersion()).isEmpty();
        });

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getClassifier()).isNull();
        assertThat(project.getLastBomImport()).isNull();
        assertThat(project.getExternalReferences()).isNull();
        assertThat(project.getExternalReferences()).isNull();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).isEmpty();
    }

    @Test
    void testBomProcessingShouldFailIfProjectDoesNotExists() throws Exception {
        // project should not be persisted for this test condition
        Project project = new Project();
        project.setUuid(UUID.randomUUID());
        project.setName("test-project");
        project.setId(1);
        final var bomFileMetadata = storeBomFile("bom-1.xml");
        final var bomUploadToken = UUID.randomUUID();

        assertThatExceptionOfType(TerminalApplicationFailureException.class)
                .isThrownBy(() -> activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken)));
    }

    @Test
    void informWithBloatedBomTest() throws Exception {
        final var project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-bloated.json");
        final var bomUploadToken = UUID.randomUUID();

        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));

        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED))
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED))
                .noneSatisfy(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSING_FAILED));

        final List<BomRow> boms = getBoms(project);
        assertThat(boms).hasSize(1);
        final BomRow bom = boms.get(0);
        assertThat(bom.bomFormat()).isEqualTo("CycloneDX");
        assertThat(bom.specVersion()).isEqualTo("1.3");
        assertThat(bom.bomVersion()).isEqualTo(1);
        assertThat(bom.serialNumber()).isEqualTo("6d780157-0f8e-4ef1-8e9b-1eb48b2fad6f");

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getGroup()).isNull(); // Not overridden by BOM import
        assertThat(project.getName()).isEqualTo("Acme Example"); // Not overridden by BOM import
        assertThat(project.getVersion()).isEqualTo("1.0"); // Not overridden by BOM import
        assertThat(project.getClassifier()).isEqualTo(Classifier.APPLICATION);
        assertThat(project.getPurl()).isNotNull();
        assertThat(project.getPurl().canonicalize()).isEqualTo("pkg:npm/bloated@1.0.0");
        assertThat(project.getDirectDependencies()).isNotNull();

        // Make sure we ingested all components of the BOM.
        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(9056);

        // Assert some basic properties that should be present on all components.
        for (final Component component : components) {
            assertThat(component.getName()).isNotEmpty();
            assertThat(component.getVersion()).isNotEmpty();
            assertThat(component.getPurl()).isNotNull();
        }

        // Ensure dependency graph has been ingested completely, by asserting on the number leaf nodes of the graph.
        // This number can be verified using this Python script:
        //
        // import json
        // with open("bloated.bom.json", "r") as f:
        //     bom = json.load(f)
        // len(list(filter(lambda x: len(x.get("dependsOn", [])) == 0, bom["dependencies"])))
        final long componentsWithoutDirectDependencies = components.stream()
                .map(Component::getDirectDependencies)
                .filter(Objects::isNull)
                .count();
        assertThat(componentsWithoutDirectDependencies).isEqualTo(6378);
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/2519
    void informIssue2519Test() throws Exception {
        final var project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        // Upload the same BOM again a few times.
        // Ensure processing does not fail, and the number of components ingested doesn't change.
        for (int i = 0; i < 3; i++) {
            final var bomFileMetadata = storeBomFile("bom-issue2519.xml");
            final var bomUploadToken = UUID.randomUUID();
            activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
            assertBomProcessedNotification();

            // Ensure the expected amount of components is present.
            assertThat(qm.getAllComponents(project)).hasSize(1756);
        }
    }

    @Test
    void informWithUnchangedComponentsReimportTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "supplier": { "name": "Acme Inc" },
                    "authors": [ { "name": "Jane Doe" } ],
                    "tools": [ { "vendor": "Acme Inc", "name": "acme-scanner", "version": "1.0.0" } ],
                    "component": {
                      "bom-ref": "root",
                      "type": "application",
                      "name": "acme-app"
                    }
                  },
                  "components": [
                    {
                      "bom-ref": "a",
                      "type": "library",
                      "name": "acme-lib-a",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.acme/acme-lib-a@1.0.0",
                      "author": "Acme Inc",
                      "supplier": { "name": "Acme Inc" },
                      "externalReferences": [
                        { "type": "website", "url": "https://example.com", "comment": "homepage" }
                      ]
                    },
                    {
                      "bom-ref": "b",
                      "type": "library",
                      "name": "acme-lib-b",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.acme/acme-lib-b@1.0.0"
                    }
                  ],
                  "dependencies": [
                    { "ref": "root", "dependsOn": [ "a" ] },
                    { "ref": "a", "dependsOn": [ "b" ] }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();
        assertThat(qm.getAllComponents(project)).hasSize(2);

        final List<String> componentRowVersionsBefore = getRowVersions("COMPONENT", project.getId());
        final List<String> metadataRowVersionsBefore = getRowVersions("PROJECT_METADATA", project.getId());

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        assertThat(getRowVersions("COMPONENT", project.getId()))
                .as("re-import of an unchanged BOM must not update components")
                .hasSize(2)
                .isEqualTo(componentRowVersionsBefore);
        assertThat(getRowVersions("PROJECT_METADATA", project.getId()))
                .as("re-import of an unchanged BOM must not update project metadata")
                .hasSize(1)
                .isEqualTo(metadataRowVersionsBefore);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldPreserveComponentAndAuditWhenRequiredScopeChanges(final boolean initiallyRequired) throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final String bom = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "bom-ref": "a",
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.acme/acme-lib@1.0.0"%s
                    }
                  ]
                }
                """;

        final String explicitScope = ", \"scope\": \"required\"";
        final byte[] initialBom =
                bom.formatted(initiallyRequired ? explicitScope : "").getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(initialBom), UUID.randomUUID()));
        assertBomProcessedNotification();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);
        final Component component = components.getFirst();
        assertThat(component.getScope()).isEqualTo(initiallyRequired ? Scope.REQUIRED : null);
        final UUID componentUuid = component.getUuid();
        final long componentId = component.getId();

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-001");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "internal");

        final long analysisId = inJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(componentId, vuln.getId())
                        .withState(AnalysisState.NOT_AFFECTED)
                        .withSuppress(true)
                        .withCommenter("Jane Doe")
                        .withComment("Historical audit comment")));

        final List<String> auditBefore = getAuditRows(analysisId);
        assertThat(auditBefore).hasSizeGreaterThan(1);
        assertThat(auditBefore).anyMatch(row -> row.contains("Historical audit comment"));

        truncateNotificationOutbox();
        final byte[] reimportBom =
                bom.formatted(initiallyRequired ? "" : explicitScope).getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(reimportBom), UUID.randomUUID()));
        assertBomProcessedNotification();

        final List<UUID> componentUuids = withJdbiHandle(handle -> handle.createQuery("""
                        SELECT "UUID" FROM "COMPONENT"
                         WHERE "PROJECT_ID" = :projectId
                        """)
                .bind("projectId", project.getId())
                .mapTo(UUID.class)
                .list());
        assertThat(componentUuids).containsExactly(componentUuid);
        final String persistedScope = withJdbiHandle(handle -> handle.createQuery("""
                        SELECT COALESCE("SCOPE", 'NULL') FROM "COMPONENT"
                         WHERE "PROJECT_ID" = :projectId
                        """)
                .bind("projectId", project.getId())
                .mapTo(String.class)
                .one());
        assertThat(persistedScope).isEqualTo(initiallyRequired ? "NULL" : "REQUIRED");
        assertThat(getRowVersions("COMPONENT", project.getId())).hasSize(1);
        assertThat(getAuditRows(analysisId)).containsExactlyElementsOf(auditBefore);
    }

    private static List<String> getAuditRows(final long analysisId) {
        return withJdbiHandle(handle -> handle.createQuery("""
                        SELECT to_jsonb(a)::text AS row
                          FROM "ANALYSIS" a WHERE a."ID" = :analysisId
                        UNION ALL
                        SELECT to_jsonb(c)::text AS row
                          FROM "ANALYSISCOMMENT" c WHERE c."ANALYSIS_ID" = :analysisId
                        ORDER BY row
                        """)
                .bind("analysisId", analysisId)
                .mapTo(String.class)
                .list());
    }

    @Test
    void informWithUnchangedServiceReimportTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "services": [
                    {
                      "bom-ref": "acme-service@2.0.0",
                      "name": "acme-service",
                      "version": "2.0.0",
                      "provider": { "name": "Acme Inc" },
                      "endpoints": [ "https://example.com/api" ],
                      "externalReferences": [
                        { "type": "website", "url": "https://example.com" }
                      ],
                      "data": [
                        { "flow": "inbound", "classification": "public" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        final List<String> rowVersionsBefore = getRowVersions("SERVICECOMPONENT", project.getId());

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        assertThat(getRowVersions("SERVICECOMPONENT", project.getId()))
                .as("re-import of an unchanged BOM must not update the service")
                .hasSize(1)
                .isEqualTo(rowVersionsBefore);
    }

    @Test
    void informWithChangedComponentReimportShouldWriteEveryColumnTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        record HashColumn(String algorithm, int length, Function<Component, String> getter) {}
        final List<HashColumn> hashColumns = List.of(
                new HashColumn("MD5", 32, Component::getMd5),
                new HashColumn("SHA-1", 40, Component::getSha1),
                new HashColumn("SHA-256", 64, Component::getSha256),
                new HashColumn("SHA-384", 96, Component::getSha384),
                new HashColumn("SHA-512", 128, Component::getSha512),
                new HashColumn("SHA3-256", 64, Component::getSha3_256),
                new HashColumn("SHA3-384", 96, Component::getSha3_384),
                new HashColumn("SHA3-512", 128, Component::getSha3_512),
                new HashColumn("BLAKE2b-256", 64, Component::getBlake2b_256),
                new HashColumn("BLAKE2b-384", 96, Component::getBlake2b_384),
                new HashColumn("BLAKE2b-512", 128, Component::getBlake2b_512),
                new HashColumn("BLAKE3", 64, Component::getBlake3),
                new HashColumn("Streebog-256", 64, Component::getStreebog_256),
                new HashColumn("Streebog-512", 128, Component::getStreebog_512));
        final BiFunction<HashColumn, String, String> hashValue = (column, revision) ->
                "%x%s".formatted(hashColumns.indexOf(column), revision.repeat(column.length() - 1));

        UUID firstUuid = null;
        for (final String revision : List.of("a", "b")) {
            final boolean isSecondImport = revision.equals("b");
            if (isSecondImport) {
                createConfigProperty(INTERNAL_COMPONENTS_NAMES_REGEX, "acme-lib");
            }

            final String hashes = hashColumns.stream()
                    .map(
                            column -> /* language=JSON */
                                    """
                            { "alg": "%s", "content": "%s" }
                            """.formatted(column.algorithm(), hashValue.apply(column, revision)))
                    .collect(Collectors.joining(","));
            final byte[] bomBytes = /* language=JSON */ """
                    {
                      "bomFormat": "CycloneDX",
                      "specVersion": "1.7",
                      "version": 1,
                      "components": [
                        {
                          "type": "%3$s",
                          "group": "com.acme",
                          "name": "acme-lib",
                          "version": "1.0.0",
                          "cpe": "cpe:2.3:a:acme:acme-lib:1.0.0:*:*:*:*:*:*:*",
                          "purl": "pkg:maven/com.acme/acme-lib@1.0.0?type=jar",
                          "swid": { "tagId": "acme-lib-swid", "name": "acme-lib" },
                          "author": "author-%1$s",
                          "supplier": { "name": "supplier-%1$s" },
                          "publisher": "publisher-%1$s",
                          "description": "description-%1$s",
                          "copyright": "copyright-%1$s",
                          "licenses": [
                            { "license": { "name": "license-%1$s", "url": "https://example.com/%1$s" } },
                            { "expression": "%4$s" }
                          ],
                          "hashes": [ %2$s ],
                          "externalReferences": [ { "type": "website", "url": "https://example.org/%1$s" } ]
                        }
                      ]
                    }
                    """.formatted(
                            revision,
                            hashes,
                            isSecondImport ? "framework" : "library",
                            isSecondImport ? "MIT AND Apache-2.0" : "MIT OR Apache-2.0")
                    .getBytes(StandardCharsets.UTF_8);

            activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
            assertBomProcessedNotification();
            qm.getPersistenceManager().evictAll();

            final Component component = qm.getAllComponents(project).getFirst();
            firstUuid = firstUuid != null ? firstUuid : component.getUuid();
            assertThat(component.getUuid()).isEqualTo(firstUuid);
            assertThat(component.getGroup()).isEqualTo("com.acme");
            assertThat(component.getName()).isEqualTo("acme-lib");
            assertThat(component.getVersion()).isEqualTo("1.0.0");
            assertThat(component.getCpe()).isEqualTo("cpe:2.3:a:acme:acme-lib:1.0.0:*:*:*:*:*:*:*");
            assertThat(component.getPurl()).asString().isEqualTo("pkg:maven/com.acme/acme-lib@1.0.0?type=jar");
            assertThat(component.getPurlCoordinates()).asString().isEqualTo("pkg:maven/com.acme/acme-lib@1.0.0");
            assertThat(component.getSwidTagId()).isEqualTo("acme-lib-swid");
            assertThat(component.getClassifier()).isEqualTo(isSecondImport ? Classifier.FRAMEWORK : Classifier.LIBRARY);
            assertThat(component.isInternal()).isEqualTo(isSecondImport);
            assertThat(component.getLicenseExpression())
                    .isEqualTo(isSecondImport ? "MIT AND Apache-2.0" : "MIT OR Apache-2.0");
            assertThat(component.getAuthors())
                    .satisfiesExactly(author -> assertThat(author.getName()).isEqualTo("author-" + revision));
            assertThat(component.getSupplier().getName()).isEqualTo("supplier-" + revision);
            assertThat(component.getPublisher()).isEqualTo("publisher-" + revision);
            assertThat(component.getDescription()).isEqualTo("description-" + revision);
            assertThat(component.getCopyright()).isEqualTo("copyright-" + revision);
            assertThat(component.getLicense()).isEqualTo("license-" + revision);
            assertThat(component.getLicenseUrl()).isEqualTo("https://example.com/" + revision);
            assertThat(component.getExternalReferences())
                    .satisfiesExactly(
                            reference -> assertThat(reference.getUrl()).isEqualTo("https://example.org/" + revision));
            for (final HashColumn column : hashColumns) {
                assertThat(column.getter().apply(component))
                        .as(column.algorithm())
                        .isEqualTo(hashValue.apply(column, revision));
            }
        }
    }

    @Test
    void informWithChangedAndRemovedServiceReimportShouldWriteEveryColumnTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        for (final boolean authenticated : List.of(false, true)) {
            final byte[] bomBytes = /* language=JSON */
                    """
                    {
                      "bomFormat": "CycloneDX",
                      "specVersion": "1.4",
                      "version": 1,
                      "services": [
                        {
                          "bom-ref": "acme-service",
                          "group": "com.acme",
                          "name": "acme-service",
                          "version": "2.0.0",
                          "description": "description-%1$s",
                          "authenticated": %1$s,
                          "x-trust-boundary": %2$s,
                          "provider": { "name": "provider-%1$s" },
                          "endpoints": [ "https://example.com/%1$s" ],
                          "externalReferences": [ { "type": "website", "url": "https://example.org/%1$s" } ],
                          "data": [ { "flow": "inbound", "classification": "data-%1$s" } ]
                        }
                      ]
                    }
                    """.formatted(authenticated, !authenticated).getBytes(StandardCharsets.UTF_8);

            activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
            assertBomProcessedNotification();
            qm.getPersistenceManager().evictAll();

            assertThat(qm.getAllServiceComponents(project)).satisfiesExactly(service -> {
                assertThat(service.getGroup()).isEqualTo("com.acme");
                assertThat(service.getName()).isEqualTo("acme-service");
                assertThat(service.getVersion()).isEqualTo("2.0.0");
                assertThat(service.getDescription()).isEqualTo("description-" + authenticated);
                assertThat(service.getAuthenticated()).isEqualTo(authenticated);
                assertThat(service.getCrossesTrustBoundary()).isEqualTo(!authenticated);
                assertThat(service.getProvider().getName()).isEqualTo("provider-" + authenticated);
                assertThat(service.getEndpoints()).containsExactly("https://example.com/" + authenticated);
                assertThat(service.getExternalReferences())
                        .satisfiesExactly(reference ->
                                assertThat(reference.getUrl()).isEqualTo("https://example.org/" + authenticated));
                assertThat(service.getData())
                        .satisfiesExactly(data -> assertThat(data.getName()).isEqualTo("data-" + authenticated));
            });
        }

        final byte[] bomWithoutServices = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1
                }
                """.getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(bomWithoutServices), UUID.randomUUID()));
        assertBomProcessedNotification();
        qm.getPersistenceManager().evictAll();

        assertThat(qm.getAllServiceComponents(project)).isEmpty();
    }

    @Test
    void informWithChangedComponentsShouldLockRowsInIdOrderTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final byte[] firstBom = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    { "type": "library", "bom-ref": "low", "name": "low", "description": "before" },
                    { "type": "library", "bom-ref": "high", "name": "high", "description": "before" }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(firstBom), UUID.randomUUID()));

        final byte[] secondBomWithHighIdFirst = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    { "type": "library", "bom-ref": "high", "name": "high", "description": "after" },
                    { "type": "library", "bom-ref": "low", "name": "low", "description": "after" }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final FileMetadata secondBomFile = storeBomFile(secondBomWithHighIdFirst);

        final Jdbi jdbi = Jdbi.create(DataSourceRegistry.getInstance().getDefault());
        try (final ExecutorService executor = Executors.newSingleThreadExecutor();
                final Handle lockHolder = jdbi.open();
                final Handle observer = jdbi.open()) {
            lockHolder.begin();
            lockHolder.createQuery("""
                            SELECT 1 FROM "COMPONENT" WHERE "NAME" = 'high' FOR UPDATE
                            """).mapTo(Integer.class).one();

            final Future<?> importRun = executor.submit(
                    () -> activity.execute(ctxMock, buildArg(project, secondBomFile, UUID.randomUUID())));

            await("Import to wait for the row with the highest ID")
                    .atMost(Duration.ofSeconds(30))
                    .untilAsserted(() -> assertThat(
                                    observer.createQuery("""
                                    SELECT COUNT(*)
                                      FROM pg_stat_activity
                                     WHERE wait_event_type = 'Lock'
                                       AND datname = current_database()
                                       AND query LIKE '%UPDATE "COMPONENT"%'
                                    """).mapTo(Long.class).one())
                            .isEqualTo(1));

            assertThat(observer.createQuery("""
                            SELECT 1 FROM "COMPONENT" WHERE "NAME" = 'low' FOR UPDATE SKIP LOCKED
                            """).mapTo(Integer.class).findOne())
                    .as("row with the lowest ID must be locked before the import waits for the highest ID")
                    .isEmpty();

            lockHolder.rollback();
            importRun.get(30, TimeUnit.SECONDS);
        }
    }

    @Test
    void informWithoutMetadataComponentAfterImportWithMetadataComponentTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final byte[] bomWithMetadataComponent = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "bom-ref": "root",
                      "type": "firmware",
                      "name": "acme-app",
                      "publisher": "Acme Inc"
                    }
                  },
                  "components": [
                    {
                      "bom-ref": "a",
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0"
                    }
                  ],
                  "dependencies": [
                    { "ref": "root", "dependsOn": [ "a" ] }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(bomWithMetadataComponent), UUID.randomUUID()));
        assertBomProcessedNotification();
        qm.getPersistenceManager().refresh(project);
        assertThat(project.getDirectDependencies()).isNotNull();

        final byte[] bomWithoutMetadataComponent = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "components": [
                    {
                      "bom-ref": "a",
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        activity.execute(ctxMock, buildArg(project, storeBomFile(bomWithoutMetadataComponent), UUID.randomUUID()));
        assertBomProcessedNotification();

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getDirectDependencies()).isNull();
        assertThat(project.getClassifier()).isEqualTo(Classifier.FIRMWARE);
        assertThat(project.getPublisher()).isEqualTo("Acme Inc");
    }

    @Test
    void informShouldEmitFailureNotificationAndRollBackWhenDatabaseRejectsBomTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final byte[] tooLongPublisherBom = /* language=JSON */
                """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "name": "acme-app",
                      "publisher": "Acme Inc"
                    }
                  },
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "publisher": "%s"
                    }
                  ]
                }
                """.formatted("x".repeat(256)).getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(TerminalApplicationFailureException.class)
                .isThrownBy(() -> activity.execute(
                        ctxMock, buildArg(project, storeBomFile(tooLongPublisherBom), UUID.randomUUID())));

        assertThat(getNotificationOutbox())
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSING_FAILED));

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getPublisher()).isNull();
        assertThat(project.getLastBomImport()).isNull();
        assertThat(qm.getAllComponents(project)).isEmpty();
        assertThat(getBoms(project)).isEmpty();
    }

    @Test
    void shouldFailTerminallyWhenDeadlockOccursOnLastAttempt() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final FileMetadata bomFileMetadata = storeBomFile("bom-1.xml");
        when(ctxMock.isLastAttempt()).thenReturn(true);

        useJdbiTransaction(handle -> handle.execute("""
                CREATE FUNCTION test_raise_deadlock() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                BEGIN
                  RAISE EXCEPTION 'deadlock detected' USING ERRCODE = 'deadlock_detected';
                END;
                $$;
                CREATE TRIGGER test_raise_deadlock BEFORE INSERT ON "BOM"
                FOR EACH ROW EXECUTE FUNCTION test_raise_deadlock();
                """));
        try {
            assertThatExceptionOfType(TerminalApplicationFailureException.class)
                    .isThrownBy(() -> activity.execute(ctxMock, buildRetainedArg(project, bomFileMetadata)));
        } finally {
            useJdbiTransaction(handle -> handle.execute("DROP FUNCTION test_raise_deadlock() CASCADE"));
        }

        assertThat(getNotificationOutbox())
                .extracting(Notification::getGroup)
                .containsExactly(GROUP_BOM_CONSUMED, GROUP_BOM_PROCESSING_FAILED);
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(bomFileMetadata));
    }

    @Test
    void shouldFailTerminallyWhenBomConsumedNotificationFailsOnLastAttempt() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final FileMetadata bomFileMetadata = storeBomFile("bom-1.xml");
        when(ctxMock.isLastAttempt()).thenReturn(true);

        useJdbiTransaction(handle -> handle.execute("""
                CREATE FUNCTION test_reject_bom_consumed() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                BEGIN
                  IF NEW."GROUP" = 'BOM_CONSUMED' THEN
                    RAISE EXCEPTION 'deadlock detected' USING ERRCODE = 'deadlock_detected';
                  END IF;
                  RETURN NEW;
                END;
                $$;
                CREATE TRIGGER test_reject_bom_consumed BEFORE INSERT ON "NOTIFICATION_OUTBOX"
                FOR EACH ROW EXECUTE FUNCTION test_reject_bom_consumed();
                """));
        try {
            assertThatExceptionOfType(TerminalApplicationFailureException.class)
                    .isThrownBy(() -> activity.execute(ctxMock, buildRetainedArg(project, bomFileMetadata)));
        } finally {
            useJdbiTransaction(handle -> handle.execute("DROP FUNCTION test_reject_bom_consumed() CASCADE"));
        }

        assertThat(getNotificationOutbox())
                .extracting(Notification::getGroup)
                .containsExactly(GROUP_BOM_PROCESSING_FAILED);
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(bomFileMetadata));
    }

    @Test
    void informWithChangedDependencyGraphReimportTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final String bomTemplate = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "bom-ref": "root", "type": "application", "name": "acme-app" }
                  },
                  "components": [
                    { "bom-ref": "a", "type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:maven/com.example/a@1.0.0" },
                    { "bom-ref": "b", "type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:maven/com.example/b@1.0.0" },
                    { "bom-ref": "c", "type": "library", "name": "c", "version": "1.0.0", "purl": "pkg:maven/com.example/c@1.0.0" }
                  ],
                  "dependencies": [
                    { "ref": "root", "dependsOn": [ "a" ] },
                    { "ref": "a", "dependsOn": [ "%s" ] }
                  ]
                }
                """;

        activity.execute(
                ctxMock,
                buildArg(
                        project,
                        storeBomFile(bomTemplate.formatted("b").getBytes(StandardCharsets.UTF_8)),
                        UUID.randomUUID()));
        assertBomProcessedNotification();

        activity.execute(
                ctxMock,
                buildArg(
                        project,
                        storeBomFile(bomTemplate.formatted("c").getBytes(StandardCharsets.UTF_8)),
                        UUID.randomUUID()));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        final List<Component> components = qm.getAllComponents(project);
        final Component aComponent = components.stream()
                .filter(component -> "a".equals(component.getName()))
                .findFirst()
                .orElseThrow();
        final Component cComponent = components.stream()
                .filter(component -> "c".equals(component.getName()))
                .findFirst()
                .orElseThrow();

        final JsonArray directDependencies = Json.createReader(new StringReader(aComponent.getDirectDependencies()))
                .readArray();
        assertThat(directDependencies).hasSize(1);
        assertThat(directDependencies.getJsonObject(0).getString("uuid"))
                .isEqualTo(cComponent.getUuid().toString());
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/2859
    void informIssue2859Test() {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        assertThatNoException().isThrownBy(() -> {
            final var bomFileMetadata = storeBomFile("bom-issue2859.xml");
            final var bomUploadToken = UUID.randomUUID();
            activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        });
    }

    @Test
    void informWithLicenseResolutionByIdOrNameTest() throws Exception {
        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-x",
                      "licenses": [
                        {
                          "license": {
                            "name": "MIT"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).singleElement().satisfies(row -> {
            assertThat(row.componentId()).isEqualTo(component.getId());
            assertThat(row.licenseId()).isEqualTo(license.getId());
            assertThat(row.license()).isNull();
            assertThat(row.licenseExpression()).isNull();
            assertThat(row.licenseUrl()).isNull();
            assertThat(row.ordinality()).isEqualTo(1);
            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
        });

        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getResolvedLicense()).isNotNull();
            assertThat(comp.getResolvedLicense().getLicenseId()).isEqualTo("MIT");
        });
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/1905
    void informIssue1905Test() throws Exception {
        final var project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        for (int i = 0; i < 3; i++) {
            final var bomFileMetadata = storeBomFile("bom-issue1905.json");
            final var bomUploadToken = UUID.randomUUID();
            activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));

            assertBomProcessedNotification();
            truncateNotificationOutbox();

            // Ensure all expected components are present.
            // In this particular case, both components from the BOM are supposed to NOT be merged.
            assertThat(qm.getAllComponents(project))
                    .satisfiesExactlyInAnyOrder(
                            component -> {
                                assertThat(component.getClassifier()).isEqualTo(Classifier.LIBRARY);
                                assertThat(component.getName()).isEqualTo("cloud.google.com/go/storage");
                                assertThat(component.getVersion()).isEqualTo("v1.13.0");
                                assertThat(component.getPurl().canonicalize())
                                        .isEqualTo("pkg:golang/cloud.google.com/go/storage@v1.13.0?type=package");
                                assertThat(component.getSha256()).isNull();
                            },
                            component -> {
                                assertThat(component.getClassifier()).isEqualTo(Classifier.LIBRARY);
                                assertThat(component.getName()).isEqualTo("cloud.google.com/go/storage");
                                assertThat(component.getVersion()).isEqualTo("v1.13.0");
                                assertThat(component.getPurl().canonicalize())
                                        .isEqualTo(
                                                "pkg:golang/cloud.google.com/go/storage@v1.13.0?goarch=amd64&goos=darwin&type=module");
                                assertThat(component.getSha256())
                                        .isEqualTo("6a63ef842388f8796da7aacfbbeeb661dc2122b8dffb7e0f29500be07c206309");
                            });
        }
    }

    @Test
    void informIssue3309Test() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Runnable assertProjectAuthors = () -> {
            qm.getPersistenceManager().evictAll();
            assertThat(project.getMetadata()).isNotNull();
            assertThat(project.getMetadata().getAuthors()).satisfiesExactly(author -> {
                assertThat(author.getName()).isEqualTo("Author Name");
                assertThat(author.getEmail()).isEqualTo("author@example.com");
            });
        };

        var bomFileMetadata = storeBomFile("bom-issue3309.json");
        var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        assertProjectAuthors.run();

        bomFileMetadata = storeBomFile("bom-issue3309.json");
        bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        assertProjectAuthors.run();
    }

    @Test
    void informWithComponentsUnderMetadataBomTest() throws Exception {
        final var project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-metadata-components.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));

        assertThat(getNotificationOutbox())
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED))
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED))
                .noneSatisfy(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSING_FAILED));

        final List<BomRow> boms = getBoms(project);
        assertThat(boms).hasSize(1);
        final BomRow bom = boms.get(0);
        assertThat(bom.bomFormat()).isEqualTo("CycloneDX");
        assertThat(bom.specVersion()).isEqualTo("1.4");
        assertThat(bom.bomVersion()).isEqualTo(1);
        assertThat(bom.serialNumber()).isEqualTo("d7cf8503-6d80-4219-ab4c-3bab8f250ee7");

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getGroup()).isNull(); // Not overridden by BOM import
        assertThat(project.getName()).isEqualTo("Acme Example"); // Not overridden by BOM import
        assertThat(project.getVersion()).isEqualTo("1.0"); // Not overridden by BOM import
        assertThat(project.getClassifier()).isEqualTo(Classifier.APPLICATION);
        assertThat(project.getPurl()).isNotNull();
        assertThat(project.getPurl().canonicalize()).isEqualTo("pkg:maven/test/Test@latest?type=jar");
        assertThat(project.getDirectDependencies()).isNotNull();

        // Make sure we ingested all components of the BOM.
        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(185);
    }

    @Test
    void informWithDelayedBomProcessedNotification() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-1.xml");
        final var bomUploadToken = UUID.randomUUID();

        final var arg = buildArg(project, bomFileMetadata, bomUploadToken);
        new ImportBomActivity(fileStorage, dexEngineMock, /* delayBomProcessedNotification */ true)
                .execute(ctxMock, arg);
        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        // BOM_PROCESSED notification should not have been sent.
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED));
    }

    @Test
    void informWithDelayedBomProcessedNotificationAndNoComponents() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-empty.json");
        final var bomUploadToken = UUID.randomUUID();

        final var arg = buildArg(project, bomFileMetadata, bomUploadToken);
        new ImportBomActivity(fileStorage, dexEngineMock, /* delayBomProcessedNotification */ true)
                .execute(ctxMock, arg);
        // BOM_PROCESSED notification should not have been sent eagerly.
        // It will be dispatched by DelayedBomProcessedNotificationEmitter
        // when the AnalyzeProjectWorkflow completes.
        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED));
    }

    @Test
    void informWithComponentWithoutPurl() throws Exception {
        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-no-purl.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));
        // No REPO_META_ANALYSIS_COMMAND event because the component doesn't have a PURL.

        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(component -> assertThat(component.getName()).isEqualTo("acme-lib"));
    }

    @Test
    void informWithCustomLicenseResolutionTest() throws Exception {
        final var customLicense = new License();
        customLicense.setName("custom license foobar");
        qm.createCustomLicense(customLicense, false);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-custom-license.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(
                        component -> {
                            assertThat(component.getName()).isEqualTo("acme-lib-a");
                            assertThat(component.getResolvedLicense()).isNotNull();
                            assertThat(component.getResolvedLicense().getName()).isEqualTo("custom license foobar");
                            assertThat(component.getLicense()).isNull();

                            final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                                    withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                                            .getLicenseRows(List.of(component.getId()))
                                            .getOrDefault(component.getId(), List.of()));

                            assertThat(rows).singleElement().satisfies(row -> {
                                assertThat(row.componentId()).isEqualTo(component.getId());
                                assertThat(row.licenseId()).isEqualTo(customLicense.getId());
                                assertThat(row.license()).isNull();
                                assertThat(row.licenseExpression()).isNull();
                                assertThat(row.licenseUrl()).isNull();
                                assertThat(row.ordinality()).isEqualTo(1);
                                assertThat(row.acknowledgement()).isEqualTo("DECLARED");
                            });
                        },
                        component -> {
                            assertThat(component.getName()).isEqualTo("acme-lib-b");
                            assertThat(component.getResolvedLicense()).isNull();
                            assertThat(component.getLicense()).isEqualTo("does not exist");

                            final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                                    withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                                            .getLicenseRows(List.of(component.getId()))
                                            .getOrDefault(component.getId(), List.of()));

                            assertThat(rows).singleElement().satisfies(row -> {
                                assertThat(row.componentId()).isEqualTo(component.getId());
                                assertThat(row.licenseId()).isNull();
                                assertThat(row.license()).isEqualTo("does not exist");
                                assertThat(row.licenseExpression()).isNull();
                                assertThat(row.licenseUrl()).isNull();
                                assertThat(row.ordinality()).isEqualTo(1);
                                assertThat(row.acknowledgement()).isEqualTo("DECLARED");
                            });
                        },
                        component -> {
                            assertThat(component.getName()).isEqualTo("acme-lib-c");
                            assertThat(component.getResolvedLicense()).isNull();
                            assertThat(component.getLicense()).isNull();

                            final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                                    withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                                            .getLicenseRows(List.of(component.getId()))
                                            .getOrDefault(component.getId(), List.of()));

                            assertThat(rows).isEmpty();
                        });
    }

    @Test
    void informWithBomContainingLicenseExpressionTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-license-expression.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .getOrDefault(component.getId(), List.of()));

        assertThat(rows).singleElement().satisfies(row -> {
            assertThat(row.componentId()).isEqualTo(component.getId());
            assertThat(row.licenseId()).isNull();
            assertThat(row.license()).isNull();
            assertThat(row.licenseExpression()).isEqualTo("EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0");
            assertThat(row.licenseUrl()).isNull();
            assertThat(row.ordinality()).isEqualTo(1);
            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
        });

        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getLicense()).isNull();
            assertThat(comp.getLicenseExpression()).isEqualTo("EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0");
            assertThat(comp.getResolvedLicense()).isNull();
        });
    }

    @Test
    void informWithBomContainingDetailedLicenseExpressionTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile(/* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.7",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "licenses": [
                        {
                          "expression": "EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0",
                          "expressionDetails": [
                            {
                              "licenseIdentifier": "EPL-2.0",
                              "url": "https://www.eclipse.org/legal/epl-2.0/"
                            }
                          ]
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8));
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .getOrDefault(component.getId(), List.of()));

        assertThat(rows).singleElement().satisfies(row -> {
            assertThat(row.componentId()).isEqualTo(component.getId());
            assertThat(row.licenseId()).isNull();
            assertThat(row.license()).isNull();
            assertThat(row.licenseExpression()).isEqualTo("EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0");
            assertThat(row.licenseUrl()).isNull();
            assertThat(row.ordinality()).isEqualTo(1);
            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
        });

        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getLicense()).isNull();
            assertThat(comp.getLicenseExpression()).isEqualTo("EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0");
            assertThat(comp.getResolvedLicense()).isNull();
        });
    }

    @Test
    void informWithBomContainingLicenseExpressionWithSingleIdTest() throws Exception {
        final var license = new License();
        license.setLicenseId("EPL-2.0");
        license.setName("Eclipse Public License 2.0");
        qm.persist(license);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-license-expression-single-license.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getResolvedLicense()).isNotNull();
            assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo("EPL-2.0");
            assertThat(component.getLicense()).isNull();
            assertThat(component.getLicenseExpression()).isEqualTo("EPL-2.0");
        });
    }

    @Test
    void informWithBomContainingInvalidLicenseExpressionTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-invalid-license-expression.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).isNull();
        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getLicense()).isNull();
            assertThat(comp.getLicenseExpression()).isNull();
            assertThat(comp.getResolvedLicense()).isNull();
        });
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/3433
    void informIssue3433Test() throws Exception {
        final var license = new License();
        license.setLicenseId("GPL-3.0-or-later");
        license.setName("GPL-3.0-or-later");
        qm.persist(license);

        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-x",
                      "licenses": [
                        {
                          "license": {
                            "name": "GPL-3.0-or-later"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getResolvedLicense()).isNotNull();
            assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo("GPL-3.0-or-later");
        });
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/3498
    void informUpdateExistingLicenseTest() throws Exception {
        final var existingLicense = new License();
        existingLicense.setLicenseId("GPL-3.0-or-later");
        existingLicense.setName("GPL-3.0-or-later");
        qm.persist(existingLicense);

        final var updatedLicense = new License();
        updatedLicense.setLicenseId("Apache-2.0");
        updatedLicense.setName("Apache-2.0");
        qm.persist(updatedLicense);

        final var project = new Project();
        project.setName("acme-update-license-app");
        qm.persist(project);

        final byte[] existingBomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "publisher": "Acme Inc",
                      "group": "com.acme",
                      "name": "acme-lib-y",
                      "version": "2.0.0",
                      "licenses": [
                        {
                          "license": {
                            "name": "GPL-3.0-or-later"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        var bomFileMetadata = storeBomFile(existingBomBytes);
        var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getResolvedLicense()).isNotNull();
            assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo(existingLicense.getLicenseId());
        });

        // Upload bom again but with new license
        final byte[] updatedBomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "publisher": "Acme Inc",
                      "group": "com.acme",
                      "name": "acme-lib-y",
                      "version": "2.0.0",
                      "licenses": [
                        {
                          "license": {
                            "name": "Apache-2.0"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        bomFileMetadata = storeBomFile(updatedBomBytes);
        bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        qm.getPersistenceManager().evictAll();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).singleElement().satisfies(row -> {
            assertThat(row.componentId()).isEqualTo(component.getId());
            assertThat(row.licenseId()).isEqualTo(updatedLicense.getId());
            assertThat(row.licenseId()).isNotEqualTo(existingLicense.getId());
            assertThat(row.license()).isNull();
            assertThat(row.licenseExpression()).isNull();
            assertThat(row.licenseUrl()).isNull();
            assertThat(row.ordinality()).isEqualTo(1);
            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
        });

        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getResolvedLicense()).isNotNull();
            assertThat(comp.getResolvedLicense().getLicenseId()).isEqualTo(updatedLicense.getLicenseId());
        });
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/3498
    void informDeleteExistingLicenseTest() throws Exception {
        final var existingLicense = new License();
        existingLicense.setLicenseId("GPL-3.0-or-later");
        existingLicense.setName("GPL-3.0-or-later");
        qm.persist(existingLicense);

        final var project = new Project();
        project.setName("acme-update-license-app");
        qm.persist(project);

        final byte[] existingBomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "publisher": "Acme Inc",
                      "group": "com.acme",
                      "name": "acme-lib-y",
                      "version": "2.0.0",
                      "licenses": [
                        {
                          "license": {
                            "name": "GPL-3.0-or-later"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        var bomFileMetadata = storeBomFile(existingBomBytes);
        var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getResolvedLicense()).isNotNull();
            assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo(existingLicense.getLicenseId());
        });

        // Upload bom again but with license deleted
        final byte[] updatedBomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "publisher": "Acme Inc",
                      "group": "com.acme",
                      "name": "acme-lib-y",
                      "version": "2.0.0",
                      "licenses": []
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        bomFileMetadata = storeBomFile(updatedBomBytes);
        bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        qm.getPersistenceManager().evictAll();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(1);

        Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).isNull();
        assertThat(components).satisfiesExactly(comp -> {
            assertThat(comp.getResolvedLicense()).isNull();
            assertThat(comp.getLicense()).isNull();
            assertThat(comp.getLicenseUrl()).isNull();
            assertThat(comp.getLicenseExpression()).isNull();
        });
    }

    @Test
    void informWithBomContainingServiceTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-service.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        assertThat(getNotificationOutbox())
                .satisfiesExactly(
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_CONSUMED),
                        notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));

        assertThat(qm.getAllComponents(project)).isNotEmpty();
        assertThat(qm.getAllServiceComponents(project)).isNotEmpty();
    }

    @Test
    void informWithBomContainingMetadataToolsDeprecatedTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-metadata-tool-deprecated.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getMetadata()).isNotNull();
        assertThat(project.getMetadata().getTools()).isNotNull();
        assertThat(project.getMetadata().getTools().components()).satisfiesExactly(component -> {
            assertThat(component.getSupplier()).isNotNull();
            assertThat(component.getSupplier().getName()).isEqualTo("Awesome Vendor");
            assertThat(component.getName()).isEqualTo("Awesome Tool");
            assertThat(component.getVersion()).isEqualTo("9.1.2");
            assertThat(component.getSha1()).isEqualTo("25ed8e31b995bb927966616df2a42b979a2717f0");
            assertThat(component.getSha256())
                    .isEqualTo("a74f733635a19aefb1f73e5947cef59cd7440c6952ef0f03d09d974274cbd6df");
        });
        assertThat(project.getMetadata().getTools().services()).isNull();
    }

    @Test
    void informWithBomContainingMetadataToolsTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var bomFileMetadata = storeBomFile("bom-metadata-tool.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().refresh(project);
        assertThat(project.getMetadata()).isNotNull();
        assertThat(project.getMetadata().getTools()).isNotNull();
        assertThat(project.getMetadata().getTools().components()).satisfiesExactly(component -> {
            assertThat(component.getGroup()).isEqualTo("Awesome Vendor");
            assertThat(component.getName()).isEqualTo("Awesome Tool");
            assertThat(component.getVersion()).isEqualTo("9.1.2");
            assertThat(component.getSha1()).isEqualTo("25ed8e31b995bb927966616df2a42b979a2717f0");
            assertThat(component.getSha256())
                    .isEqualTo("a74f733635a19aefb1f73e5947cef59cd7440c6952ef0f03d09d974274cbd6df");
        });
        assertThat(project.getMetadata().getTools().services()).satisfiesExactly(service -> {
            assertThat(service.getProvider()).isNotNull();
            assertThat(service.getProvider().getName()).isEqualTo("Acme Org");
            assertThat(service.getProvider().getUrls()).containsOnly("https://example.com");
            assertThat(service.getGroup()).isEqualTo("com.example");
            assertThat(service.getName()).isEqualTo("Acme Signing Server");
            assertThat(service.getDescription()).isEqualTo("Signs artifacts");
            assertThat(service.getEndpoints())
                    .containsExactlyInAnyOrder(
                            "https://example.com/sign", "https://example.com/verify", "https://example.com/tsa");
        });
    }

    @Test
    void informWithBomContainingTimestampTest() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var bomFileMetadata = storeBomFile("bom-metadata-timestamp.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        var boms = getBoms(project);
        assertThat(boms.get(0).generated()).isEqualTo("2021-02-09T20:40:32Z");
    }

    @Test
    void informWithExistingComponentPropertiesAndBomWithoutComponentProperties() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        component.setClassifier(Classifier.LIBRARY);
        qm.persist(component);

        final var componentProperty = new ComponentProperty();
        componentProperty.setComponent(component);
        componentProperty.setPropertyName("foo");
        componentProperty.setPropertyValue("bar");
        componentProperty.setPropertyType(PropertyType.STRING);
        qm.persist(componentProperty);

        final var bomFileMetadata = storeBomFile("""
                {
                  "$schema": "http://cyclonedx.org/schema/bom-1.4.schema.json",
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "version": "1.0.0"
                    }
                  ]
                }
                """.getBytes());
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().refresh(component);
        assertThat(component.getProperties()).isEmpty();
    }

    @Test
    void informWithExistingComponentPropertiesAndBomWithComponentProperties() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setClassifier(Classifier.LIBRARY);
        qm.persist(component);

        final var componentProperty = new ComponentProperty();
        componentProperty.setComponent(component);
        componentProperty.setPropertyName("foo");
        componentProperty.setPropertyValue("bar");
        componentProperty.setPropertyType(PropertyType.STRING);
        qm.persist(componentProperty);

        final var bomFileMetadata = storeBomFile("bom-component-property.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().refresh(component);
        assertThat(component.getProperties()).satisfiesExactly(property -> {
            assertThat(property.getGroupName()).isNull();
            assertThat(property.getPropertyName()).isEqualTo("foo");
            assertThat(property.getPropertyValue()).isEqualTo("baz");
            assertThat(property.getUuid()).isNotEqualTo(componentProperty.getUuid());
        });
    }

    @Test
    void informWithExistingComponentNoLongerPartOfBomTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var removedComponent = new Component();
        removedComponent.setProject(project);
        removedComponent.setName("acme-lib-removed");
        removedComponent.setClassifier(Classifier.LIBRARY);
        qm.persist(removedComponent);

        final var removedComponentProperty = new ComponentProperty();
        removedComponentProperty.setComponent(removedComponent);
        removedComponentProperty.setPropertyName("foo");
        removedComponentProperty.setPropertyValue("bar");
        removedComponentProperty.setPropertyType(PropertyType.STRING);
        qm.persist(removedComponentProperty);

        final var removedComponentOccurrence = new ComponentOccurrence();
        removedComponentOccurrence.setComponent(removedComponent);
        removedComponentOccurrence.setLocation("/foo/bar/baz");
        qm.persist(removedComponentOccurrence);

        final var retainedComponent = new Component();
        retainedComponent.setProject(project);
        retainedComponent.setName("acme-lib-retained");
        retainedComponent.setClassifier(Classifier.LIBRARY);
        qm.persist(retainedComponent);

        final var bomFileMetadata = storeBomFile(/* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-retained"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8));
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(component -> assertThat(component.getName()).isEqualTo("acme-lib-retained"));

        assertThat(qm.getPersistenceManager().newQuery(ComponentProperty.class).executeList())
                .isEmpty();
        assertThat(qm.getPersistenceManager()
                        .newQuery(ComponentOccurrence.class)
                        .executeList())
                .isEmpty();
    }

    @Test // https://github.com/DependencyTrack/dependency-track/issues/3957
    void informIssue3957Test() throws Exception {
        final var licenseA = new License();
        licenseA.setLicenseId("GPL-1.0");
        licenseA.setName("GNU General Public License v1.0 only");
        qm.persist(licenseA);

        final var licenseB = new License();
        licenseB.setLicenseId("GPL-1.0-only");
        licenseB.setName("GNU General Public License v1.0 only");
        qm.persist(licenseB);

        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-x",
                      "licenses": [
                        {
                          "license": {
                            "name": "GNU General Public License v1.0 only"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getAllComponents(project)).satisfiesExactly(component -> {
            assertThat(component.getResolvedLicense()).isNotNull();
            assertThat(component.getResolvedLicense().getLicenseId()).isEqualTo("GPL-1.0");
        });
    }

    @Test
    void informIssue3981Test() throws Exception {
        final var project = new Project();
        project.setName("acme-license-app");
        project.setVersion("1.2.3");
        qm.persist(project);

        byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "metadata": {
                    "authors": [
                      {
                        "name": "foo",
                        "email": "foo@example.com"
                      }
                    ]
                  },
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-x"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        var bomFileMetadata = storeBomFile(bomBytes);
        var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        final UUID clonedProjectUuid = inJdbiTransaction(handle -> handle.attach(ProjectDao.class)
                .cloneProject(new CloneProjectCommand(
                        project.getUuid(), "3.2.1", true, true, true, true, true, true, true, true, true, true)));

        bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "metadata": {
                    "authors": [
                      {
                        "name": "bar",
                        "email": "bar@example.com"
                      }
                    ]
                  },
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib-x"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final Project clonedProject = qm.getObjectByUuid(Project.class, clonedProjectUuid);

        bomFileMetadata = storeBomFile(bomBytes);
        bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(clonedProject, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();

        assertThat(project.getMetadata().getAuthors()).satisfiesExactly(author -> {
            assertThat(author.getName()).isEqualTo("foo");
            assertThat(author.getEmail()).isEqualTo("foo@example.com");
        });

        assertThat(clonedProject.getMetadata().getAuthors()).satisfiesExactly(author -> {
            assertThat(author.getName()).isEqualTo("bar");
            assertThat(author.getEmail()).isEqualTo("bar@example.com");
        });
    }

    @Test
    void informIssue3936Test() throws Exception {

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        qm.persist(project);
        List<String> boms = new ArrayList<>(
                Arrays.asList("bom-issue3936-authors.json", "bom-issue3936-author.json", "bom-issue3936-both.json"));
        int i = 0;
        for (String bom : boms) {
            final var bomFileMetadata = storeBomFile(bom);
            final var bomUploadToken = UUID.randomUUID();
            activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
            assertBomProcessedNotification();
            qm.getPersistenceManager().evictAll();
            final List<Component> components = qm.getAllComponents(project);
            assertThat(components).isNotEmpty();
            Component component = components.getFirst();
            assertThat(component.getAuthors().get(0).getName()).isEqualTo("Joane Doe et al.");
            if (i == 2) {
                assertThat(component.getAuthors().size()).isEqualTo(2);
            } else {
                assertThat(component.getAuthors().size()).isEqualTo(1);
                i++;
            }
        }
    }

    @Test
    void informIssue3935ManufacturerTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var bomFileMetadata = storeBomFile("bom-issue3935-manufacturer.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        qm.getPersistenceManager().refresh(project);

        assertThat(project.getMetadata()).isNotNull();
        assertThat(project.getMetadata().getManufacturer()).satisfies(manufacturer -> {
            assertThat(manufacturer.getName()).isEqualTo("Acme, Inc.");
            assertThat(manufacturer.getUrls()).containsOnly("https://acme.example.com");
            assertThat(manufacturer.getContacts()).satisfiesExactly(contact -> {
                assertThat(contact.getName()).isEqualTo("Acme BOM Team");
                assertThat(contact.getEmail()).isEqualTo("bom-team@acme.example.com");
            });
        });
    }

    @Test
    void informIssue3935ManufacturerUpdateTest() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        // Pre-existing metadata forces the import down the update branch of
        // processProject, rather than persisting a fresh ProjectMetadata.
        final var existingSupplier = new OrganizationalEntity();
        existingSupplier.setName("Existing Supplier");
        final var existingMetadata = new ProjectMetadata();
        existingMetadata.setProject(project);
        existingMetadata.setSupplier(existingSupplier);
        qm.persist(existingMetadata);

        final var bomFileMetadata = storeBomFile("bom-issue3935-manufacturer.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        // Evict so the pre-persisted ProjectMetadata instance isn't served from the cache.
        qm.getPersistenceManager().evictAll();
        final Project persistentProject = qm.getObjectByUuid(Project.class, project.getUuid());

        assertThat(persistentProject.getMetadata()).isNotNull();
        assertThat(persistentProject.getMetadata().getManufacturer())
                .satisfies(manufacturer -> assertThat(manufacturer.getName()).isEqualTo("Acme, Inc."));
    }

    @Test
    void informIssue4455Test() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.2.3");
        qm.persist(project);

        final var bomFileMetadata = storeBomFile("bom-issue4455.json");
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();
        qm.getPersistenceManager().refresh(project);

        assertThat(project.getDirectDependencies()).satisfies(directDependenciesJson -> {
            final var jsonReader = Json.createReader(new StringReader(directDependenciesJson));
            final var directDependenciesArray = jsonReader.readArray();

            final var uuidsSeen = new HashSet<String>();
            for (int i = 0; i < directDependenciesArray.size(); i++) {
                final var directDependencyObject = directDependenciesArray.getJsonObject(i);
                final String directDependencyUuid = directDependencyObject.getString("uuid");
                if (!uuidsSeen.add(directDependencyUuid)) {
                    fail("Duplicate UUID %s in project's directDependencies: %s"
                            .formatted(directDependencyUuid, directDependenciesJson));
                }
            }
        });

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).allSatisfy(component -> {
            if (component.getDirectDependencies() == null) {
                return;
            }

            final JsonReader jsonReader = Json.createReader(new StringReader(component.getDirectDependencies()));
            final JsonArray directDependenciesArray = jsonReader.readArray();

            final var uuidsSeen = new HashSet<String>();
            for (int i = 0; i < directDependenciesArray.size(); i++) {
                final JsonObject directDependencyObject = directDependenciesArray.getJsonObject(i);
                final String directDependencyUuid = directDependencyObject.getString("uuid");
                if (!uuidsSeen.add(directDependencyUuid)) {
                    fail("Duplicate UUID %s in component's directDependencies: %s"
                            .formatted(directDependencyUuid, component.getDirectDependencies()));
                }
            }
        });
    }

    @Test
    void informWithDuplicateBomRefsMappedToSameIdentityMergesDirectDependencies() throws Exception {
        final var project = new Project();
        project.setName("acme-duplicate-bom-ref-app");
        qm.persist(project);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "a1",
                      "group": "com.example",
                      "name": "a",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.example/a@1.0.0"
                    },
                    {
                      "type": "library",
                      "bom-ref": "a2",
                      "group": "com.example",
                      "name": "a",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.example/a@1.0.0"
                    },
                    {
                      "type": "library",
                      "bom-ref": "b1",
                      "group": "com.example",
                      "name": "b",
                      "version": "1.0.0",
                      "purl": "pkg:maven/com.example/b@1.0.0"
                    }
                  ],
                  "dependencies": [
                    {
                      "ref": "a1",
                      "dependsOn": ["b1"]
                    },
                    {
                      "ref": "a2",
                      "dependsOn": []
                    },
                    {
                      "ref": "b1",
                      "dependsOn": []
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        final List<Component> components = qm.getAllComponents(project);
        assertThat(components).hasSize(2);

        final Component aComponent = components.stream()
                .filter(component -> component.getPurl() != null
                        && "pkg:maven/com.example/a@1.0.0"
                                .equals(component.getPurl().canonicalize()))
                .findFirst()
                .orElseThrow();
        final Component bComponent = components.stream()
                .filter(component -> component.getPurl() != null
                        && "pkg:maven/com.example/b@1.0.0"
                                .equals(component.getPurl().canonicalize()))
                .findFirst()
                .orElseThrow();

        assertThat(aComponent.getDirectDependencies()).isNotNull();
        final JsonArray directDependencies = Json.createReader(new StringReader(aComponent.getDirectDependencies()))
                .readArray();
        assertThat(directDependencies).hasSize(1);
        assertThat(directDependencies.getJsonObject(0).getString("uuid"))
                .isEqualTo(bComponent.getUuid().toString());
    }

    @Test
    void informWithExistingDuplicateComponentPropertiesAndBomWithDuplicateComponentProperties() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setClassifier(Classifier.LIBRARY);
        qm.persist(component);

        final var componentPropertyA = new ComponentProperty();
        componentPropertyA.setComponent(component);
        componentPropertyA.setPropertyName("foo");
        componentPropertyA.setPropertyValue("bar");
        componentPropertyA.setPropertyType(PropertyType.STRING);
        qm.persist(componentPropertyA);

        final var componentPropertyB = new ComponentProperty();
        componentPropertyB.setComponent(component);
        componentPropertyB.setPropertyName("foo");
        componentPropertyB.setPropertyValue("bar");
        componentPropertyB.setPropertyType(PropertyType.STRING);
        qm.persist(componentPropertyB);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "properties": [
                        {
                          "name": "foo",
                          "value": "bar"
                        },
                        {
                          "name": "foo",
                          "value": "bar"
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThatNoException().isThrownBy(() -> qm.getPersistenceManager().refresh(componentPropertyA));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getPersistenceManager().refresh(componentPropertyB));
        assertThat(component.getProperties()).satisfiesExactly(property -> {
            assertThat(property.getGroupName()).isNull();
            assertThat(property.getPropertyName()).isEqualTo("foo");
            assertThat(property.getPropertyValue()).isEqualTo("bar");
            assertThat(property.getUuid()).isEqualTo(componentPropertyA.getUuid());
        });
    }

    @Test
    void informWithEmptyComponentAndServiceNameTest() throws Exception {
        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final byte[] bomBytes = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b80",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": ""
                    }
                  ],
                  "services": [
                    {
                      "name": ""
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(component -> assertThat(component.getName()).isEqualTo("-"));
        assertThat(qm.getAllServiceComponents(project))
                .satisfiesExactly(service -> assertThat(service.getName()).isEqualTo("-"));
    }

    @Test
    void informWithComponentOccurrencesTest() throws Exception {
        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "evidence": {
                        "occurrences": [
                          {
                            "location": "/foo/bar/baz"
                          },
                          {
                            "location": "/foo/bar.js",
                            "line": 5,
                            "offset": 666,
                            "symbol": "someSymbol"
                          }
                        ]
                      }
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(component -> assertThat(component.getOccurrences())
                        .satisfiesExactlyInAnyOrder(
                                occurrence -> {
                                    assertThat(occurrence.getLocation()).isEqualTo("/foo/bar/baz");
                                    assertThat(occurrence.getLine()).isNull();
                                    assertThat(occurrence.getOffset()).isNull();
                                    assertThat(occurrence.getSymbol()).isNull();
                                    assertThat(occurrence.getCreatedAt()).isNotNull();
                                },
                                occurrence -> {
                                    assertThat(occurrence.getLocation()).isEqualTo("/foo/bar.js");
                                    assertThat(occurrence.getLine()).isEqualTo(5);
                                    assertThat(occurrence.getOffset()).isEqualTo(666);
                                    assertThat(occurrence.getSymbol()).isEqualTo("someSymbol");
                                    assertThat(occurrence.getCreatedAt()).isNotNull();
                                }));
    }

    @Test
    void informWithExistingComponentOccurrencesAndBomWithComponentOccurrencesTest() throws Exception {
        final var project = new Project();
        project.setName("acme-license-app");
        qm.persist(project);

        final var existingComponent = new Component();
        existingComponent.setProject(project);
        existingComponent.setName("acme-lib");
        qm.persist(existingComponent);

        final var existingOccurrenceA = new ComponentOccurrence();
        existingOccurrenceA.setComponent(existingComponent);
        existingOccurrenceA.setLocation("/foo/bar/baz");
        qm.persist(existingOccurrenceA);

        final var existingOccurrenceB = new ComponentOccurrence();
        existingOccurrenceB.setComponent(existingComponent);
        existingOccurrenceB.setLocation("/foo/bar.js");
        existingOccurrenceB.setLine(5);
        existingOccurrenceB.setOffset(666);
        existingOccurrenceB.setSymbol("someSymbol");
        qm.persist(existingOccurrenceB);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "acme-lib",
                      "evidence": {
                        "occurrences": [
                          {
                            "location": "/foo/bar.js",
                            "line": 5,
                            "offset": 666,
                            "symbol": "someSymbol"
                          },
                          {
                            "location": "/foo.js",
                            "line": 666
                          }
                        ]
                      }
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        final var bomFileMetadata = storeBomFile(bomBytes);
        final var bomUploadToken = UUID.randomUUID();
        activity.execute(ctxMock, buildArg(project, bomFileMetadata, bomUploadToken));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(component -> assertThat(component.getOccurrences())
                        .satisfiesExactlyInAnyOrder(
                                occurrence -> {
                                    assertThat(occurrence.getId()).isEqualTo(existingOccurrenceB.getId());
                                    assertThat(occurrence.getLocation()).isEqualTo("/foo/bar.js");
                                    assertThat(occurrence.getLine()).isEqualTo(5);
                                    assertThat(occurrence.getOffset()).isEqualTo(666);
                                    assertThat(occurrence.getSymbol()).isEqualTo("someSymbol");
                                    assertThat(occurrence.getCreatedAt()).isNotNull();
                                },
                                occurrence -> {
                                    assertThat(occurrence.getLocation()).isEqualTo("/foo.js");
                                    assertThat(occurrence.getLine()).isEqualTo(666);
                                    assertThat(occurrence.getOffset()).isNull();
                                    assertThat(occurrence.getSymbol()).isNull();
                                    assertThat(occurrence.getCreatedAt()).isNotNull();
                                }));
    }

    @Test
    void shouldDeduplicateLicensesDuringImport() throws Exception {
        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "group": "com.acme",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "licenses": [
                        {
                          "license": {
                            "id": "MIT"
                          }
                        },
                        {
                          "license": {
                            "name": "MIT License"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        final Component component = qm.getAllComponents(project).stream()
                .filter(candidate -> "acme-lib".equals(candidate.getName()))
                .findFirst()
                .orElseThrow();

        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).hasSize(1);

        final ComponentLicenseDao.ComponentLicenseRow row = rows.getFirst();

        assertThat(row.licenseId()).isEqualTo(license.getId());
        assertThat(row.license()).isNull();
        assertThat(row.licenseExpression()).isNull();
        assertThat(row.ordinality()).isEqualTo(1L);
        assertThat(row.acknowledgement()).isEqualTo("DECLARED");
    }

    @Test
    void testMultipleLicensesDuringImport() throws Exception {
        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        final var license2 = new License();
        license2.setLicenseId("Apache-2.0");
        license2.setName("Apache 2.0 License");
        qm.persist(license2);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "group": "com.acme",
                      "name": "acme-lib",
                      "version": "1.0.0",
                      "licenses": [
                        {
                          "license": {
                            "id": "MIT"
                          }
                        },
                        {
                          "license": {
                            "id": "Apache-2.0"
                          }
                        }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        final List<Component> components = qm.getAllComponents(project);
        final Component component = components.getFirst();
        final List<ComponentLicenseDao.ComponentLicenseRow> rows =
                withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                        .getLicenseRows(List.of(component.getId()))
                        .get(component.getId()));

        assertThat(rows).hasSize(2);
        assertThat(rows)
                .satisfiesExactlyInAnyOrder(
                        row -> {
                            assertThat(row.componentId()).isEqualTo(component.getId());
                            assertThat(row.licenseId()).isEqualTo(license.getId());
                            assertThat(row.license()).isNull();
                            assertThat(row.licenseExpression()).isNull();
                            assertThat(row.ordinality()).isEqualTo(1L);
                            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
                        },
                        row -> {
                            assertThat(row.componentId()).isEqualTo(component.getId());
                            assertThat(row.licenseId()).isEqualTo(license2.getId());
                            assertThat(row.license()).isNull();
                            assertThat(row.licenseExpression()).isNull();
                            assertThat(row.ordinality()).isEqualTo(2L);
                            assertThat(row.acknowledgement()).isEqualTo("DECLARED");
                        });
    }

    @Test
    void shouldAttributeLicensesToComponentsSharingBomRef() throws Exception {
        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "dup",
                      "name": "a",
                      "version": "1",
                      "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "License A"}}]
                    },
                    {
                      "type": "library",
                      "bom-ref": "dup",
                      "name": "b",
                      "version": "1",
                      "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "License B"}}]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        assertThat(qm.getAllComponents(project))
                .hasSize(2)
                .allSatisfy(component -> assertThat(getLicenseRows(component.getId()))
                        .extracting(
                                ComponentLicenseDao.ComponentLicenseRow::licenseId,
                                ComponentLicenseDao.ComponentLicenseRow::license)
                        .containsExactly(
                                tuple(license.getId(), null),
                                tuple(null, component.getName().equals("a") ? "License A" : "License B")));
    }

    @Test
    void shouldImportLicensesOfComponentSharingBomRefWithService() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "bom-ref": "shared",
                      "name": "a",
                      "version": "1",
                      "licenses": [{"license": {"name": "License A"}}]
                    }
                  ],
                  "services": [
                    {
                      "bom-ref": "shared",
                      "name": "svc",
                      "version": "1"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        final Component component = qm.getAllComponents(project).getFirst();
        assertThat(getLicenseRows(component.getId()))
                .extracting(ComponentLicenseDao.ComponentLicenseRow::license)
                .containsExactly("License A");
    }

    @Test
    void shouldResolveLicenseNameSharedByLicensesToLowestLicenseId() throws Exception {
        // Two licenses sharing a name, with the alphabetically later license ID persisted first.
        final var laterLicense = new License();
        laterLicense.setLicenseId("ZZZ-1.0");
        laterLicense.setName("Shared Name");
        qm.persist(laterLicense);
        final var earlierLicense = new License();
        earlierLicense.setLicenseId("AAA-1.0");
        earlierLicense.setName("Shared Name");
        qm.persist(earlierLicense);
        final var mitLicense = new License();
        mitLicense.setLicenseId("MIT");
        mitLicense.setName("MIT License");
        qm.persist(mitLicense);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "a",
                      "version": "1",
                      "licenses": [{"license": {"name": "Shared Name"}}]
                    },
                    {
                      "type": "library",
                      "name": "b",
                      "version": "1",
                      "licenses": [{"license": {"id": "NOT-A-LICENSE", "name": "MIT License"}}]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();
        qm.getPersistenceManager().evictAll();

        assertThat(qm.getAllComponents(project))
                .satisfiesExactly(
                        component -> {
                            assertThat(component.getName()).isEqualTo("a");
                            assertThat(component.getResolvedLicense().getId()).isEqualTo(earlierLicense.getId());
                            assertThat(getLicenseRows(component.getId()))
                                    .extracting(ComponentLicenseDao.ComponentLicenseRow::licenseId)
                                    .containsExactly(earlierLicense.getId());
                        },
                        component -> {
                            assertThat(component.getName()).isEqualTo("b");
                            assertThat(component.getResolvedLicense().getId()).isEqualTo(mitLicense.getId());
                            assertThat(getLicenseRows(component.getId()))
                                    .extracting(ComponentLicenseDao.ComponentLicenseRow::licenseId)
                                    .containsExactly(mitLicense.getId());
                        });
    }

    @Test
    void shouldImportExpressionMatchingMultipleLicenseCandidates() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.7",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "a",
                      "version": "1",
                      "licenses": [
                        {"license": {"id": "MIT", "name": "Custom MIT"}},
                        {"expression": "MIT"}
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        final Component component = qm.getAllComponents(project).getFirst();
        assertThat(getLicenseRows(component.getId()))
                .extracting(
                        ComponentLicenseDao.ComponentLicenseRow::license,
                        ComponentLicenseDao.ComponentLicenseRow::licenseExpression)
                .containsExactly(tuple("Custom MIT", "MIT"), tuple("MIT", null));
    }

    @Test
    void shouldOnlyWriteChangedLicenseRows() throws Exception {
        final var mitLicense = new License();
        mitLicense.setLicenseId("MIT");
        mitLicense.setName("MIT License");
        qm.persist(mitLicense);
        final var apacheLicense = new License();
        apacheLicense.setLicenseId("Apache-2.0");
        apacheLicense.setName("Apache License 2.0");
        qm.persist(apacheLicense);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final String bomTemplate = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "a",
                      "version": "1",
                      "licenses": %s
                    }
                  ]
                }
                """;

        activity.execute(
                ctxMock,
                buildArg(
                        project,
                        storeBomFile(bomTemplate
                                .formatted("[{\"license\": {\"id\": \"MIT\"}}]")
                                .getBytes(StandardCharsets.UTF_8)),
                        UUID.randomUUID()));
        final List<String> rowVersionsBefore = getLicenseRowVersions();

        activity.execute(
                ctxMock,
                buildArg(
                        project,
                        storeBomFile(bomTemplate
                                .formatted(
                                        "[{\"license\": {\"id\": \"MIT\"}}, {\"license\": {\"id\": \"Apache-2.0\"}}]")
                                .getBytes(StandardCharsets.UTF_8)),
                        UUID.randomUUID()));

        assertThat(rowVersionsBefore).hasSize(1);
        assertThat(getLicenseRowVersions()).hasSize(2).startsWith(rowVersionsBefore.getFirst());
    }

    @Test
    void shouldUseUnresolvableLicenseIdAsLicenseName() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "a",
                      "version": "1",
                      "licenses": [{"license": {"id": "Foo-1.0", "url": "https://example.com/foo"}}]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();
        qm.getPersistenceManager().evictAll();

        final Component component = qm.getAllComponents(project).getFirst();
        assertThat(component.getResolvedLicense()).isNull();
        assertThat(component.getLicense()).isEqualTo("Foo-1.0");
        assertThat(component.getLicenseUrl()).isEqualTo("https://example.com/foo");
        assertThat(getLicenseRows(component.getId()))
                .extracting(ComponentLicenseDao.ComponentLicenseRow::license)
                .containsExactly("Foo-1.0");
    }

    private static List<ComponentLicenseDao.ComponentLicenseRow> getLicenseRows(long componentId) {
        return withJdbiHandle(handle -> handle.attach(ComponentLicenseDao.class)
                .getLicenseRows(List.of(componentId))
                .getOrDefault(componentId, List.of()));
    }

    private static List<String> getLicenseRowVersions() {
        return withJdbiHandle(
                handle -> handle.createQuery("""
                        SELECT CAST(xmin AS TEXT)
                          FROM "COMPONENTLICENSES"
                         ORDER BY "COMPONENT_ID", "ORDINALITY"
                        """).mapTo(String.class).list());
    }

    private static List<String> getRowVersions(@CompileTimeConstant String table, long projectId) {
        return withJdbiHandle(handle -> handle.createQuery(/* language=SQL */ """
                        SELECT CAST(xmin AS TEXT)
                          FROM "%s"
                         WHERE "PROJECT_ID" = :projectId
                         ORDER BY "ID"
                        """.formatted(table))
                .bind("projectId", projectId)
                .mapTo(String.class)
                .list());
    }

    private void assertBomProcessedNotification() throws Exception {
        try {
            assertThat(getNotificationOutbox())
                    .anySatisfy(
                            notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_BOM_PROCESSED));
        } catch (AssertionError e) {
            final Optional<Notification> optionalNotification = getNotificationOutbox().stream()
                    .filter(notification -> notification.getGroup() == GROUP_BOM_PROCESSING_FAILED)
                    .findAny();
            if (optionalNotification.isEmpty()) {
                throw e;
            }

            final var subject = optionalNotification.get().getSubject().unpack(BomProcessingFailedSubject.class);
            fail("Expected BOM processing to succeed, but it failed due to: %s", subject.getCause());
        }
    }

    @Test
    void shouldClearOlderRetainedBomFilesWithLatestOnlyRetention() throws Exception {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final FileMetadata firstBomFile = storeBomFile("bom-1.xml");
        activity.execute(ctxMock, buildRetainedArg(project, firstBomFile));
        final FileMetadata secondBomFile = storeBomFile("bom-1.xml");
        activity.execute(ctxMock, buildRetainedArg(project, secondBomFile));

        assertThat(getOriginalFileMetadataOfBoms(project)).containsExactly(null, secondBomFile.toByteArray());
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(firstBomFile));
        try (final var ignored = fileStorage.get(secondBomFile)) {}
    }

    @Test
    void shouldClearOlderRetainedBomFilesWhenImportIsNotRetained() throws Exception {
        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final FileMetadata firstBomFile = storeBomFile("bom-1.xml");
        activity.execute(ctxMock, buildRetainedArg(project, firstBomFile));
        final FileMetadata secondBomFile = storeBomFile("bom-1.xml");
        activity.execute(ctxMock, buildArg(project, secondBomFile, UUID.randomUUID()));

        assertThat(getOriginalFileMetadataOfBoms(project)).containsExactly(null, null);
        assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> fileStorage.get(firstBomFile));
    }

    private FileMetadata storeBomFile(final String testFileName) throws Exception {
        final Path bomFilePath =
                Paths.get(resourceToURL("/unit/" + testFileName).toURI());

        try (final var fileInputStream = Files.newInputStream(bomFilePath)) {
            return fileStorage.store(
                    "test/%s-%s".formatted(ImportBomActivityTest.class.getSimpleName(), UUID.randomUUID()),
                    fileInputStream);
        }
    }

    private FileMetadata storeBomFile(final byte[] bomBytes) throws Exception {
        return fileStorage.store(
                "test/%s-%s".formatted(ImportBomActivityTest.class.getSimpleName(), UUID.randomUUID()),
                new ByteArrayInputStream(bomBytes));
    }

    private static String packageMetadataResolutionStatusForPurl(String purl) {
        return withJdbiHandle(handle -> handle.createQuery("""
                        SELECT "STATUS"
                          FROM "PACKAGE_METADATA_RESOLUTION"
                         WHERE "PURL" = :purl
                        """)
                .bind("purl", purl)
                .mapTo(String.class)
                .findOne()
                .orElse(null));
    }

    public record BomRow(
            String bomFormat, String specVersion, Integer bomVersion, String serialNumber, Date generated) {}


    @Test
    void shouldNotMergeDirectDependenciesFromIdentitySharedComponents() throws Exception {
        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        // Hierarchical BOM with two applications sharing the same component identity
        // ("Microsoft.IdentityModel.Tokens 8.16.0") but depending on different versions
        // of System.Text.Json. Each application component must keep its own direct
        // dependencies; identity-shared components must NOT have their edges merged.
        final byte[] bomBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.5",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "name": "acme-app",
                      "version": "1.0",
                      "bom-ref": "acme-app",
                      "components": [
                        {
                          "type": "application",
                          "name": "App A",
                          "version": "1.0",
                          "bom-ref": "app-a",
                          "components": [
                            {
                              "type": "library",
                              "name": "Microsoft.IdentityModel.Tokens",
                              "version": "8.16.0",
                              "purl": "pkg:nuget/Microsoft.IdentityModel.Tokens@8.16.0",
                              "bom-ref": "lib-identity-tokens",
                              "components": [
                                {
                                  "type": "library",
                                  "name": "System.Text.Json",
                                  "version": "10.0.3",
                                  "purl": "pkg:nuget/System.Text.Json@10.0.3",
                                  "bom-ref": "lib-stj-10-0-3"
                                }
                              ]
                            }
                          ]
                        },
                        {
                          "type": "application",
                          "name": "App B",
                          "version": "1.0",
                          "bom-ref": "app-b",
                          "components": [
                            {
                              "type": "library",
                              "name": "Microsoft.IdentityModel.Tokens",
                              "version": "8.16.0",
                              "purl": "pkg:nuget/Microsoft.IdentityModel.Tokens@8.16.0",
                              "bom-ref": "lib-identity-tokens-b",
                              "components": [
                                {
                                  "type": "library",
                                  "name": "System.Text.Json",
                                  "version": "10.0.16",
                                  "purl": "pkg:nuget/System.Text.Json@10.0.16",
                                  "bom-ref": "lib-stj-10-0-16"
                                }
                              ]
                            }
                          ]
                        }
                      ]
                    }
                  },
                  "dependencies": [
                    {
                      "ref": "acme-app",
                      "dependsOn": ["app-a", "app-b"]
                    },
                    {
                      "ref": "app-a",
                      "dependsOn": ["lib-identity-tokens"]
                    },
                    {
                      "ref": "lib-identity-tokens",
                      "dependsOn": ["lib-stj-10-0-3"]
                    },
                    {
                      "ref": "app-b",
                      "dependsOn": ["lib-identity-tokens-b"]
                    },
                    {
                      "ref": "lib-identity-tokens-b",
                      "dependsOn": ["lib-stj-10-0-16"]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        activity.execute(ctxMock, buildArg(project, storeBomFile(bomBytes), UUID.randomUUID()));
        assertBomProcessedNotification();

        qm.getPersistenceManager().evictAll();

        // Microsoft.IdentityModel.Tokens is de-duplicated into a single component.
        // It must retain only the direct dependencies of its OWN bom-ref
        // (lib-identity-tokens -> lib-stj-10-0-3), NOT merge App B's edges.
        final var tokens = qm.getAllComponents(project).stream()
                .filter(c -> c.getName().equals("Microsoft.IdentityModel.Tokens"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Microsoft.IdentityModel.Tokens not found"));
        final var directDependencies = Json.createReader(new StringReader(tokens.getDirectDependencies())).readArray();
        final List<String> directDependencyVersions = directDependencies.stream()
                .map(value -> ((JsonObject) value).getString("uuid"))
                .map(uuid -> qm.getObjectByUuid(Component.class, UUID.fromString(uuid)).getVersion())
                .toList();
        assertThat(directDependencyVersions)
                .containsExactlyInAnyOrder("10.0.3");
    }

    private static List<BomRow> getBoms(Project project) {
        return withJdbiHandle(handle -> handle.createQuery("""
                        SELECT "BOM_FORMAT"
                             , "SPEC_VERSION"
                             , "BOM_VERSION"
                             , "SERIAL_NUMBER"
                             , "GENERATED"
                          FROM "BOM"
                         WHERE "PROJECT_ID" = :projectId
                        """)
                .bind("projectId", project.getId())
                .map(ConstructorMapper.of(BomRow.class))
                .list());
    }
}


