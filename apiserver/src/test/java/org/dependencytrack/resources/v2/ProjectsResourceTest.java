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

import com.github.packageurl.PackageURL;
import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.metrics.ProjectMetrics;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentOccurrence;
import org.dependencytrack.model.License;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ProjectCollectionLogic;
import org.dependencytrack.model.Scope;
import org.dependencytrack.model.ServiceComponent;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.persistence.jdbi.MetricsTestDao;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadata;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadataDao;
import org.dependencytrack.pkgmetadata.PackageMetadata;
import org.dependencytrack.pkgmetadata.PackageMetadataDao;
import org.glassfish.hk2.utilities.binding.AbstractBinder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.Mockito;

import jakarta.json.JsonObject;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.Response;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.resources.v2.OpenApiValidationClientResponseFilter.DISABLE_OPENAPI_VALIDATION;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

public class ProjectsResourceTest extends ResourceTest {

    private static final FileStorage FILE_STORAGE_MOCK = mock(FileStorage.class);

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(new ResourceConfig().register(new AbstractBinder() {
        @Override
        protected void configure() {
            bind(FILE_STORAGE_MOCK).to(FileStorage.class);
        }
    }));

    @AfterEach
    void afterEach() {
        Mockito.reset(FILE_STORAGE_MOCK);
    }

    @Test
    public void listProjectComponents() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        var project = prepareProject();

        Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("limit", 2)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject responseJson = parseJsonObject(response);
        assertThatJson(responseJson.toString()).isEqualTo(/* language=JSON */ """
                {
                  "items" : [ {
                        "name" : "component-name",
                        "version" : "1.0",
                        "group" : "component-group",
                        "purl" : "pkg:maven/foo/bar@1.0",
                        "internal" : false,
                        "hashes": {
                              "md5": "hash-md5"
                        },
                        "uuid" : "${json-unit.any-string}"
                      }, {
                        "name" : "component-name",
                        "version" : "2.0",
                        "group" : "component-group",
                        "purl" : "pkg:maven/foo/bar@2.0",
                        "internal" : false,
                        "scope": "REQUIRED",
                        "resolved_license" : {
                              "name" : "MIT License",
                              "license_id" : "MIT",
                              "uuid" : "${json-unit.any-string}",
                              "osi_approved" : false,
                              "fsf_libre" : false,
                              "custom_license" : false
                        },
                        "uuid" : "${json-unit.any-string}"
                      }
                  ],
                  "next_page_token": "${json-unit.any-string}",
                  "total": {
                    "count": 3,
                    "type": "EXACT"
                  }
                }
                """);

        final String nextPageToken = responseJson.getString("next_page_token");

        response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("limit", 2)
                .queryParam("page_token", nextPageToken)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "items" : [ {
                       "name" : "component-name",
                       "version" : "3.0",
                       "group" : "component-group",
                       "purl" : "pkg:maven/foo/bar@3.0",
                       "internal" : false,
                       "license" : "Public Domain",
                       "uuid" : "${json-unit.any-string}"
                      }
                  ],
                  "total": {
                    "count": 3,
                    "type": "EXACT"
                  }
                }
                """);
    }

    @Test
    public void shouldFilterProjectComponentsBySearchText() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var libA = new Component();
        libA.setProject(project);
        libA.setGroup("org.acme");
        libA.setName("widget-core");
        qm.persist(libA);

        final var libB = new Component();
        libB.setProject(project);
        libB.setGroup("com.example");
        libB.setName("gadget");
        qm.persist(libB);

        final var libC = new Component();
        libC.setProject(project);
        libC.setGroup("com.example");
        libC.setName("WIDGET-ui");
        qm.persist(libC);

        final Response nameMatch = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("q", "widget")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(nameMatch.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(nameMatch))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("widget-core", "WIDGET-ui");

        final Response groupMatch = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("q", "ACME")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(groupMatch.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(groupMatch))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("widget-core");
    }

    @Test
    public void listProjectComponentsShouldNotMatchUnderscoreAsWildcard() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var literal = new Component();
        literal.setProject(project);
        literal.setName("lib_foo");
        qm.persist(literal);

        final var wildcardMatch = new Component();
        wildcardMatch.setProject(project);
        wildcardMatch.setName("libxfoo");
        qm.persist(wildcardMatch);

        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("q", "lib_foo")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("lib_foo");
    }

    @Test
    public void listProjectComponentsShouldNotMatchPercentAsWildcard() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var literal = new Component();
        literal.setProject(project);
        literal.setName("lib%foo");
        qm.persist(literal);

        final var other = new Component();
        other.setProject(project);
        other.setName("libbarfoo");
        qm.persist(other);

        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("q", "lib%foo")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("lib%foo");
    }

    @Test
    public void listProjectComponentsShouldNotDropRowsWhenPagingOverNullSortValues() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        // Create 6 components, the first 3 with non-null group, the last 3 with null group.
        final var expectedNames = new java.util.ArrayList<String>();
        for (int i = 0; i < 3; i++) {
            final var c = new Component();
            c.setProject(project);
            c.setName("c-with-group-" + i);
            c.setGroup("group-" + i);
            qm.persist(c);
            expectedNames.add(c.getName());
        }
        for (int i = 0; i < 3; i++) {
            final var c = new Component();
            c.setProject(project);
            c.setName("c-without-group-" + i);
            qm.persist(c);
            expectedNames.add(c.getName());
        }

        final java.util.List<String> collected = new java.util.ArrayList<>();
        String pageToken = null;
        do {
            var target = jersey.target("/projects/" + project.getUuid() + "/components")
                    .queryParam("sort_by", "group")
                    .queryParam("sort_direction", "ASC")
                    .queryParam("limit", 2);
            if (pageToken != null) {
                target = target.queryParam("page_token", pageToken);
            }
            final Response response = target.request().header(X_API_KEY, apiKey).get();
            assertThat(response.getStatus()).isEqualTo(200);
            final JsonObject body = parseJsonObject(response);
            body.getJsonArray("items")
                    .forEach(v -> collected.add(v.asJsonObject().getString("name")));
            pageToken = body.containsKey("next_page_token") ? body.getString("next_page_token") : null;
        } while (pageToken != null);

        assertThat(collected).containsExactlyInAnyOrderElementsOf(expectedNames);
    }

    @Test
    public void listProjectComponentsDescByLastInheritedRiskScoreShouldIncludeNullScores() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        // 4 components with null risk score, 2 with non-null scores.
        final var expectedNames = new java.util.ArrayList<String>();
        for (int i = 0; i < 4; i++) {
            final var c = new Component();
            c.setProject(project);
            c.setName("null-score-" + i);
            qm.persist(c);
            expectedNames.add(c.getName());
        }
        for (int i = 0; i < 2; i++) {
            final var c = new Component();
            c.setProject(project);
            c.setName("score-" + i);
            c.setLastInheritedRiskScore((double) (i + 1));
            qm.persist(c);
            expectedNames.add(c.getName());
        }

        final java.util.List<String> collected = new java.util.ArrayList<>();
        String pageToken = null;
        do {
            var target = jersey.target("/projects/" + project.getUuid() + "/components")
                    .queryParam("sort_by", "last_inherited_risk_score")
                    .queryParam("sort_direction", "DESC")
                    .queryParam("limit", 2);
            if (pageToken != null) {
                target = target.queryParam("page_token", pageToken);
            }
            final Response response = target.request().header(X_API_KEY, apiKey).get();
            assertThat(response.getStatus()).isEqualTo(200);
            final JsonObject body = parseJsonObject(response);
            body.getJsonArray("items")
                    .forEach(v -> collected.add(v.asJsonObject().getString("name")));
            pageToken = body.containsKey("next_page_token") ? body.getString("next_page_token") : null;
        } while (pageToken != null);

        assertThat(collected).containsExactlyInAnyOrderElementsOf(expectedNames);
        // DESC NULLS FIRST: all null-score components appear before any scored components.
        final int lastNullIdx = collected.lastIndexOf("null-score-3");
        final int firstScoredIdx = Math.min(collected.indexOf("score-0"), collected.indexOf("score-1"));
        assertThat(firstScoredIdx).isGreaterThan(lastNullIdx);
    }

    @Test
    public void listProjectComponentsSortByPublishedAtAscTest() throws Exception {
        final Project project = preparePublishedAtFixture();
        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("limit", 10)
                .queryParam("sort_by", "package_artifact_metadata.published_at")
                .queryParam("sort_direction", "ASC")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"old\", \"new\", \"unresolved\"]");
    }

    @Test
    public void listProjectComponentsSortByPublishedAtDescTest() throws Exception {
        final Project project = preparePublishedAtFixture();
        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("limit", 10)
                .queryParam("sort_by", "package_artifact_metadata.published_at")
                .queryParam("sort_direction", "DESC")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"new\", \"old\", \"unresolved\"]");
    }

    private Project preparePublishedAtFixture() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("p", null, "1.0", null, null, null, null, false);

        final var compOld = new Component();
        compOld.setProject(project);
        compOld.setName("old");
        compOld.setPurl(new PackageURL("maven", "test", "old", "1.0", null, null));
        qm.createComponent(compOld, false);

        final var compNew = new Component();
        compNew.setProject(project);
        compNew.setName("new");
        compNew.setPurl(new PackageURL("maven", "test", "new", "1.0", null, null));
        qm.createComponent(compNew, false);

        final var compUnresolved = new Component();
        compUnresolved.setProject(project);
        compUnresolved.setName("unresolved");
        compUnresolved.setPurl(new PackageURL("maven", "test", "unresolved", "1.0", null, null));
        qm.createComponent(compUnresolved, false);

        final Instant resolvedAt = Instant.ofEpochMilli(1_700_000_000_000L);
        final var oldPackagePurl = new PackageURL("maven", "test", "old", null, null, null);
        final var newPackagePurl = new PackageURL("maven", "test", "new", null, null, null);
        useJdbiHandle(handle -> new PackageMetadataDao(handle)
                .upsertAll(java.util.List.of(
                        new PackageMetadata(oldPackagePurl, null, null, resolvedAt, null, null),
                        new PackageMetadata(newPackagePurl, null, null, resolvedAt, null, null))));
        useJdbiHandle(handle -> new PackageArtifactMetadataDao(handle)
                .upsertAll(java.util.List.of(
                        new PackageArtifactMetadata(
                                new PackageURL("maven", "test", "old", "1.0", null, null),
                                oldPackagePurl,
                                null,
                                null,
                                null,
                                null,
                                Instant.ofEpochMilli(1_500_000_000_000L),
                                null,
                                "central",
                                resolvedAt),
                        new PackageArtifactMetadata(
                                new PackageURL("maven", "test", "new", "1.0", null, null),
                                newPackagePurl,
                                null,
                                null,
                                null,
                                null,
                                Instant.ofEpochMilli(1_700_000_000_000L),
                                null,
                                "central",
                                resolvedAt))));
        return project;
    }

    @Test
    public void listProjectComponentsShouldExpandOccurrenceCountTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        final var occurrenceA = new ComponentOccurrence();
        occurrenceA.setComponent(component);
        occurrenceA.setLocation("/foo/bar/baz");
        qm.persist(occurrenceA);

        final var occurrenceB = new ComponentOccurrence();
        occurrenceB.setComponent(component);
        occurrenceB.setLocation("/foo/qux");
        qm.persist(occurrenceB);

        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("expand", "occurrence_count")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].occurrence_count")
                .isArray()
                .containsExactly(2);
    }

    @Test
    public void listProjectComponentsWithAclEnabledTest() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        // Create project and give access to current principal's team.
        final Project accessProject = qm.createProject("acme-app-a", null, "1.0.0", null, null, null, null, false);
        accessProject.addAccessTeam(team);

        // Create a second project that the current principal has no access to.
        final Project noAccessProject = qm.createProject("acme-app-b", null, "2.0.0", null, null, null, null, false);

        Response response = jersey.target("/projects/" + accessProject.getUuid() + "/components")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        Assertions.assertEquals(200, response.getStatus(), 0);

        response = jersey.target("/projects/" + noAccessProject.getUuid() + "/components")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        Assertions.assertEquals(403, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "title" : "Project access denied",
                  "detail" : "Access to the requested project is forbidden",
                  "type" : "about:blank",
                  "status" : 403
                }
                """);
    }

    @Test
    public void listComponentsForProjectNotFoundTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        Response response = jersey.target("/projects/" + UUID.randomUUID() + "/components")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        Assertions.assertEquals(404, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type":"about:blank",
                  "status": 404,
                  "title": "Not Found",
                  "detail": "The requested resource could not be found."
                }
                """);
    }

    @Test
    public void shouldReturn400WhenSortByFieldIsNotSupportedForListProjectComponents() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var project = prepareProject();

        final Response response = jersey.target("/projects/" + project.getUuid() + "/components")
                .queryParam("sort_by", "invalid_field")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "/problems/invalid-sort-field",
                  "status": 400,
                  "title": "Invalid sort field",
                  "detail": "Sorting by field 'invalid_field' is not supported",
                  "invalid_field": "invalid_field",
                  "supported_fields": ["name", "group", "last_inherited_risk_score", "package_artifact_metadata.published_at"]
                }
                """);
    }

    @Test
    public void listProjectsPaginationAndSortingTest() {
        prepareListProjectsFixture();

        Response response = jersey.target("/projects")
                .queryParam("limit", 2)
                .queryParam("sort_by", "name")
                .queryParam("sort_direction", "DESC")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject firstPage = parseJsonObject(response);
        assertThatJson(firstPage.toString())
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"gamma-app\", \"beta-app\"]");
        assertThatJson(firstPage.toString()).inPath("$.total.count").isEqualTo(3);
        assertThat(firstPage.containsKey("next_page_token")).isTrue();

        response = jersey.target("/projects")
                .queryParam("limit", 2)
                .queryParam("page_token", firstPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"alpha-app\"]");
    }

    @Test
    public void listProjectsPaginationByTimestampTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var oldest = new Project();
        oldest.setName("oldest");
        oldest.setLastBomImport(new Date(1_600_000_000_000L));
        qm.persist(oldest);

        final var newest = new Project();
        newest.setName("newest");
        newest.setLastBomImport(new Date(1_700_000_000_000L));
        qm.persist(newest);

        final var withoutTimestamp = new Project();
        withoutTimestamp.setName("without-timestamp");
        qm.persist(withoutTimestamp);

        Response response = jersey.target("/projects")
                .queryParam("limit", 1)
                .queryParam("sort_by", "last_bom_import")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject firstPage = parseJsonObject(response);
        assertThatJson(firstPage.toString()).inPath("$.items[*].name").isEqualTo("[\"oldest\"]");

        response = jersey.target("/projects")
                .queryParam("limit", 1)
                .queryParam("page_token", firstPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject secondPage = parseJsonObject(response);
        assertThatJson(secondPage.toString()).inPath("$.items[*].name").isEqualTo("[\"newest\"]");

        response = jersey.target("/projects")
                .queryParam("limit", 1)
                .queryParam("page_token", secondPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).inPath("$.items[*].name").isEqualTo("[\"without-timestamp\"]");
    }

    @Test
    public void listProjectsSortByLastInheritedRiskScoreIncludingCollectionsTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var projectA = new Project();
        projectA.setName("acme-app-a");
        projectA.setLastInheritedRiskScore(10.0);
        qm.persist(projectA);

        final var collection = new Project();
        collection.setName("acme-app-collection");
        collection.setCollectionLogic(ProjectCollectionLogic.AGGREGATE_DIRECT_CHILDREN);
        qm.createProject(collection, List.of(), false);

        final var child = new Project();
        child.setName("acme-app-child");
        child.setParent(collection);
        child.setLastInheritedRiskScore(6.0);
        qm.persist(child);

        final var projectD = new Project();
        projectD.setName("acme-app-d");
        projectD.setLastInheritedRiskScore(5.0);
        qm.persist(projectD);

        useJdbiHandle(handle -> {
            final var testDao = handle.attach(MetricsTestDao.class);
            final LocalDate today = LocalDate.now(ZoneOffset.UTC);
            testDao.createMetricsPartitionsForDate("PROJECTMETRICS", today);
            final Instant now = Instant.now();

            final var childMetrics = new ProjectMetrics();
            childMetrics.setProjectId(child.getId());
            childMetrics.setInheritedRiskScore(7.0);
            childMetrics.setFirstOccurrence(Date.from(now));
            childMetrics.setLastOccurrence(Date.from(now));
            testDao.createProjectMetrics(childMetrics);
        });

        Response response = jersey.target("/projects")
                .queryParam("limit", 2)
                .queryParam("sort_by", "last_inherited_risk_score")
                .queryParam("sort_direction", "DESC")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject firstPage = parseJsonObject(response);
        assertThatJson(firstPage.toString())
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"acme-app-a\", \"acme-app-collection\"]");
        assertThatJson(firstPage.toString())
                .inPath("$.items[*].last_inherited_risk_score")
                .isEqualTo(/* language=JSON */ "[10.0, 7.0]");
        assertThat(firstPage.containsKey("next_page_token")).isTrue();

        response = jersey.target("/projects")
                .queryParam("limit", 2)
                .queryParam("page_token", firstPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject secondPage = parseJsonObject(response);
        assertThatJson(secondPage.toString())
                .inPath("$.items[*].name")
                .isEqualTo(/* language=JSON */ "[\"acme-app-child\", \"acme-app-d\"]");
        assertThatJson(secondPage.toString())
                .inPath("$.items[*].last_inherited_risk_score")
                .isEqualTo(/* language=JSON */ "[6.0, 5.0]");
        assertThat(secondPage.containsKey("next_page_token")).isFalse();
    }

    @Test
    public void listProjectsFiltersTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var root = new Project();
        root.setName("alpha-app");
        root.setVersion("1.0.0");
        qm.persist(root);
        qm.bind(root, List.of(qm.createTag("foo")));

        final var child = new Project();
        child.setName("beta-app");
        child.setVersion("2.0.0");
        child.setParent(root);
        qm.persist(child);
        qm.bind(child, List.of(qm.createTag("foo"), qm.createTag("bar")));

        final var inactive = new Project();
        inactive.setName("gamma-app");
        inactive.setInactiveSince(new Date());
        qm.persist(inactive);

        final var imported = new Project();
        imported.setName("delta-app");
        imported.setLastBomImport(new Date(1_600_000_000_000L));
        qm.persist(imported);

        final var recentImport = new Project();
        recentImport.setName("epsilon-app");
        recentImport.setLastBomImport(new Date(1_700_000_000_000L));
        qm.persist(recentImport);

        final var teamProject = new Project();
        teamProject.setName("team-app");
        teamProject.addAccessTeam(team);
        qm.persist(teamProject);

        final var latestProject = new Project();
        latestProject.setName("latest-app");
        latestProject.setIsLatest(true);
        qm.persist(latestProject);

        final var nonLatestProject = new Project();
        nonLatestProject.setName("stale-app");
        nonLatestProject.setIsLatest(false);
        qm.persist(nonLatestProject);

        Response response = jersey.target("/projects")
                .queryParam("name_contains", "beta")
                .queryParam("version_contains", "2.0")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("beta-app");

        response = jersey.target("/projects")
                .queryParam("tags_all", "foo", "bar")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("beta-app");

        response = jersey.target("/projects")
                .queryParam("state", "INACTIVE")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("gamma-app");

        response = jersey.target("/projects")
                .queryParam("only_root", true)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder(
                        "alpha-app", "gamma-app", "delta-app", "epsilon-app", "latest-app", "stale-app", "team-app");

        response = jersey.target("/projects")
                .queryParam("parent_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("beta-app");

        response = jersey.target("/projects")
                .queryParam("ancestor_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("beta-app");

        response = jersey.target("/projects")
                .queryParam("last_bom_import_since", 1_600_000_000_000L)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("delta-app", "epsilon-app");

        response = jersey.target("/projects")
                .queryParam("last_bom_import_since", 1_600_000_000_000L)
                .queryParam("last_bom_import_before", 1_650_000_000_000L)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("delta-app");

        response = jersey.target("/projects")
                .queryParam("teams_any", "Test Users")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("team-app");

        final var otherTeam = qm.createTeam("Other Team");
        final var otherTeamProject = new Project();
        otherTeamProject.setName("other-team-app");
        otherTeamProject.addAccessTeam(otherTeam);
        qm.persist(otherTeamProject);

        response = jersey.target("/projects")
                .queryParam("teams_any", "test users", "OTHER TEAM")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("team-app", "other-team-app");

        final var bothTeamsProject = new Project();
        bothTeamsProject.setName("both-teams-app");
        bothTeamsProject.addAccessTeam(team);
        bothTeamsProject.addAccessTeam(otherTeam);
        qm.persist(bothTeamsProject);

        response = jersey.target("/projects")
                .queryParam("teams_any", "Test Users", "Other Team")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("team-app", "other-team-app", "both-teams-app");

        response = jersey.target("/projects")
                .queryParam("is_latest", true)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("latest-app");

        response = jersey.target("/projects")
                .queryParam("is_latest", false)
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .contains("stale-app");

        response = jersey.target("/projects")
                .queryParam("state", "ACTIVE")
                .queryParam("name_contains", "alpha")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("alpha-app");
    }

    @Test
    public void listProjectsClassifierFilterTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var applicationProject = new Project();
        applicationProject.setName("application-app");
        applicationProject.setClassifier(Classifier.APPLICATION);
        qm.persist(applicationProject);

        final var libraryProject = new Project();
        libraryProject.setName("library-app");
        libraryProject.setClassifier(Classifier.LIBRARY);
        qm.persist(libraryProject);

        final var containerProject = new Project();
        containerProject.setName("container-app");
        containerProject.setClassifier(Classifier.CONTAINER);
        qm.persist(containerProject);

        Response response = jersey.target("/projects")
                .queryParam("classifier", "APPLICATION")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("application-app");

        response = jersey.target("/projects")
                .queryParam("classifier", "LIBRARY", "CONTAINER")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("library-app", "container-app");

        response = jersey.target("/projects")
                .queryParam("classifier", "FRAMEWORK")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .isEmpty();

        response = jersey.target("/projects")
                .queryParam("classifier", "LIBRARY")
                .queryParam("name_contains", "library")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("library-app");

        response = jersey.target("/projects")
                .queryParam("classifier", "invalid")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(400);
    }

    @Test
    public void shouldReturn400WhenSortByFieldIsNotSupportedForListProjects() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target("/projects")
                .queryParam("sort_by", "invalid_field")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeaderString("Content-Type")).isEqualTo("application/problem+json");
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "/problems/invalid-sort-field",
                  "status": 400,
                  "title": "Invalid sort field",
                  "detail": "Sorting by field 'invalid_field' is not supported",
                  "invalid_field": "invalid_field",
                  "supported_fields": ["name", "group", "version", "classifier", "last_bom_import", "last_inherited_risk_score"]
                }
                """);
    }

    @Test
    public void listProjectsTreeViewFieldsTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var parent = new Project();
        parent.setName("collection-app");
        parent.setCollectionLogic(ProjectCollectionLogic.AGGREGATE_DIRECT_CHILDREN);
        parent.setLastBomImport(new Date(1_700_000_000_000L));
        parent.setLastBomImportFormat("CycloneDX");
        parent.addAccessTeam(team);
        qm.persist(parent);

        final var child = new Project();
        child.setName("child-app");
        child.setParent(parent);
        qm.persist(child);
        useJdbiHandle(handle -> {
            final var testDao = handle.attach(MetricsTestDao.class);
            final Instant now = Instant.now();
            testDao.createMetricsPartitionsForDate("PROJECTMETRICS", LocalDate.now(ZoneOffset.UTC));
            final var childMetrics = new ProjectMetrics();
            childMetrics.setProjectId(child.getId());
            childMetrics.setComponents(4);
            childMetrics.setVulnerableComponents(2);
            childMetrics.setKev(1);
            childMetrics.setFirstOccurrence(Date.from(now));
            childMetrics.setLastOccurrence(Date.from(now));
            testDao.createProjectMetrics(childMetrics);
        });

        Response response = jersey.target("/projects")
                .queryParam("name_contains", "collection")
                .queryParam("expand", "metrics", "teams")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String parentBody = getPlainTextBody(response);
        assertThatJson(parentBody).inPath("$.items[0].name").isEqualTo("collection-app");
        assertThatJson(parentBody).inPath("$.items[0].has_children").isEqualTo(true);
        assertThatJson(parentBody).inPath("$.items[0].state").isEqualTo("ACTIVE");
        assertThatJson(parentBody).inPath("$.items[0].last_bom_import_format").isEqualTo("CycloneDX");
        assertThatJson(parentBody).inPath("$.items[0].collection_logic").isEqualTo("AGGREGATE_DIRECT_CHILDREN");
        assertThatJson(parentBody).inPath("$.items[0].teams[0]").isEqualTo("Test Users");
        assertThatJson(parentBody).inPath("$.items[0].metrics").isObject();
        assertThatJson(parentBody).inPath("$.items[0].metrics.components").isEqualTo(4);
        assertThatJson(parentBody)
                .inPath("$.items[0].metrics.vulnerable_components")
                .isEqualTo(2);
        assertThatJson(parentBody).inPath("$.items[0].metrics.kev").isEqualTo(1);
        assertThatJson(parentBody).inPath("$.items[0].parent").isAbsent();

        response = jersey.target("/projects")
                .queryParam("name_contains", "collection")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).inPath("$.items[0].teams").isAbsent();

        response = jersey.target("/projects")
                .queryParam("name_contains", "child")
                .queryParam("expand", "parent", "metrics")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String childBody = getPlainTextBody(response);
        assertThatJson(childBody).inPath("$.items[0].name").isEqualTo("child-app");
        assertThatJson(childBody)
                .inPath("$.items[0].parent.uuid")
                .isEqualTo(parent.getUuid().toString());
        assertThatJson(childBody).inPath("$.items[0].parent.name").isEqualTo("collection-app");
        assertThatJson(childBody).inPath("$.items[0].metrics.components").isEqualTo(4);
        assertThatJson(childBody)
                .inPath("$.items[0].metrics.vulnerable_components")
                .isEqualTo(2);
        assertThatJson(childBody).inPath("$.items[0].metrics.kev").isEqualTo(1);

        response = jersey.target("/projects")
                .queryParam("name_contains", "child")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).inPath("$.items[0].parent").isAbsent();

        response = jersey.target("/projects")
                .queryParam("parent_uuid", parent.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("child-app");
    }

    @Test
    public void listProjectsParentUuidAclTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final var parent = new Project();
        parent.setName("parent-app");
        qm.persist(parent);

        final var child = new Project();
        child.setName("child-app");
        child.setParent(parent);
        qm.persist(child);

        child.addAccessTeam(team);

        Response response = jersey.target("/projects")
                .queryParam("parent_uuid", parent.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "items": [],
                  "total": {
                    "count": 0,
                    "type": "EXACT"
                  }
                }
                """);

        parent.addAccessTeam(team);

        response = jersey.target("/projects")
                .queryParam("parent_uuid", parent.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("child-app");
    }

    @Test
    public void listProjectsAncestorUuidFilterTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var root = new Project();
        root.setName("root-app");
        qm.persist(root);

        final var child = new Project();
        child.setName("child-app");
        child.setParent(root);
        qm.persist(child);

        final var grandchild = new Project();
        grandchild.setName("grandchild-app");
        grandchild.setParent(child);
        qm.persist(grandchild);

        final var otherRoot = new Project();
        otherRoot.setName("other-root");
        qm.persist(otherRoot);

        final var otherChild = new Project();
        otherChild.setName("other-child");
        otherChild.setParent(otherRoot);
        qm.persist(otherChild);

        // ancestor_uuid returns all descendants at any depth, excluding the ancestor itself.
        Response response = jersey.target("/projects")
                .queryParam("ancestor_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("child-app", "grandchild-app");

        // parent_uuid remains direct children only (tree-view semantics preserved).
        response = jersey.target("/projects")
                .queryParam("parent_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("child-app");

        // Nested ancestor still returns only its own descendants.
        response = jersey.target("/projects")
                .queryParam("ancestor_uuid", child.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactly("grandchild-app");
    }

    @Test
    public void listProjectsAncestorUuidAclTest() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);
        enablePortfolioAccessControl();

        final var root = new Project();
        root.setName("root-app");
        qm.persist(root);

        final var child = new Project();
        child.setName("child-app");
        child.setParent(root);
        qm.persist(child);

        final var grandchild = new Project();
        grandchild.setName("grandchild-app");
        grandchild.setParent(child);
        qm.persist(grandchild);

        // Access to a descendant is not enough when the ancestor itself is inaccessible.
        child.addAccessTeam(team);
        grandchild.addAccessTeam(team);

        Response response = jersey.target("/projects")
                .queryParam("ancestor_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "items": [],
                  "total": {
                    "count": 0,
                    "type": "EXACT"
                  }
                }
                """);

        root.addAccessTeam(team);

        response = jersey.target("/projects")
                .queryParam("ancestor_uuid", root.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.items[*].name")
                .isArray()
                .containsExactlyInAnyOrder("child-app", "grandchild-app");
    }

    @Test
    public void listProjectsAclTest() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var accessible = new Project();
        accessible.setName("accessible-app");
        qm.persist(accessible);
        accessible.addAccessTeam(team);

        final var inaccessible = new Project();
        inaccessible.setName("inaccessible-app");
        qm.persist(inaccessible);

        final Response response =
                jersey.target("/projects").request().header(X_API_KEY, apiKey).get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);
        assertThatJson(body).inPath("$.items[*].name").isArray().containsExactly("accessible-app");
    }

    @Test
    public void cloneProjectShouldReturnUuidOfClonedProject() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final Response response = jersey.target("/projects/%s/clone".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "2.0.0"
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(201);

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).containsOnlyKeys("uuid");

        final String clonedProjectUuid = responseJson.getString("uuid");
        assertThat(response.getLocation()).isNotNull();
        assertThat(response.getLocation().getPath()).endsWith("/projects/" + clonedProjectUuid);

        final Project clonedProject = qm.getObjectByUuid(Project.class, clonedProjectUuid);
        assertThat(clonedProject).isNotNull();
        assertThat(clonedProject.getName()).isEqualTo("acme-app");
        assertThat(clonedProject.getVersion()).isEqualTo("2.0.0");
    }

    @Test
    public void cloneProjectShouldMarkNewProjectAsLatestWhenRequested() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        project.setIsLatest(true);
        qm.persist(project);

        final Response response = jersey.target("/projects/%s/clone".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "2.0.0",
                          "version_is_latest": true
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(201);

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).containsOnlyKeys("uuid");

        final String clonedProjectUuid = responseJson.getString("uuid");
        assertThat(response.getLocation()).isNotNull();
        assertThat(response.getLocation().getPath()).endsWith("/projects/" + clonedProjectUuid);

        final Project clonedProject = qm.getObjectByUuid(Project.class, clonedProjectUuid);
        assertThat(clonedProject).isNotNull();
        assertThat(clonedProject.getName()).isEqualTo("acme-app");
        assertThat(clonedProject.getVersion()).isEqualTo("2.0.0");
        assertThat(clonedProject.isLatest()).isTrue();

        qm.getPersistenceManager().evictAll(project);
        assertThat(project.isLatest()).isFalse();
    }

    @Test
    public void cloneProjectShouldReturnForbiddenWhenAclIsEnabledAndProjectIsNotAccessible() {
        enablePortfolioAccessControl();

        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final Response response = jersey.target("/projects/%s/clone".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "2.0.0"
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "about:blank",
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);
    }

    @Test
    public void cloneProjectShouldReturnNotFoundWhenProjectDoesNotExist() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final Response response = jersey.target("/projects/c5b13f13-f2f0-4a30-97b5-94d164a345f6/clone")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "2.0.0"
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(404);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "about:blank",
                  "status": 404,
                  "title": "Resource does not exist",
                  "detail": "Project could not be found"
                }
                """);
    }

    @Test
    public void cloneProjectShouldReturnConflictWhenNewVersionAlreadyExists() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final Response response = jersey.target("/projects/%s/clone".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "1.0.0"
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(409);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "type": "about:blank",
                  "status": 409,
                  "title": "Resource already exists",
                  "detail": "Target project version already exists: 1.0.0"
                }
                """);
    }

    @Test
    public void cloneProjectShouldUpdateMetrics() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT_CREATE);

        final Project project =
                qm.createProject("Example Project 1", "Description 1", "1.0", null, null, null, null, false, false);

        final Component comp = new Component();
        comp.setId(111L);
        comp.setName("name");
        comp.setProject(project);
        comp.setVersion("1.0");
        comp.setCopyright("Copyright Acme");
        qm.createComponent(comp, true);

        final Vulnerability vuln = new Vulnerability();
        vuln.setVulnId("INT-123");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);

        qm.addVulnerability(
                vuln, comp, "INTERNAL_ANALYZER", "Vuln1", "http://vuln.com/vuln1", new Date(1708559165229L));

        final Response response = jersey.target("/projects/%s/clone".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(/* language=JSON */ """
                        {
                          "version": "1.1.0",
                          "includes": ["COMPONENTS", "FINDINGS"]
                        }
                        """));
        assertThat(response.getStatus()).isEqualTo(201);

        final String clonedProjectUuid = parseJsonObject(response).getString("uuid");
        final Project clonedProject = qm.getObjectByUuid(Project.class, clonedProjectUuid);
        assertThat(clonedProject).isNotNull();

        final ProjectMetrics metrics = withJdbiHandle(
                handle -> handle.attach(MetricsDao.class).getMostRecentProjectMetrics(clonedProject.getId()));
        assertThat(metrics).isNotNull();
        assertThat(metrics.getComponents()).isEqualTo(1);
        assertThat(metrics.getHigh()).isEqualTo(1);
        assertThat(metrics.getVulnerabilities()).isEqualTo(1);
    }

    private void prepareListProjectsFixture() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final var alpha = new Project();
        alpha.setName("alpha-app");
        alpha.setVersion("1.0.0");
        qm.persist(alpha);

        final var beta = new Project();
        beta.setName("beta-app");
        beta.setVersion("2.0.0");
        qm.persist(beta);

        final var gamma = new Project();
        gamma.setName("gamma-app");
        gamma.setVersion("3.0.0");
        qm.persist(gamma);
    }

    @Test
    public void getProjectDependencyGraphShouldReturnAllComponentsAndEdges() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false);
        project.setGroup("acme-group");

        final var leaf = new Component();
        leaf.setProject(project);
        leaf.setName("z-leaf");
        qm.persist(leaf);

        final var root = new Component();
        root.setProject(project);
        root.setGroup("acme");
        root.setName("m-root");
        root.setVersion("1.0.0");
        root.setDirectDependencies(/* language=JSON */ """
            [{"uuid": "%s"}]
            """.formatted(leaf.getUuid()));
        qm.persist(root);

        final var unreachable = new Component();
        unreachable.setProject(project);
        unreachable.setName("a-unreachable");
        qm.persist(unreachable);

        project.setDirectDependencies(/* language=JSON */ """
            [{"uuid": "%s"}]
            """.formatted(root.getUuid()));
        qm.persist(project);

        final Project otherProject = qm.createProject("other-app", null, null, null, null, null, null, false);

        final var otherComponent = new Component();
        otherComponent.setProject(otherProject);
        otherComponent.setName("other-component");
        qm.persist(otherComponent);

        final var otherService = new ServiceComponent();
        otherService.setProject(otherProject);
        otherService.setName("other-service");
        qm.persist(otherService);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .isEqualTo(
                        /* language=JSON */ """
                    {
                      "nodes": [
                        {
                          "uuid": "%1$s",
                          "type": "COMPONENT",
                          "name": "z-leaf",
                          "direct_dependencies": []
                        },
                        {
                          "uuid": "%2$s",
                          "type": "COMPONENT",
                          "group": "acme",
                          "name": "m-root",
                          "version": "1.0.0",
                          "direct_dependencies": ["%1$s"]
                        },
                        {
                          "uuid": "%3$s",
                          "type": "COMPONENT",
                          "name": "a-unreachable",
                          "direct_dependencies": []
                        },
                        {
                          "uuid": "%4$s",
                          "type": "PROJECT",
                          "group": "acme-group",
                          "name": "acme-app",
                          "version": "2.0.0",
                          "direct_dependencies": ["%2$s"]
                        }
                      ]
                    }
                    """.formatted(
                                        leaf.getUuid(), root.getUuid(), unreachable.getUuid(), project.getUuid()));
    }

    @Test
    public void getProjectDependencyGraphShouldReturnServices() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var service = new ServiceComponent();
        service.setProject(project);
        service.setGroup("acme");
        service.setName("acme-service");
        service.setVersion("1.0.0");
        qm.persist(service);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setDirectDependencies(/* language=JSON */ """
            [{"uuid": "%s"}]
            """.formatted(service.getUuid()));
        qm.persist(component);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .isEqualTo(
                        /* language=JSON */ """
                    {
                      "nodes": [
                        {
                          "uuid": "%1$s",
                          "type": "COMPONENT",
                          "name": "acme-lib",
                          "direct_dependencies": ["%2$s"]
                        },
                        {
                          "uuid": "%3$s",
                          "type": "PROJECT",
                          "name": "acme-app",
                          "direct_dependencies": []
                        },
                        {
                          "uuid": "%2$s",
                          "type": "SERVICE",
                          "group": "acme",
                          "name": "acme-service",
                          "version": "1.0.0",
                          "direct_dependencies": []
                        }
                      ]
                    }
                    """.formatted(component.getUuid(), service.getUuid(), project.getUuid()));
    }

    @Test
    public void getProjectDependencyGraphShouldOmitEdgesToNodesThatDoNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final var leaf = new Component();
        leaf.setProject(project);
        leaf.setName("leaf");
        qm.persist(leaf);

        final UUID deletedUuid = UUID.randomUUID();

        final var root = new Component();
        root.setProject(project);
        root.setName("root");
        root.setDirectDependencies(/* language=JSON */ """
            [{"uuid": "%s"}, {"uuid": "%s"}]
            """.formatted(deletedUuid, leaf.getUuid()));
        qm.persist(root);

        project.setDirectDependencies(/* language=JSON */ """
            [{"uuid": "%s"}, {"uuid": "%s"}]
            """.formatted(deletedUuid, root.getUuid()));
        qm.persist(project);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .isEqualTo(/* language=JSON */ """
                    {
                      "nodes": [
                        {
                          "uuid": "%1$s",
                          "type": "COMPONENT",
                          "name": "leaf",
                          "direct_dependencies": []
                        },
                        {
                          "uuid": "%2$s",
                          "type": "COMPONENT",
                          "name": "root",
                          "direct_dependencies": ["%1$s"]
                        },
                        {
                          "uuid": "%3$s",
                          "type": "PROJECT",
                          "name": "acme-app",
                          "direct_dependencies": ["%2$s"]
                        }
                      ]
                    }
                    """.formatted(leaf.getUuid(), root.getUuid(), project.getUuid()));
    }

    @Test
    public void getProjectDependencyGraphShouldReturnGraphWithProjectAccess() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);
        project.addAccessTeam(team);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
            {
              "nodes": [
                {
                  "uuid": "%s",
                  "type": "PROJECT",
                  "name": "acme-app",
                  "direct_dependencies": []
                }
              ]
            }
            """.formatted(project.getUuid()));
    }

    @Test
    public void getProjectDependencyGraphShouldReturnForbiddenWithoutProjectAccess() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    public void getProjectDependencyGraphShouldReturnOnlyProjectWhenProjectHasNoComponents() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("acme-app", null, null, null, null, null, null, false);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
            {
              "nodes": [
                {
                  "uuid": "%s",
                  "type": "PROJECT",
                  "name": "acme-app",
                  "direct_dependencies": []
                }
              ]
            }
            """.formatted(project.getUuid()));
    }

    @Test
    public void getProjectDependencyGraphShouldReturnNotFoundWhenProjectDoesNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target("/projects/%s/dependency-graph".formatted(UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(404);
    }

    private Project prepareProject() {
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, null, false);

        final var license = new License();
        license.setLicenseId("MIT");
        license.setName("MIT License");
        qm.persist(license);

        Component component = new Component();
        component.setProject(project);
        component.setGroup("component-group");
        component.setName("component-name");
        component.setVersion("1.0");
        component.setPurl("pkg:maven/foo/bar@1.0");
        component.setMd5("hash-md5");
        qm.createComponent(component, false);

        component = new Component();
        component.setProject(project);
        component.setGroup("component-group");
        component.setName("component-name");
        component.setVersion("2.0");
        component.setPurl("pkg:maven/foo/bar@2.0");
        component.setScope(Scope.REQUIRED);
        component.setResolvedLicense(license);
        qm.createComponent(component, false);

        component = new Component();
        component.setProject(project);
        component.setGroup("component-group");
        component.setName("component-name");
        component.setVersion("3.0");
        component.setPurl("pkg:maven/foo/bar@3.0");
        component.setLicense("Public Domain");
        qm.createComponent(component, false);

        return project;
    }

    @Test
    void getProjectOriginalBomShouldReturnNewestRetainedBom() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final FileMetadata olderFileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///project-original-bom-older.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("older")
                .build();

        persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.5", olderFileMetadata.toByteArray());

        final byte[] expectedBomBytes = "newest retained BOM".getBytes(StandardCharsets.UTF_8);
        final FileMetadata expectedFileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///project-original-bom-newest.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("newest")
                .build();

        persistBom(project, Instant.parse("2026-01-02T00:00:00Z"), "1.6", expectedFileMetadata.toByteArray());

        persistBomWithoutMetadata(project, Instant.parse("2026-01-03T00:00:00Z"), "1.6");

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(expectedFileMetadata);

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getMediaType().toString()).isEqualTo("application/vnd.cyclonedx+json");
        assertThat(response.getHeaderString("Content-Disposition")).isEqualTo("attachment; filename=\"bom.json\"");
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(expectedFileMetadata);
    }

    @Test
    void getProjectOriginalBomShouldReturnNotFoundWhenMetadataIsAbsent() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        persistBomWithoutMetadata(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6");

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectOriginalBomShouldReturnNotFoundWhenFileIsMissing() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///missing-original-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("missing")
                .build();

        persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doThrow(new NoSuchFileException(fileMetadata.getLocation()))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void getProjectOriginalBomShouldReturnNotFoundWhenProjectDoesNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final UUID projectUuid = UUID.randomUUID();

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(projectUuid))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectOriginalBomShouldReturnForbiddenWithoutProjectAccess() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectOriginalBomShouldReturnForbiddenWithoutPermission() {
        initializeWithPermissions();

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectOriginalBomShouldReturnXmlBom() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final byte[] expectedBomBytes = "<bom>retained XML BOM</bom>".getBytes(StandardCharsets.UTF_8);
        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///project-original-bom.xml")
                .setMediaType("application/vnd.cyclonedx+xml")
                .setSha256Digest("xml")
                .build();

        persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getMediaType().toString()).isEqualTo("application/vnd.cyclonedx+xml");
        assertThat(response.getHeaderString("Content-Disposition")).isEqualTo("attachment; filename=\"bom.xml\"");
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void getProjectOriginalBomShouldReturnServerErrorWhenMetadataIsMalformed() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", new byte[] {(byte) 0x80});

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(500);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectOriginalBomShouldReturnServerErrorWhenStorageFails() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///unavailable-original-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("unavailable")
                .build();

        persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doThrow(new IOException("Storage unavailable")).when(FILE_STORAGE_MOCK).get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/latest/content".formatted(project.getUuid()))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(500);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void listProjectBomsShouldReturnBomsNewestFirst() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("Acme Other", null, "1.0", null, null, null, null, false);

        final Instant olderImportedAt = Instant.parse("2026-01-01T00:00:00Z");
        final Instant newerImportedAt = Instant.parse("2026-01-02T00:00:00Z");

        final UUID olderBomUuid = persistBom(
                project, olderImportedAt, "1.5", originalBomFileMetadata("older", "application/vnd.cyclonedx+json"));
        final UUID newerBomUuid = persistBomWithoutMetadata(project, newerImportedAt, "1.6");
        persistBom(
                otherProject,
                Instant.parse("2026-01-03T00:00:00Z"),
                "1.6",
                originalBomFileMetadata("other", "application/vnd.cyclonedx+json"));

        final Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .isEqualTo(
                        /* language=JSON */ """
                {
                  "items": [
                    {
                      "uuid": "%s",
                      "imported_at": %d,
                      "bom_format": "CycloneDX",
                      "spec_version": "1.6",
                      "bom_version": 1,
                      "content_available": false
                    },
                    {
                      "uuid": "%s",
                      "imported_at": %d,
                      "bom_format": "CycloneDX",
                      "spec_version": "1.5",
                      "bom_version": 1,
                      "content_available": true,
                      "media_type": "application/vnd.cyclonedx+json"
                    }
                  ],
                  "total": {
                    "count": 2,
                    "type": "EXACT"
                  }
                }
                """.formatted(
                                        newerBomUuid,
                                        newerImportedAt.toEpochMilli(),
                                        olderBomUuid,
                                        olderImportedAt.toEpochMilli()));

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void listProjectBomsShouldPaginate() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final UUID oldestBomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6");
        final UUID middleBomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-02T00:00:00Z"), "1.6");
        final UUID newestBomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-03T00:00:00Z"), "1.6");

        Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .queryParam("limit", 2)
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject firstPage = parseJsonObject(response);
        assertThat(firstPage.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(newestBomUuid.toString(), middleBomUuid.toString());
        assertThat(firstPage.containsKey("next_page_token")).isTrue();
        assertThatJson(firstPage.getJsonObject("total").toString()).isEqualTo(/* language=JSON */ """
                {
                  "count": 3,
                  "type": "EXACT"
                }
                """);

        response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .queryParam("limit", 2)
                .queryParam("page_token", firstPage.getString("next_page_token"))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject secondPage = parseJsonObject(response);
        assertThat(secondPage.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(oldestBomUuid.toString());
        assertThat(secondPage.containsKey("next_page_token")).isFalse();
        assertThatJson(secondPage.getJsonObject("total").toString()).isEqualTo(/* language=JSON */ """
                {
                  "count": 3,
                  "type": "EXACT"
                }
                """);
    }

    @Test
    void listProjectBomsShouldReturnEmptyListWhenProjectHasNoBoms() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "items": [],
                  "total": {
                    "count": 0,
                    "type": "EXACT"
                  }
                }
                """);
    }

    @Test
    void listProjectBomsShouldReturnNotFoundWhenProjectDoesNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target("/projects/%s/boms".formatted(UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);
    }

    @Test
    void listProjectBomsShouldReturnForbiddenWithoutProjectAccess() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        persistBomWithoutMetadata(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6");

        final Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void listProjectBomsShouldReturnForbiddenWithoutPermission() {
        initializeWithPermissions();

        final Response response = jersey.target("/projects/%s/boms".formatted(UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void getProjectBomContentShouldReturnRequestedBom() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final byte[] expectedBomBytes = "older retained BOM".getBytes(StandardCharsets.UTF_8);
        final FileMetadata expectedFileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///project-bom-older.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("older")
                .build();

        final UUID olderBomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", expectedFileMetadata.toByteArray());

        // A newer retained BOM must not be returned instead of the requested one.
        persistBom(
                project,
                Instant.parse("2026-01-02T00:00:00Z"),
                "1.6",
                originalBomFileMetadata("newer", "application/vnd.cyclonedx+json"));

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(expectedFileMetadata);

        final Response response = jersey.target(
                        "/projects/%s/boms/%s/content".formatted(project.getUuid(), olderBomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getMediaType().toString()).isEqualTo("application/vnd.cyclonedx+json");
        assertThat(response.getHeaderString("Content-Disposition")).isEqualTo("attachment; filename=\"bom.json\"");
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(expectedFileMetadata);
    }

    @Test
    void getProjectBomContentShouldReturnXmlBom() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final byte[] expectedBomBytes = "<bom>retained XML BOM</bom>".getBytes(StandardCharsets.UTF_8);
        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///project-bom.xml")
                .setMediaType("application/vnd.cyclonedx+xml")
                .setSha256Digest("xml")
                .build();

        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getMediaType().toString()).isEqualTo("application/vnd.cyclonedx+xml");
        assertThat(response.getHeaderString("Content-Disposition")).isEqualTo("attachment; filename=\"bom.xml\"");
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void getProjectBomContentShouldReturnNotFoundWhenMetadataIsAbsent() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final UUID bomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6");

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnNotFoundWhenFileIsMissing() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///missing-project-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("missing")
                .build();

        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doThrow(new NoSuchFileException(fileMetadata.getLocation()))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void getProjectBomContentShouldReturnNotFoundWhenBomBelongsToOtherProject() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final Project otherProject = qm.createProject("Acme Other", null, "1.0", null, null, null, null, false);
        final UUID otherProjectBomUuid = persistBom(
                otherProject,
                Instant.parse("2026-01-01T00:00:00Z"),
                "1.6",
                originalBomFileMetadata("other", "application/vnd.cyclonedx+json"));

        final Response response = jersey.target(
                        "/projects/%s/boms/%s/content".formatted(project.getUuid(), otherProjectBomUuid))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnNotFoundWhenBomDoesNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final Response response = jersey.target(
                        "/projects/%s/boms/%s/content".formatted(project.getUuid(), UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnNotFoundWhenProjectDoesNotExist() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Response response = jersey.target(
                        "/projects/%s/boms/%s/content".formatted(UUID.randomUUID(), UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(404);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnForbiddenWithoutProjectAccess() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final UUID bomUuid = persistBom(
                project,
                Instant.parse("2026-01-01T00:00:00Z"),
                "1.6",
                originalBomFileMetadata("retained", "application/vnd.cyclonedx+json"));

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnForbiddenWithoutPermission() {
        initializeWithPermissions();

        final Response response = jersey.target(
                        "/projects/%s/boms/%s/content".formatted(UUID.randomUUID(), UUID.randomUUID()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(403);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnServerErrorWhenMetadataIsMalformed() {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", new byte[] {(byte) 0x80});

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(500);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void getProjectBomContentShouldReturnServerErrorWhenStorageFails() throws Exception {
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///unavailable-project-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("unavailable")
                .build();

        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doThrow(new IOException("Storage unavailable")).when(FILE_STORAGE_MOCK).get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(500);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void listProjectBomsShouldReturnBomsOfAccessibleProjectWhenPortfolioAccessControlIsEnabled() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        project.addAccessTeam(team);
        qm.persist(project);

        final UUID olderBomUuid = persistBom(
                project,
                Instant.parse("2026-01-01T00:00:00Z"),
                "1.6",
                originalBomFileMetadata("older", "application/vnd.cyclonedx+json"));
        final UUID newerBomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-02T00:00:00Z"), "1.6");

        final Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(newerBomUuid.toString(), olderBomUuid.toString());
        // The total is counted by the same query that applies the project ACL condition,
        // so it must include the BOMs of a project the principal has access to.
        assertThatJson(responseJson.getJsonObject("total").toString()).isEqualTo(/* language=JSON */ """
                {
                  "count": 2,
                  "type": "EXACT"
                }
                """);

        verifyNoInteractions(FILE_STORAGE_MOCK);
    }

    @Test
    void listProjectBomsShouldReturnBomsWhenPrincipalBypassesPortfolioAccessControl() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO, Permissions.PORTFOLIO_ACCESS_CONTROL_BYPASS);

        // The principal's team is intentionally not granted access to the project.
        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        final UUID bomUuid = persistBomWithoutMetadata(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6");

        final Response response = jersey.target("/projects/%s/boms".formatted(project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson.getJsonArray("items"))
                .extracting(item -> item.asJsonObject().getString("uuid"))
                .containsExactly(bomUuid.toString());
        assertThatJson(responseJson.getJsonObject("total").toString()).isEqualTo(/* language=JSON */ """
                {
                  "count": 1,
                  "type": "EXACT"
                }
                """);
    }

    @Test
    void getProjectBomContentShouldReturnBomOfAccessibleProjectWhenPortfolioAccessControlIsEnabled() throws Exception {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO);

        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);
        project.addAccessTeam(team);
        qm.persist(project);

        final byte[] expectedBomBytes = "accessible retained BOM".getBytes(StandardCharsets.UTF_8);
        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///accessible-project-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("accessible")
                .build();

        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    @Test
    void getProjectBomContentShouldReturnBomWhenPrincipalBypassesPortfolioAccessControl() throws Exception {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_PORTFOLIO, Permissions.PORTFOLIO_ACCESS_CONTROL_BYPASS);

        // The principal's team is intentionally not granted access to the project.
        final Project project = qm.createProject("Acme Application", null, "1.0", null, null, null, null, false);

        final byte[] expectedBomBytes = "bypassed retained BOM".getBytes(StandardCharsets.UTF_8);
        final FileMetadata fileMetadata = FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///bypassed-project-bom.json")
                .setMediaType("application/vnd.cyclonedx+json")
                .setSha256Digest("bypassed")
                .build();

        final UUID bomUuid =
                persistBom(project, Instant.parse("2026-01-01T00:00:00Z"), "1.6", fileMetadata.toByteArray());

        doReturn(new ByteArrayInputStream(expectedBomBytes))
                .when(FILE_STORAGE_MOCK)
                .get(fileMetadata);

        final Response response = jersey.target("/projects/%s/boms/%s/content".formatted(project.getUuid(), bomUuid))
                .request()
                .property(DISABLE_OPENAPI_VALIDATION, "true")
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.readEntity(byte[].class)).containsExactly(expectedBomBytes);

        verify(FILE_STORAGE_MOCK).get(fileMetadata);
    }

    private static byte[] originalBomFileMetadata(final String name, final String mediaType) {
        return FileMetadata.newBuilder()
                .setProviderName("test")
                .setLocation("test:///%s".formatted(name))
                .setMediaType(mediaType)
                .setSha256Digest(name)
                .build()
                .toByteArray();
    }

    private UUID persistBom(
            final Project project,
            final Instant importedAt,
            final String specVersion,
            final byte[] originalFileMetadata) {
        return withJdbiHandle(handle -> handle.createQuery(/* language=SQL */ """
                        INSERT INTO "BOM" (
                          "PROJECT_ID", "UUID", "BOM_FORMAT", "SPEC_VERSION", "BOM_VERSION", "IMPORTED", "ORIGINAL_FILE_METADATA"
                        )
                        VALUES (:projectId, GEN_RANDOM_UUID(), 'CycloneDX', :specVersion, 1, :imported, :originalFileMetadata)
                        RETURNING "UUID"
                        """)
                .bind("projectId", project.getId())
                .bind("specVersion", specVersion)
                .bind("imported", Date.from(importedAt))
                .bind("originalFileMetadata", originalFileMetadata)
                .mapTo(UUID.class)
                .one());
    }

    private UUID persistBomWithoutMetadata(final Project project, final Instant importedAt, final String specVersion) {
        return persistBom(project, importedAt, specVersion, null);
    }
}
