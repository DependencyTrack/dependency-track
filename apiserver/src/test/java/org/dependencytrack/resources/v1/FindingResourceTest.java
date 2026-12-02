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

import alpine.config.AlpineConfigKeys;
import alpine.model.About;
import alpine.model.ApiKey;
import alpine.model.Team;
import alpine.server.filters.ApiFilter;
import alpine.server.filters.AuthFeature;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import net.javacrumbs.jsonunit.core.Option;
import org.apache.commons.lang3.function.TriFunction;
import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.epss.Epss;
import org.dependencytrack.epss.EpssDao;
import org.dependencytrack.kevdatasource.api.KevAssertion;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentOccurrence;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.model.VulnerabilityKey;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.KevDao;
import org.dependencytrack.persistence.jdbi.VulnerabilityAliasDao;
import org.dependencytrack.pkgmetadata.PackageMetadata;
import org.dependencytrack.pkgmetadata.PackageMetadataDao;
import org.eclipse.microprofile.config.ConfigProvider;
import org.glassfish.hk2.utilities.binding.AbstractBinder;
import org.glassfish.jersey.server.ResourceConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;

import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNullElse;
import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.resources.v1.FindingResource.MEDIA_TYPE_SARIF_JSON;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static wiremock.org.apache.commons.io.IOUtils.resourceToString;

public class FindingResourceTest extends ResourceTest {

    private static final DexEngine DEX_ENGINE_MOCK = mock(DexEngine.class);

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(new ResourceConfig(FindingResource.class)
            .register(ApiFilter.class)
            .register(AuthFeature.class)
            .register(new AbstractBinder() {
                @Override
                protected void configure() {
                    bind(DEX_ENGINE_MOCK).to(DexEngine.class);
                }
            }));

    @AfterEach
    void afterEach() {
        Mockito.reset(DEX_ENGINE_MOCK);
    }

    @Test
    public void getFindingsByProjectTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        createComponent(p1, "Component C", "1.0");
        createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c5, "none");
        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(3), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertThat(json)
                .satisfiesExactlyInAnyOrder(
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-1",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.CRITICAL.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v1.getUuid().toString(),
                                    finding.getString("matrix"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-2",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.HIGH.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v2.getUuid().toString(),
                                    finding.getString("matrix"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component B",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-3",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.MEDIUM.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c2.getUuid().toString() + ":"
                                            + v3.getUuid().toString(),
                                    finding.getString("matrix"));
                        });
    }

    @Test
    public void getFindingsByProjectWithSearchTextTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("acme-app", null, "1.0", null, null, null, null, false);

        final TriFunction<String, String, String, Component> createComponent = (name, group, version) -> {
            final Component component = new Component();
            component.setProject(project);
            component.setName(name);
            component.setGroup(group);
            component.setVersion(version);
            return qm.createComponent(component, false);
        };
        final Component componentAlpha = createComponent.apply("alpha", "com.acme", "1.0");
        final Component componentBeta = createComponent.apply("beta", "io.example", "2.0");
        final Component componentLiteral = createComponent.apply("with%char_x", "edge", "1.0");

        final Vulnerability vulnFoo = createVulnerability("FOO-100", Severity.HIGH);
        final Vulnerability vulnBar = createVulnerability("BAR-200", Severity.MEDIUM);
        qm.addVulnerability(vulnFoo, componentAlpha, "none");
        qm.addVulnerability(vulnBar, componentBeta, "none");
        qm.addVulnerability(vulnFoo, componentLiteral, "none");

        final Function<String, List<String>> searchFindings = searchText -> {
            final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid())
                    .queryParam("searchText", requireNonNullElse(searchText, ""))
                    .request()
                    .header(X_API_KEY, apiKey)
                    .get();
            assertThat(response.getStatus()).isEqualTo(200);
            return parseJsonArray(response).stream()
                    .map(JsonValue::asJsonObject)
                    .map(finding -> finding.getJsonObject("vulnerability"))
                    .map(vuln -> vuln.getString("vulnId"))
                    .toList();
        };

        assertThat(searchFindings.apply(null)).containsExactlyInAnyOrder("FOO-100", "BAR-200", "FOO-100");
        assertThat(searchFindings.apply("ALPH")).containsExactly("FOO-100");
        assertThat(searchFindings.apply("example")).containsExactly("BAR-200");
        assertThat(searchFindings.apply("bar-2")).containsExactly("BAR-200");
        assertThat(searchFindings.apply("%char")).containsExactly("FOO-100");
        assertThat(searchFindings.apply("char_x")).containsExactly("FOO-100");
        assertThat(searchFindings.apply("alph_")).isEmpty();
        assertThat(searchFindings.apply(vulnBar.getUuid().toString())).containsExactly("BAR-200");
        assertThat(searchFindings.apply(vulnBar.getUuid().toString().toUpperCase()))
                .containsExactly("BAR-200");
        assertThat(searchFindings.apply(componentBeta.getUuid().toString())).containsExactly("BAR-200");
        assertThat(searchFindings.apply(componentBeta.getUuid() + ":" + vulnBar.getUuid()))
                .containsExactly("BAR-200");
        assertThat(searchFindings.apply(componentAlpha.getUuid() + ":" + vulnBar.getUuid()))
                .isEmpty();
        assertThat(searchFindings.apply(UUID.randomUUID().toString())).isEmpty();
    }

    @Test
    public void getFindingsByProjectEmptyTest() throws Exception {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        useJdbiHandle(handle -> new PackageMetadataDao(handle)
                .upsertAll(List.of(new PackageMetadata(
                        new com.github.packageurl.PackageURL("pkg:maven/com.acme/acme-lib"),
                        "1.2.3",
                        null,
                        Instant.now(),
                        null,
                        null))));

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("0");
        assertThat(getPlainTextBody(response)).isEqualTo("[]");
    }

    @Test
    public void getFindingsByProjectInvalidTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Response response = jersey.target(V1_FINDING + "/project/" + UUID.randomUUID())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(404, response.getStatus(), 0);
        assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        assertEquals("The project could not be found.", body);
    }

    @Test
    public void getFindingsByProjectAclTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        enablePortfolioAccessControl();

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Supplier<Response> responseSupplier = () -> jersey.target(V1_FINDING + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    public void getFindingsByProjectWithAnalysisTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example 1", null, "1.0", null, null, null, null, false);

        Component c1 = createComponent(p1, "Component A", "1.0"); // with analysis
        Component c2 = createComponent(p1, "Component B", "1.0"); // without analysis

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.CRITICAL);

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c2, "none");

        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(c1.getId(), v1.getId()).withState(AnalysisState.FALSE_POSITIVE)));

        // Should include all findings with or without analysis.
        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("2");

        // Should only include project with existing analysis.
        response = jersey.target(V1_FINDING + "/project/" + p1.getUuid().toString())
                .queryParam("hasAnalysis", true)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertThat(json).satisfiesExactly(jsonValue -> {
            final JsonObject finding = jsonValue.asJsonObject();
            assertEquals("Component A", finding.getJsonObject("component").getString("name"));
            assertEquals("FALSE_POSITIVE", finding.getJsonObject("analysis").getString("state"));
        });

        // Should only include project without existing analysis.
        response = jersey.target(V1_FINDING + "/project/" + p1.getUuid().toString())
                .queryParam("hasAnalysis", false)
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        json = parseJsonArray(response);
        assertNotNull(json);
        assertThat(json).satisfiesExactly(jsonValue -> {
            final JsonObject finding = jsonValue.asJsonObject();
            assertEquals("Component B", finding.getJsonObject("component").getString("name"));
        });
    }

    @Test
    void shouldFilterFindingsByProjectByEpssScore() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component cLow = createComponent(project, "Component Low", "1.0");
        final Component cHigh = createComponent(project, "Component High", "1.0");
        final Component cNoEpss = createComponent(project, "Component NoEpss", "1.0");

        qm.addVulnerability(
                createVulnerabilityWithEpss("Vuln-Low", Severity.LOW, new BigDecimal("0.10")), cLow, "none");
        qm.addVulnerability(
                createVulnerabilityWithEpss("Vuln-High", Severity.CRITICAL, new BigDecimal("0.85")), cHigh, "none");
        qm.addVulnerability(createVulnerability("Vuln-NoEpss", Severity.MEDIUM), cNoEpss, "none");

        final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid())
                .queryParam("epssFrom", "0.05")
                .queryParam("epssTo", "0.5")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-Low");
    }

    @Test
    void shouldOrderFindingsByComponentIdAndVulnerabilityIdAscending() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        final Project p3 = qm.createProject("Acme Example", null, "3.0", null, null, null, null, false);
        final Component c1 = createComponent(p1, "Component A", "1.0");
        final Component c2 = createComponent(p2, "Component B", "1.0");
        final Component c3 = createComponent(p3, "Component C", "1.0");
        final Vulnerability v1 = createVulnerability("Vuln-1", Severity.LOW);
        final Vulnerability v2 = createVulnerability("Vuln-2", Severity.MEDIUM);
        final Vulnerability v3 = createVulnerability("Vuln-3", Severity.HIGH);

        qm.addVulnerability(v3, c3, "none");
        qm.addVulnerability(v2, c2, "none");
        qm.addVulnerability(v1, c1, "none");

        Response response =
                jersey.target(V1_FINDING).request().header(X_API_KEY, apiKey).get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-1", "Vuln-2", "Vuln-3");

        final Project p4 = qm.createProject("Acme Example", null, "4.0", null, null, null, null, false);
        final Component c4 = createComponent(p4, "Component D", "1.0");
        final Component c5 = createComponent(p4, "Component E", "1.0");
        final Component c6 = createComponent(p4, "Component F", "1.0");
        final Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        final Vulnerability v5 = createVulnerability("Vuln-5", Severity.MEDIUM);
        final Vulnerability v6 = createVulnerability("Vuln-6", Severity.HIGH);
        qm.addVulnerability(v6, c6, "none");
        qm.addVulnerability(v5, c5, "none");
        qm.addVulnerability(v4, c4, "none");

        response = jersey.target(V1_FINDING + "/project/" + p4.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-4", "Vuln-5", "Vuln-6");
    }

    @Test
    public void exportFindingsByProjectTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        createComponent(p1, "Component C", "1.0");
        createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c5, "none");
        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString() + "/export")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonObject json = parseJsonObject(response);
        assertNotNull(json);
        assertEquals(
                ConfigProvider.getConfig().getValue(AlpineConfigKeys.BUILD_INFO_APPLICATION_NAME, String.class),
                json.getJsonObject("meta").getString("application"));
        assertEquals(
                ConfigProvider.getConfig().getValue(AlpineConfigKeys.BUILD_INFO_APPLICATION_VERSION, String.class),
                json.getJsonObject("meta").getString("version"));
        assertNotNull(json.getJsonObject("meta").getString("timestamp"));
        assertEquals("Acme Example", json.getJsonObject("project").getString("name"));
        assertEquals("1.0", json.getJsonObject("project").getString("version"));
        assertEquals(p1.getUuid().toString(), json.getJsonObject("project").getString("uuid"));
        assertEquals("1.5", json.getString("version")); // FPF version
        JsonArray findings = json.getJsonArray("findings");
        assertThat(findings)
                .satisfiesExactlyInAnyOrder(
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-1",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.CRITICAL.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v1.getUuid().toString(),
                                    finding.getString("matrix"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-2",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.HIGH.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v2.getUuid().toString(),
                                    finding.getString("matrix"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component B",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-3",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.MEDIUM.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    findings.getJsonObject(1)
                                            .getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    findings.getJsonObject(1)
                                            .getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    findings.getJsonObject(1)
                                            .getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(findings.getJsonObject(0)
                                    .getJsonObject("analysis")
                                    .getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c2.getUuid().toString() + ":"
                                            + v3.getUuid().toString(),
                                    finding.getString("matrix"));
                        });
    }

    @Test
    public void exportFindingsByProjectShouldIgnorePaginationTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        for (int i = 1; i <= 3; i++) {
            qm.addVulnerability(
                    createVulnerability("Vuln-" + i, Severity.HIGH),
                    createComponent(project, "Component " + i, "1.0"),
                    "none");
        }

        final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid() + "/export")
                .queryParam("pageNumber", "1")
                .queryParam("pageSize", "1")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.findings[*].vulnerability.vulnId")
                .isArray()
                .containsExactlyInAnyOrder("Vuln-1", "Vuln-2", "Vuln-3");
    }

    @Test
    public void getSARIFFindingsByProjectShouldIgnorePaginationTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        for (int i = 1; i <= 3; i++) {
            qm.addVulnerability(
                    createVulnerability("Vuln-" + i, Severity.HIGH),
                    createComponent(project, "Component " + i, "1.0"),
                    "none");
        }

        final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid())
                .queryParam("pageNumber", "1")
                .queryParam("pageSize", "1")
                .request()
                .header(HttpHeaders.ACCEPT, MEDIA_TYPE_SARIF_JSON)
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertThatJson(getPlainTextBody(response))
                .inPath("$.runs[0].results[*].ruleId")
                .isArray()
                .containsExactlyInAnyOrder("Vuln-1", "Vuln-2", "Vuln-3");
    }

    @Test
    public void exportFindingsByProjectInvalidTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Response response = jersey.target(V1_FINDING + "/project/" + UUID.randomUUID() + "/export")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(404, response.getStatus(), 0);
        assertNull(response.getHeaderString(TOTAL_COUNT_HEADER));
        String body = getPlainTextBody(response);
        assertEquals("The project could not be found.", body);
    }

    @Test
    public void exportFindingsByProjectAclTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        enablePortfolioAccessControl();

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final Supplier<Response> responseSupplier =
                () -> jersey.target(V1_FINDING + "/project/" + project.getUuid() + "/export")
                        .request()
                        .header(X_API_KEY, apiKey)
                        .get();

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    public void getFindingsByProjectWithComponentLatestVersionTest() throws Exception {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        c1.setPurl("pkg:/maven/org.acme/component-a@1.0.0");

        Component c2 = createComponent(p1, "Component B", "1.0");
        c2.setPurl("pkg:/maven/org.acme/component-b@1.0.0");

        createComponent(p1, "Component C", "1.0");
        createComponent(p2, "Component D", "1.0");

        Component c5 = createComponent(p2, "Component E", "1.0");
        c5.setPurl("pkg:/maven/org.acme/component-e@1.0.0");

        useJdbiHandle(handle -> new PackageMetadataDao(handle)
                .upsertAll(List.of(
                        new PackageMetadata(
                                new com.github.packageurl.PackageURL("pkg:maven/org.acme/component-a"),
                                "2.0.0",
                                Instant.now(),
                                Instant.now(),
                                null,
                                null),
                        new PackageMetadata(
                                new com.github.packageurl.PackageURL("pkg:maven/org.acme/component-b"),
                                "3.0.0",
                                Instant.now(),
                                Instant.now(),
                                null,
                                null),
                        new PackageMetadata(
                                new com.github.packageurl.PackageURL("pkg:maven/org.acme/component-e"),
                                "4.0.0",
                                Instant.now(),
                                Instant.now(),
                                null,
                                null))));

        createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c5, "none");
        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(3), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertThat(json)
                .satisfiesExactlyInAnyOrder(
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-1",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.CRITICAL.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v1.getUuid().toString(),
                                    finding.getString("matrix"));
                            assertEquals(
                                    "2.0.0", finding.getJsonObject("component").getString("latestVersion"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component A",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-2",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.HIGH.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(finding.getJsonObject("analysis").getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                                            + v2.getUuid().toString(),
                                    finding.getString("matrix"));
                            assertEquals(
                                    "2.0.0", finding.getJsonObject("component").getString("latestVersion"));
                        },
                        jsonValue -> {
                            final JsonObject finding = jsonValue.asJsonObject();
                            assertEquals(
                                    "Component B",
                                    finding.getJsonObject("component").getString("name"));
                            assertEquals(
                                    "1.0", finding.getJsonObject("component").getString("version"));
                            assertEquals(
                                    "Vuln-3",
                                    finding.getJsonObject("vulnerability").getString("vulnId"));
                            assertEquals(
                                    Severity.MEDIUM.name(),
                                    finding.getJsonObject("vulnerability").getString("severity"));
                            assertEquals(
                                    2,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .size());
                            assertEquals(
                                    80,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(0)
                                            .getInt("cweId"));
                            assertEquals(
                                    666,
                                    finding.getJsonObject("vulnerability")
                                            .getJsonArray("cwes")
                                            .getJsonObject(1)
                                            .getInt("cweId"));
                            assertFalse(json.getJsonObject(0)
                                    .getJsonObject("analysis")
                                    .getBoolean("isSuppressed"));
                            assertEquals(
                                    p1.getUuid().toString() + ":" + c2.getUuid().toString() + ":"
                                            + v3.getUuid().toString(),
                                    finding.getString("matrix"));
                            assertEquals(
                                    "3.0.0", finding.getJsonObject("component").getString("latestVersion"));
                        });
    }

    @Test
    public void getFindingsByProjectWithComponentLatestVersionWithoutRepositoryMetaComponent() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        c1.setPurl("pkg:/maven/org.acme/component-a@1.0.0");

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        qm.addVulnerability(v1, c1, "none");
        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(1), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(1, json.size());
        assertEquals(
                "Component A", json.getJsonObject(0).getJsonObject("component").getString("name"));
        assertEquals("1.0", json.getJsonObject(0).getJsonObject("component").getString("version"));
        assertEquals(
                "Vuln-1", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.CRITICAL.name(),
                json.getJsonObject(0).getJsonObject("vulnerability").getString("severity"));
        assertEquals(
                2,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getJsonObject(0)
                        .getInt("cweId"));
        assertEquals(
                666,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getJsonObject(1)
                        .getInt("cweId"));
        assertFalse(json.getJsonObject(0).getJsonObject("analysis").getBoolean("isSuppressed"));
        assertEquals(
                p1.getUuid().toString() + ":" + c1.getUuid().toString() + ":"
                        + v1.getUuid().toString(),
                json.getJsonObject(0).getString("matrix"));
        assertNull(json.getJsonObject(0).getJsonObject("component").get("latestVersion"));
    }

    @Test
    public void getFindingsByProjectWithCvssAndOwaspData() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        c1.setPurl("pkg:/maven/org.acme/component-a@1.0.0");

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        v1.setCvssV2BaseScore(BigDecimal.valueOf(0.2));
        v1.setCvssV3BaseScore(BigDecimal.valueOf(0.3));
        v1.setOwaspRRBusinessImpactScore(BigDecimal.valueOf(0.4));
        v1.setCvssV2Vector("cvssV2-vector");
        v1.setCvssV3Vector("cvssV3-vector");
        v1.setOwaspRRVector("owasp-vector");
        qm.addVulnerability(v1, c1, "none");

        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(1), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(1, json.size());
        assertEquals(
                0.2,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("cvssV2BaseScore")
                        .doubleValue(),
                0);
        assertEquals(
                0.3,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("cvssV3BaseScore")
                        .doubleValue(),
                0);
        assertEquals(
                0.4,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("owaspBusinessImpactScore")
                        .doubleValue(),
                0);
        assertEquals(
                "cvssV2-vector",
                json.getJsonObject(0).getJsonObject("vulnerability").getString("cvssV2Vector"));
        assertEquals(
                "cvssV3-vector",
                json.getJsonObject(0).getJsonObject("vulnerability").getString("cvssV3Vector"));
        assertEquals(
                "owasp-vector",
                json.getJsonObject(0).getJsonObject("vulnerability").getString("owaspRRVector"));
    }

    @Test
    public void getFindingsByProjectWithComponentOccurrence() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");

        var componentOccurrence = new ComponentOccurrence();
        componentOccurrence.setComponent(c2);
        componentOccurrence.setLocation("/foo/bar");
        componentOccurrence.setLine(666);
        componentOccurrence.setOffset(123);
        componentOccurrence.setSymbol("someSymbol");
        qm.persist(componentOccurrence);

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v1, c2, "none");

        Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(2), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray jsonArray = parseJsonArray(response);
        assertNotNull(jsonArray);
        assertEquals(2, jsonArray.size());
        JsonObject json = jsonArray.getJsonObject(0);
        assertEquals("Component A", json.getJsonObject("component").getString("name"));
        assertEquals(false, json.getJsonObject("component").getBoolean("hasOccurrences"));
        json = jsonArray.getJsonObject(1);
        assertEquals("Component B", json.getJsonObject("component").getString("name"));
        assertEquals(true, json.getJsonObject("component").getBoolean("hasOccurrences"));
    }

    @Test
    public void getFindingsByProjectWithRatingOverride() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        c1.setPurl("pkg:/maven/org.acme/component-a@1.0.0");

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        v1.setCvssV2BaseScore(BigDecimal.valueOf(0.2));
        v1.setCvssV2Vector("v-cvssV2-vector");
        v1.setCvssV3BaseScore(BigDecimal.valueOf(9.8));
        v1.setCvssV3Vector("v-cvssV3-vector");
        v1.setOwaspRRLikelihoodScore(BigDecimal.valueOf(7.0));
        v1.setOwaspRRTechnicalImpactScore(BigDecimal.valueOf(8.0));
        v1.setOwaspRRBusinessImpactScore(BigDecimal.valueOf(9.0));
        v1.setOwaspRRVector("v-owasp-vector");
        qm.addVulnerability(v1, c1, "none");

        useJdbiHandle(handle -> handle.createUpdate("""
                                INSERT INTO "ANALYSIS" (
                                  "PROJECT_ID"
                                , "COMPONENT_ID"
                                , "VULNERABILITY_ID"
                                , "STATE"
                                , "SUPPRESSED"
                                , "CVSSV2SCORE"
                                , "CVSSV2VECTOR"
                                , "OWASPSCORE"
                                , "OWASPVECTOR"
                                , "OWASPRRLIKELIHOODSCORE"
                                , "OWASPRRTECHNICALIMPACTSCORE"
                                , "OWASPRRBUSINESSIMPACTSCORE"
                                , "SEVERITY"
                                )
                                SELECT "PROJECT_ID"
                                     , "ID"
                                     , :vulnId
                                     , 'NOT_AFFECTED'
                                     , FALSE
                                     , 0.4
                                     , 'a-cvssV2-vector'
                                     , 27.0
                                     , 'a-owasp-vector'
                                     , 5.0
                                     , 6.25
                                     , 4.25
                                     , 'HIGH'
                                  FROM "COMPONENT"
                                 WHERE "ID" = :componentId
                                """)
                .bind("componentId", c1.getId())
                .bind("vulnId", v1.getId())
                .execute());

        final Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        assertThatJson(getPlainTextBody(response))
                .withOptions(Option.IGNORING_EXTRA_FIELDS)
                .inPath("$[0].vulnerability")
                .isEqualTo(/* language=JSON */ """
                        {
                          "cvssV2BaseScore": 0.4,
                          "cvssV2Vector": "a-cvssV2-vector",
                          "severity": "HIGH",
                          "cvssV3BaseScore": 9.8,
                          "cvssV3Vector": "v-cvssV3-vector",
                          "owaspLikelihoodScore": 5.0,
                          "owaspTechnicalImpactScore": 6.25,
                          "owaspBusinessImpactScore": 4.25,
                          "owaspRRVector": "a-owasp-vector"
                        }
                        """);
    }

    @Test
    public void getFindingsByProjectWithVectorOnlyRatingOverride() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component c1 = createComponent(p1, "Component A", "1.0");
        c1.setPurl("pkg:/maven/org.acme/component-a@1.0.0");

        final Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        v1.setCvssV3BaseScore(BigDecimal.valueOf(9.8));
        v1.setCvssV3Vector("v-cvssV3-vector");
        qm.addVulnerability(v1, c1, "none");

        // Only vector, not score.
        useJdbiHandle(handle -> handle.createUpdate("""
                                INSERT INTO "ANALYSIS" (
                                  "PROJECT_ID"
                                , "COMPONENT_ID"
                                , "VULNERABILITY_ID"
                                , "STATE"
                                , "SUPPRESSED"
                                , "CVSSV3VECTOR"
                                , "SEVERITY"
                                )
                                SELECT "PROJECT_ID"
                                     , "ID"
                                     , :vulnId
                                     , 'NOT_AFFECTED'
                                     , FALSE
                                     , 'a-cvssV3-vector'
                                     , 'HIGH'
                                  FROM "COMPONENT"
                                 WHERE "ID" = :componentId
                                """)
                .bind("componentId", c1.getId())
                .bind("vulnId", v1.getId())
                .execute());

        final Response response = jersey.target(
                        V1_FINDING + "/project/" + p1.getUuid().toString())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        final String body = getPlainTextBody(response);
        assertThatJson(body).inPath("$[0].vulnerability.cvssV3Vector").isEqualTo("a-cvssV3-vector");
        assertThatJson(body).inPath("$[0].vulnerability.cvssV3BaseScore").isAbsent();
    }

    @Test
    public void getFindingsByProjectWithScoreOnlyOwaspRatingOverride() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component componentWithOverride = createComponent(project, "Component A", "1.0");
        final Component componentWithoutOverride = createComponent(project, "Component B", "1.0");

        final Vulnerability vuln = createVulnerability("Vuln-1", Severity.CRITICAL);
        vuln.setOwaspRRLikelihoodScore(BigDecimal.valueOf(7.0));
        vuln.setOwaspRRTechnicalImpactScore(BigDecimal.valueOf(8.0));
        vuln.setOwaspRRBusinessImpactScore(BigDecimal.valueOf(9.0));
        vuln.setOwaspRRVector("v-owasp-vector");
        qm.addVulnerability(vuln, componentWithOverride, "none");
        qm.addVulnerability(vuln, componentWithoutOverride, "none");

        useJdbiTransaction(handle -> {
            final var dao = handle.attach(FindingAnalysisDao.class);
            dao.makeAnalysis(new MakeAnalysisCommand(componentWithOverride.getId(), vuln.getId())
                    .withOwasp(null, new BigDecimal("27.0")));
            dao.makeAnalysis(new MakeAnalysisCommand(componentWithoutOverride.getId(), vuln.getId())
                    .withState(AnalysisState.IN_TRIAGE));
        });

        final Response response = jersey.target(V1_FINDING + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("2");
        final String body = getPlainTextBody(response);
        assertThatJson(body)
                .inPath("$[0].vulnerability")
                .isObject()
                .doesNotContainKeys(
                        "owaspLikelihoodScore",
                        "owaspTechnicalImpactScore",
                        "owaspBusinessImpactScore",
                        "owaspRRVector");
        assertThatJson(body)
                .withOptions(Option.IGNORING_EXTRA_FIELDS)
                .inPath("$[1].vulnerability")
                .isEqualTo(/* language=JSON */ """
                        {
                          "owaspLikelihoodScore": 7.0,
                          "owaspTechnicalImpactScore": 8.0,
                          "owaspBusinessImpactScore": 9.0,
                          "owaspRRVector": "v-owasp-vector"
                        }
                        """);
    }

    @Test
    public void analyzeProjectShouldCreateAnalyzeProjectWorkflowRun() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        var project = new Project();
        project.setName("Acme Example");
        project = qm.persist(project);

        doReturn(UUID.fromString("d93df5a0-f29e-4ee1-9c98-cee4dd243750"))
                .when(DEX_ENGINE_MOCK)
                .createRun(ArgumentMatchers.<CreateWorkflowRunRequest<?>>any());

        Response response = jersey.target("%s/project/%s/analyze".formatted(V1_FINDING, project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json("{}"));
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "token": "d93df5a0-f29e-4ee1-9c98-cee4dd243750"
                }
                """);

        //noinspection unchecked
        ArgumentCaptor<CreateWorkflowRunRequest<?>> dexCreateRunCaptor =
                ArgumentCaptor.forClass(CreateWorkflowRunRequest.class);
        verify(DEX_ENGINE_MOCK, times(2)).createRun(dexCreateRunCaptor.capture());

        CreateWorkflowRunRequest<?> createDexRunRequest =
                dexCreateRunCaptor.getAllValues().getFirst();
        assertThat(createDexRunRequest.workflowName()).isEqualTo("analyze-project");
        assertThat(createDexRunRequest.workflowVersion()).isEqualTo(1);
        assertThat(createDexRunRequest.workflowInstanceId()).isEqualTo("analyze-project-manual:" + project.getUuid());
        assertThat(createDexRunRequest.concurrencyKey()).isEqualTo("analyze-project:" + project.getUuid());
        assertThat(createDexRunRequest.labels())
                .containsEntry("project_uuid", project.getUuid().toString());
        assertThat(createDexRunRequest.labels())
                .hasEntrySatisfying("triggered_by", value -> assertThat(value).startsWith("odt_"));
        assertThat(createDexRunRequest.priority()).isEqualTo(75);
    }

    @Test
    public void analyzeProjectAclTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        enablePortfolioAccessControl();

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        Response response = jersey.target("%s/project/%s/analyze".formatted(V1_FINDING, project.getUuid()))
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json("{}"));
        assertThat(response.getStatus()).isEqualTo(403);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        verify(DEX_ENGINE_MOCK, never()).createRun(ArgumentMatchers.<CreateWorkflowRunRequest<?>>any());
    }

    @Test
    public void getAllFindings() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example 1", null, "1.0", null, null, null, null, false);
        Project p1_child = qm.createProject("Acme Example 2", null, "1.0", null, p1, null, null, false);
        Project p2 = qm.createProject("Acme Example 3", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1_child, "Component C", "1.0");
        createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        v4.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v2, c3, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c5, "none");
        Response response = jersey.target(V1_FINDING)
                .queryParam("sortName", "component.projectName")
                .queryParam("sortOrder", "asc")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(5), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(5, json.size());
        assertEquals(
                date.getTime(),
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(0).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(0).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(0).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(1).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(1).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(1).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(2).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(2).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(2).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1_child.getName(),
                json.getJsonObject(3).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1_child.getVersion(),
                json.getJsonObject(3).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1_child.getUuid().toString(),
                json.getJsonObject(3).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(4)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p2.getName(), json.getJsonObject(4).getJsonObject("component").getString("projectName"));
        assertEquals(
                p2.getVersion(),
                json.getJsonObject(4).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p2.getUuid().toString(),
                json.getJsonObject(4).getJsonObject("component").getString("project"));
    }

    @Test
    public void getAllFindingsWithRatingOverride() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component component = createComponent(project, "Component A", "1.0");

        final Vulnerability vuln = createVulnerability("Vuln-1", Severity.CRITICAL);
        vuln.setPublished(new Date());
        vuln.setOwaspRRLikelihoodScore(BigDecimal.valueOf(7.0));
        vuln.setOwaspRRTechnicalImpactScore(BigDecimal.valueOf(8.0));
        vuln.setOwaspRRBusinessImpactScore(BigDecimal.valueOf(9.0));
        vuln.setOwaspRRVector("v-owasp-vector");
        qm.addVulnerability(vuln, component, "none");

        useJdbiHandle(handle -> handle.createUpdate("""
                                INSERT INTO "ANALYSIS" (
                                  "PROJECT_ID"
                                , "COMPONENT_ID"
                                , "VULNERABILITY_ID"
                                , "STATE"
                                , "SUPPRESSED"
                                , "OWASPSCORE"
                                , "OWASPVECTOR"
                                , "OWASPRRLIKELIHOODSCORE"
                                , "OWASPRRTECHNICALIMPACTSCORE"
                                , "OWASPRRBUSINESSIMPACTSCORE"
                                )
                                SELECT "PROJECT_ID"
                                     , "ID"
                                     , :vulnId
                                     , 'EXPLOITABLE'
                                     , FALSE
                                     , 27.0
                                     , 'a-owasp-vector'
                                     , 5.0
                                     , 6.25
                                     , 4.25
                                  FROM "COMPONENT"
                                 WHERE "ID" = :componentId
                                """)
                .bind("componentId", component.getId())
                .bind("vulnId", vuln.getId())
                .execute());

        final Response response =
                jersey.target(V1_FINDING).request().header(X_API_KEY, apiKey).get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        assertThatJson(getPlainTextBody(response))
                .withOptions(Option.IGNORING_EXTRA_FIELDS)
                .inPath("$[0].vulnerability")
                .isEqualTo(/* language=JSON */ """
                        {
                          "owaspLikelihoodScore": 5.0,
                          "owaspTechnicalImpactScore": 6.25,
                          "owaspBusinessImpactScore": 4.25,
                          "owaspRRVector": "a-owasp-vector"
                        }
                        """);
    }

    @Test
    public void getAllFindingsWithScoreOnlyOwaspRatingOverride() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component componentWithOverride = createComponent(project, "Component A", "1.0");
        final Component componentWithoutOverride = createComponent(project, "Component B", "1.0");

        final Vulnerability vuln = createVulnerability("Vuln-1", Severity.CRITICAL);
        vuln.setPublished(new Date());
        vuln.setOwaspRRLikelihoodScore(BigDecimal.valueOf(7.0));
        vuln.setOwaspRRTechnicalImpactScore(BigDecimal.valueOf(8.0));
        vuln.setOwaspRRBusinessImpactScore(BigDecimal.valueOf(9.0));
        vuln.setOwaspRRVector("v-owasp-vector");
        qm.addVulnerability(vuln, componentWithOverride, "none");
        qm.addVulnerability(vuln, componentWithoutOverride, "none");

        useJdbiTransaction(handle -> {
            final var dao = handle.attach(FindingAnalysisDao.class);
            dao.makeAnalysis(new MakeAnalysisCommand(componentWithOverride.getId(), vuln.getId())
                    .withOwasp(null, new BigDecimal("27.0")));
            dao.makeAnalysis(new MakeAnalysisCommand(componentWithoutOverride.getId(), vuln.getId())
                    .withState(AnalysisState.IN_TRIAGE));
        });

        final Response response =
                jersey.target(V1_FINDING).request().header(X_API_KEY, apiKey).get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("2");
        final String body = getPlainTextBody(response);
        assertThatJson(body)
                .inPath("$[0].vulnerability")
                .isObject()
                .doesNotContainKeys(
                        "owaspLikelihoodScore",
                        "owaspTechnicalImpactScore",
                        "owaspBusinessImpactScore",
                        "owaspRRVector");
        assertThatJson(body)
                .withOptions(Option.IGNORING_EXTRA_FIELDS)
                .inPath("$[1].vulnerability")
                .isEqualTo(/* language=JSON */ """
                        {
                          "owaspLikelihoodScore": 7.0,
                          "owaspTechnicalImpactScore": 8.0,
                          "owaspBusinessImpactScore": 9.0,
                          "owaspRRVector": "v-owasp-vector"
                        }
                        """);
    }

    @Test
    public void getAllFindingsSortedBySeverity() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example 1", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.MEDIUM);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.HIGH);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c1, "none");
        Response response = jersey.target(V1_FINDING)
                .queryParam("sortName", "vulnerability.severity")
                .queryParam("sortOrder", "desc")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(3), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(3, json.size());
        assertEquals(
                v1.getSeverity().name(),
                json.getJsonObject(0).getJsonObject("vulnerability").getString("severity"));
        assertEquals(
                v3.getSeverity().name(),
                json.getJsonObject(1).getJsonObject("vulnerability").getString("severity"));
        assertEquals(
                v2.getSeverity().name(),
                json.getJsonObject(2).getJsonObject("vulnerability").getString("severity"));
    }

    @Test
    public void getAllFindingsFilteredBySeverity() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example 1", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.MEDIUM);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.HIGH);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c1, "none");

        // Filter by single severity
        Response response = jersey.target(V1_FINDING)
                .queryParam("severity", "CRITICAL")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(1), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(1, json.size());
        assertEquals(
                "CRITICAL", json.getJsonObject(0).getJsonObject("vulnerability").getString("severity"));

        // Filter by multiple severities
        response = jersey.target(V1_FINDING)
                .queryParam("severity", "CRITICAL,HIGH")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(2), response.getHeaderString(TOTAL_COUNT_HEADER));
        json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(2, json.size());
    }

    @Test
    void getAllFindingsShouldFilterByKev() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component component = createComponent(project, "Component A", "1.0");
        final Vulnerability kevVuln = createVulnerability("Vuln-KEV", Severity.CRITICAL);
        final Vulnerability nonKevVuln = createVulnerability("Vuln-NON-KEV", Severity.HIGH);
        qm.addVulnerability(kevVuln, component, "none");
        qm.addVulnerability(nonKevVuln, component, "none");
        useJdbiTransaction(handle -> handle.attach(KevDao.class)
                .upsertBatch(
                        "cisa",
                        List.of(new KevAssertion(
                                "INTERNAL",
                                "Vuln-KEV",
                                null,
                                null,
                                null,
                                null,
                                JsonNodeFactory.instance.objectNode()))));

        Response response = jersey.target(V1_FINDING)
                .queryParam("isKev", "true")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String kevBody = getPlainTextBody(response);
        assertThatJson(kevBody).isArray().hasSize(1);
        assertThatJson(kevBody).node("[0].vulnerability.vulnId").isEqualTo("Vuln-KEV");
        assertThatJson(kevBody).node("[0].vulnerability.isKev").isEqualTo(true);

        response = jersey.target(V1_FINDING)
                .queryParam("isKev", "false")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String nonKevBody = getPlainTextBody(response);
        assertThatJson(nonKevBody).isArray().hasSize(1);
        assertThatJson(nonKevBody).node("[0].vulnerability.vulnId").isEqualTo("Vuln-NON-KEV");
        assertThatJson(nonKevBody).node("[0].vulnerability.isKev").isEqualTo(false);
    }

    @Test
    void getAllFindingsGroupedShouldFilterByKev() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component component = createComponent(project, "Component A", "1.0");
        final Vulnerability kevVuln = createVulnerability("Vuln-KEV", Severity.CRITICAL);
        final Vulnerability nonKevVuln = createVulnerability("Vuln-NON-KEV", Severity.HIGH);
        qm.addVulnerability(kevVuln, component, "none");
        qm.addVulnerability(nonKevVuln, component, "none");
        useJdbiTransaction(handle -> handle.attach(KevDao.class)
                .upsertBatch(
                        "cisa",
                        List.of(new KevAssertion(
                                "INTERNAL",
                                "Vuln-KEV",
                                null,
                                null,
                                null,
                                null,
                                JsonNodeFactory.instance.objectNode()))));

        Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("isKev", "true")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String kevBody = getPlainTextBody(response);
        assertThatJson(kevBody).isArray().hasSize(1);
        assertThatJson(kevBody).node("[0].vulnerability.vulnId").isEqualTo("Vuln-KEV");

        response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("isKev", "false")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String nonKevBody = getPlainTextBody(response);
        assertThatJson(nonKevBody).isArray().hasSize(1);
        assertThatJson(nonKevBody).node("[0].vulnerability.vulnId").isEqualTo("Vuln-NON-KEV");
    }

    @ParameterizedTest
    @ValueSource(strings = {"portfolio", "grouped", "project"})
    void shouldFilterByKevAssertedOnAnAlias(String endpoint) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component component = createComponent(project, "Component A", "1.0");
        qm.addVulnerability(createVulnerability("INT-ALIASED", Severity.CRITICAL), component, "none");
        qm.addVulnerability(createVulnerability("INT-UNRELATED", Severity.HIGH), component, "none");

        useJdbiTransaction(handle -> {
            new VulnerabilityAliasDao(handle)
                    .syncAssertions(
                            "NVD",
                            new VulnerabilityKey("CVE-2021-9999", Vulnerability.Source.NVD),
                            Set.of(new VulnerabilityKey("INT-ALIASED", Vulnerability.Source.INTERNAL)));
            handle.attach(KevDao.class)
                    .upsertBatch(
                            "cisa",
                            List.of(new KevAssertion(
                                    "NVD",
                                    "CVE-2021-9999",
                                    null,
                                    null,
                                    null,
                                    null,
                                    JsonNodeFactory.instance.objectNode())));
        });

        final String target =
                switch (endpoint) {
                    case "grouped" -> V1_FINDING + "/grouped";
                    case "project" -> V1_FINDING + "/project/" + project.getUuid();
                    default -> V1_FINDING;
                };

        final Response response = jersey.target(target)
                .queryParam("isKev", "true")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);
        assertThatJson(body).isArray().hasSize(1);
        assertThatJson(body).node("[0].vulnerability.vulnId").isEqualTo("INT-ALIASED");
    }

    @Test
    void shouldFilterByEpssScoreResolvedThroughAlias() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component component = createComponent(project, "Component A", "1.0");
        qm.addVulnerability(createVulnerability("INT-ALIASED", Severity.CRITICAL), component, "none");
        qm.addVulnerability(createVulnerability("INT-UNRELATED", Severity.HIGH), component, "none");

        useJdbiTransaction(handle -> {
            new VulnerabilityAliasDao(handle)
                    .syncAssertions(
                            "NVD",
                            new VulnerabilityKey("CVE-2021-9998", Vulnerability.Source.NVD),
                            Set.of(new VulnerabilityKey("INT-ALIASED", Vulnerability.Source.INTERNAL)));
            handle.attach(EpssDao.class)
                    .createOrUpdateAll(List.of(new Epss("CVE-2021-9998", new BigDecimal("0.95"), BigDecimal.ZERO)));
        });

        final Response response = jersey.target(V1_FINDING)
                .queryParam("epssFrom", "0.9")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        final String body = getPlainTextBody(response);
        assertThatJson(body).isArray().hasSize(1);
        assertThatJson(body).node("[0].vulnerability.vulnId").isEqualTo("INT-ALIASED");
    }

    @Test
    public void getAllFindingsWithAclEnabled() {
        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p1_child = qm.createProject("Acme Example Child", null, "1.0", null, p1, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Team team = qm.createTeam("Team Acme");
        team.setPermissions(List.of(qm.createPermission(Permissions.VIEW_VULNERABILITY.name(), null)));
        ApiKey apiKey = qm.createApiKey(team);
        p1.addAccessTeam(team);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1_child, "Component C", "1.0");
        createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        v4.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v2, c3, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c5, "none");
        enablePortfolioAccessControl();
        Response response = jersey.target(V1_FINDING)
                .request()
                .header(X_API_KEY, apiKey.getKey())
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(4), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(4, json.size());
        assertEquals(
                date.getTime(),
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(0).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(0).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(0).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(1).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(1).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(1).getJsonObject("component").getString("project"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1.getName(), json.getJsonObject(2).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1.getVersion(),
                json.getJsonObject(2).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1.getUuid().toString(),
                json.getJsonObject(2).getJsonObject("component").getString("project"));

        // Findings of p1_child are returned because team was given access to its parent project p1.
        assertEquals(
                date.getTime(),
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                p1_child.getName(),
                json.getJsonObject(3).getJsonObject("component").getString("projectName"));
        assertEquals(
                p1_child.getVersion(),
                json.getJsonObject(3).getJsonObject("component").getString("projectVersion"));
        assertEquals(
                p1_child.getUuid().toString(),
                json.getJsonObject(3).getJsonObject("component").getString("project"));
    }

    @Test
    public void getAllFindingsWithComponentOccurrence() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");

        var componentOccurrence = new ComponentOccurrence();
        componentOccurrence.setComponent(c2);
        componentOccurrence.setLocation("/foo/bar");
        componentOccurrence.setLine(666);
        componentOccurrence.setOffset(123);
        componentOccurrence.setSymbol("someSymbol");
        qm.persist(componentOccurrence);

        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v1, c2, "none");

        Response response =
                jersey.target(V1_FINDING).request().header(X_API_KEY, apiKey).get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(2), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray jsonArray = parseJsonArray(response);
        assertNotNull(jsonArray);
        assertEquals(2, jsonArray.size());
        JsonObject json = jsonArray.getJsonObject(0);
        assertEquals("Component A", json.getJsonObject("component").getString("name"));
        assertEquals(false, json.getJsonObject("component").getBoolean("hasOccurrences"));
        json = jsonArray.getJsonObject(1);
        assertEquals("Component B", json.getJsonObject("component").getString("name"));
        assertEquals(true, json.getJsonObject("component").getBoolean("hasOccurrences"));
    }

    @Test
    public void getAllFindingsGroupedByVulnerability() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p1_child = qm.createProject("Acme Example Child", null, "1.0", null, p1, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1_child, "Component C", "1.0");
        Component c4 = createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        Component c6 = createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        v4.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v2, c3, "none");
        qm.addVulnerability(v2, c4, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v3, c6, "none");
        qm.addVulnerability(v4, c5, "none");
        Response response = jersey.target(V1_FINDING + "/grouped")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(4), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(4, json.size());
        assertEquals(
                "INTERNAL", json.getJsonObject(0).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-1", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.CRITICAL.name(),
                json.getJsonObject(0).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(0).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(1, json.getJsonObject(0).getJsonObject("vulnerability").getInt("affectedProjectCount"));

        assertEquals(
                "INTERNAL", json.getJsonObject(1).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-2", json.getJsonObject(1).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.HIGH.name(),
                json.getJsonObject(1).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(1).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(3, json.getJsonObject(1).getJsonObject("vulnerability").getInt("affectedProjectCount"));

        assertEquals(
                "INTERNAL", json.getJsonObject(2).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-3", json.getJsonObject(2).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.MEDIUM.name(),
                json.getJsonObject(2).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(2).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(2, json.getJsonObject(2).getJsonObject("vulnerability").getInt("affectedProjectCount"));

        assertEquals(
                "INTERNAL", json.getJsonObject(3).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-4", json.getJsonObject(3).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.LOW.name(),
                json.getJsonObject(3).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(3).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(3)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(1, json.getJsonObject(3).getJsonObject("vulnerability").getInt("affectedProjectCount"));
    }

    @Test
    public void getAllFindingsGroupedByVulnerabilityWithAclEnabled() {
        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Project p1_child = qm.createProject("Acme Example Child", null, "1.0", null, p1, null, null, false);
        Project p2 = qm.createProject("Acme Example", null, "2.0", null, null, null, null, false);
        Team team = qm.createTeam("Team Acme");
        team.setPermissions(List.of(qm.createPermission(Permissions.VIEW_VULNERABILITY.name(), null)));
        ApiKey apiKey = qm.createApiKey(team);
        p1.addAccessTeam(team);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1_child, "Component C", "1.0");
        Component c4 = createComponent(p2, "Component D", "1.0");
        Component c5 = createComponent(p2, "Component E", "1.0");
        Component c6 = createComponent(p2, "Component F", "1.0");
        Vulnerability v1 = createVulnerability("Vuln-1", Severity.CRITICAL);
        Vulnerability v2 = createVulnerability("Vuln-2", Severity.HIGH);
        Vulnerability v3 = createVulnerability("Vuln-3", Severity.MEDIUM);
        Vulnerability v4 = createVulnerability("Vuln-4", Severity.LOW);
        Date date = new Date();
        v1.setPublished(date);
        v2.setPublished(date);
        v3.setPublished(date);
        v4.setPublished(date);
        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v2, c3, "none");
        qm.addVulnerability(v2, c4, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v3, c6, "none");
        qm.addVulnerability(v4, c5, "none");
        enablePortfolioAccessControl();
        Response response = jersey.target(V1_FINDING + "/grouped")
                .request()
                .header(X_API_KEY, apiKey.getKey())
                .get(Response.class);
        assertEquals(200, response.getStatus(), 0);
        assertEquals(String.valueOf(3), response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        assertNotNull(json);
        assertEquals(3, json.size());
        assertEquals(
                "INTERNAL", json.getJsonObject(0).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-1", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.CRITICAL.name(),
                json.getJsonObject(0).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(0).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(0)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(1, json.getJsonObject(0).getJsonObject("vulnerability").getInt("affectedProjectCount"));

        assertEquals(
                "INTERNAL", json.getJsonObject(1).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-2", json.getJsonObject(1).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.HIGH.name(),
                json.getJsonObject(1).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(1).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(
                2,
                json.getJsonObject(1)
                        .getJsonObject("vulnerability")
                        .getInt("affectedProjectCount")); // p1 and p1_child.

        assertEquals(
                "INTERNAL", json.getJsonObject(2).getJsonObject("vulnerability").getString("source"));
        assertEquals(
                "Vuln-3", json.getJsonObject(2).getJsonObject("vulnerability").getString("vulnId"));
        assertEquals(
                Severity.MEDIUM.name(),
                json.getJsonObject(2).getJsonObject("vulnerability").getString("severity"));
        assertEquals("none", json.getJsonObject(2).getJsonObject("attribution").getString("analyzerIdentity"));
        assertEquals(
                date.getTime(),
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonNumber("published")
                        .longValue());
        assertEquals(
                2,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .size());
        assertEquals(
                80,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(0));
        assertEquals(
                666,
                json.getJsonObject(2)
                        .getJsonObject("vulnerability")
                        .getJsonArray("cwes")
                        .getInt(1));
        assertEquals(1, json.getJsonObject(2).getJsonObject("vulnerability").getInt("affectedProjectCount"));
    }

    @Test
    void getAllFindingsWithEpssFilterTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1, "Component C", "1.0");

        // Create vulnerabilities with different EPSS scores
        Vulnerability v1 = createVulnerabilityWithEpss("Vuln-1", Severity.CRITICAL, new BigDecimal("0.1"));
        Vulnerability v2 = createVulnerabilityWithEpss("Vuln-2", Severity.HIGH, new BigDecimal("0.5"));
        Vulnerability v3 = createVulnerabilityWithEpss("Vuln-3", Severity.MEDIUM, new BigDecimal("0.9"));

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c2, "none");
        qm.addVulnerability(v3, c3, "none");

        // Test filtering by epssFrom
        Response response = jersey.target(V1_FINDING)
                .queryParam("epssFrom", "0.3")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("2", response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(2, json.size());

        // Test filtering by epssTo
        response = jersey.target(V1_FINDING)
                .queryParam("epssTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("2", response.getHeaderString(TOTAL_COUNT_HEADER));

        // Test filtering by epssFrom and epssTo range
        response = jersey.target(V1_FINDING)
                .queryParam("epssFrom", "0.3")
                .queryParam("epssTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("1", response.getHeaderString(TOTAL_COUNT_HEADER));
        json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(1, json.size());
        Assertions.assertEquals(
                "Vuln-2", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
    }

    @Test
    void getAllFindingsGroupedByVulnerabilityWithEpssFilterTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1, "Component C", "1.0");

        // Create vulnerabilities with different EPSS scores
        Vulnerability v1 = createVulnerabilityWithEpss("Vuln-1", Severity.CRITICAL, new BigDecimal("0.2"));
        Vulnerability v2 = createVulnerabilityWithEpss("Vuln-2", Severity.HIGH, new BigDecimal("0.6"));
        Vulnerability v3 = createVulnerabilityWithEpss("Vuln-3", Severity.MEDIUM, new BigDecimal("0.8"));

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c2, "none");
        qm.addVulnerability(v3, c3, "none");

        // Test filtering grouped findings by EPSS range
        Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("epssFrom", "0.5")
                .queryParam("epssTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("1", response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(1, json.size());
        Assertions.assertEquals(
                "Vuln-2", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
    }

    @Test
    void getAllFindingsWithEpssPercentileFilterTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1, "Component C", "1.0");

        // Create vulnerabilities with different EPSS percentiles
        Vulnerability v1 = createVulnerabilityWithEpssPercentile("Vuln-1", Severity.CRITICAL, new BigDecimal("0.1"));
        Vulnerability v2 = createVulnerabilityWithEpssPercentile("Vuln-2", Severity.HIGH, new BigDecimal("0.5"));
        Vulnerability v3 = createVulnerabilityWithEpssPercentile("Vuln-3", Severity.MEDIUM, new BigDecimal("0.9"));

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c2, "none");
        qm.addVulnerability(v3, c3, "none");

        // Test filtering by epssPercentileFrom
        Response response = jersey.target(V1_FINDING)
                .queryParam("epssPercentileFrom", "0.3")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("2", response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(2, json.size());

        // Test filtering by epssPercentileTo
        response = jersey.target(V1_FINDING)
                .queryParam("epssPercentileTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("2", response.getHeaderString(TOTAL_COUNT_HEADER));

        // Test filtering by epssPercentileFrom and epssPercentileTo range
        response = jersey.target(V1_FINDING)
                .queryParam("epssPercentileFrom", "0.3")
                .queryParam("epssPercentileTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("1", response.getHeaderString(TOTAL_COUNT_HEADER));
        json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(1, json.size());
        Assertions.assertEquals(
                "Vuln-2", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
    }

    @Test
    void getAllFindingsGroupedByVulnerabilityWithEpssPercentileFilterTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(p1, "Component A", "1.0");
        Component c2 = createComponent(p1, "Component B", "1.0");
        Component c3 = createComponent(p1, "Component C", "1.0");

        // Create vulnerabilities with different EPSS percentiles
        Vulnerability v1 = createVulnerabilityWithEpssPercentile("Vuln-1", Severity.CRITICAL, new BigDecimal("0.2"));
        Vulnerability v2 = createVulnerabilityWithEpssPercentile("Vuln-2", Severity.HIGH, new BigDecimal("0.6"));
        Vulnerability v3 = createVulnerabilityWithEpssPercentile("Vuln-3", Severity.MEDIUM, new BigDecimal("0.8"));

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c2, "none");
        qm.addVulnerability(v3, c3, "none");

        // Test filtering grouped findings by EPSS percentile range
        Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("epssPercentileFrom", "0.5")
                .queryParam("epssPercentileTo", "0.7")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        Assertions.assertEquals(200, response.getStatus());
        Assertions.assertEquals("1", response.getHeaderString(TOTAL_COUNT_HEADER));
        JsonArray json = parseJsonArray(response);
        Assertions.assertNotNull(json);
        Assertions.assertEquals(1, json.size());
        Assertions.assertEquals(
                "Vuln-2", json.getJsonObject(0).getJsonObject("vulnerability").getString("vulnId"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "component.name",
                "component.version",
                "vulnerability.cvssV2BaseScore",
                "vulnerability.cvssV3BaseScore",
                "vulnerability.cvssV4Score",
                "vulnerability.epssPercentile",
                "vulnerability.epssScore",
                "vulnerability.published",
                "vulnerability.severity",
                "vulnerability.title",
                "vulnerability.vulnId"
            })
    void shouldOrderAllFindingsByEachSortableColumn(String sortName) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        createOrderedFindings();

        Response response = jersey.target(V1_FINDING)
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "desc")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-2", "Vuln-1");

        response = jersey.target(V1_FINDING)
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "asc")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-1", "Vuln-2");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "vulnerability.cvssV2BaseScore",
                "vulnerability.cvssV3BaseScore",
                "vulnerability.cvssV4Score",
                "vulnerability.published",
                "vulnerability.severity",
                "vulnerability.title",
                "vulnerability.vulnId",
            })
    void shouldOrderGroupedFindingsByEachSortableColumn(String sortName) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        createOrderedFindings();

        Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "desc")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-2", "Vuln-1");

        response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "asc")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-1", "Vuln-2");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "analysis.isSuppressed",
                "analysis.state",
                "attribution.analyzerIdentity",
                "attribution.attributedOn",
                "component.projectName"
            })
    void shouldAcceptAdditionalSortableColumnForAllFindings(String sortName) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        createOrderedFindings();

        final Response response = jersey.target(V1_FINDING)
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "desc")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactlyInAnyOrder("Vuln-1", "Vuln-2");
    }

    @ParameterizedTest
    @ValueSource(strings = {"attribution.analyzerIdentity", "vulnerability.affectedProjectCount"})
    void shouldAcceptAdditionalSortableColumnForGroupedFindings(String sortName) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        createOrderedFindings();

        final Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("sortName", sortName)
                .queryParam("sortOrder", "desc")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactlyInAnyOrder("Vuln-1", "Vuln-2");
    }

    @Test
    void shouldGetAllFindingsOrderedByEpssScoreWithEpssScoreFilter() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        createOrderedFindings();

        final Response response = jersey.target(V1_FINDING)
                .queryParam("sortName", "vulnerability.epssScore")
                .queryParam("sortOrder", "desc")
                .queryParam("epssFrom", "0.5")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1");
        assertThatJson(getPlainTextBody(response))
                .inPath("$[*].vulnerability.vulnId")
                .isArray()
                .containsExactly("Vuln-2");
    }

    @ParameterizedTest
    @MethodSource("getSARIFFindingsByProjectTestParameters")
    public void getSARIFFindingsByProjectTest(String query, String expectedResponsePath) throws Exception {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        Component c1 = createComponent(project, "Component 1", "1.1.4");
        Component c2 = createComponent(project, "Component 2", "2.78.123");
        c1.setGroup("org.acme");
        c2.setGroup("com.xyz");
        c1.setPurl("pkg:maven/org.acme/component1@1.1.4?type=jar");
        c2.setPurl("pkg:maven/com.xyz/component2@2.78.123?type=jar");

        Vulnerability v1 = createVulnerability(
                "Vuln-1",
                Severity.CRITICAL,
                "Vuln Title 1",
                "This is a description",
                null,
                80,
                Vulnerability.Source.INTERNAL);
        Vulnerability v2 = createVulnerability(
                "Vuln-2",
                Severity.HIGH,
                "Vuln Title 2",
                "   Yet another description but with surrounding whitespaces   ",
                "",
                46,
                Vulnerability.Source.INTERNAL);
        Vulnerability v3 = createVulnerability(
                "Vuln-3",
                Severity.LOW,
                "Vuln Title 3",
                "A description-with-hyphens-(and parentheses)",
                "  Recommendation with whitespaces  ",
                23,
                Vulnerability.Source.INTERNAL);
        Vulnerability v4 = createVulnerability(
                "Vuln-4",
                Severity.MEDIUM,
                "Vuln Title 4",
                "This is a vulnerability that has GITHUB Advisory as a source",
                null,
                20,
                Vulnerability.Source.GITHUB);

        qm.addVulnerability(v1, c1, "none");
        qm.addVulnerability(v2, c1, "none");
        qm.addVulnerability(v3, c1, "none");
        qm.addVulnerability(v3, c2, "none");
        qm.addVulnerability(v4, c2, "none");

        var target = jersey.target(V1_FINDING + "/project/" + project.getUuid().toString());
        if (query != null) {
            target = target.queryParam("source", query);
        }
        Response response = target.request()
                .header(HttpHeaders.ACCEPT, MEDIA_TYPE_SARIF_JSON)
                .header(X_API_KEY, apiKey)
                .get(Response.class);

        assertEquals(200, response.getStatus(), 0);
        assertEquals(MEDIA_TYPE_SARIF_JSON, response.getHeaderString(HttpHeaders.CONTENT_TYPE));
        final String jsonResponse = getPlainTextBody(response);
        final String version = new About().getVersion();
        final String fullName = "OWASP Dependency-Track - " + version;
        String expectedTemplate = resourceToString(expectedResponsePath, StandardCharsets.UTF_8);
        String expected = expectedTemplate.replace("{{VERSION}}", version).replace("{{FULL_NAME}}", fullName);
        assertThatJson(jsonResponse).isEqualTo(expected);
    }

    @Test
    public void getFindingsByProjectWithPaginationTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        for (int i = 0; i < 5; i++) {
            Component component = createComponent(p1, "Component " + i, "1.0." + i);
            Vulnerability vulnerability = createVulnerability("Vuln-" + i, Severity.LOW);
            qm.addVulnerability(vulnerability, component, "none");
        }

        Response response = jersey.target(V1_FINDING + "/project/" + p1.getUuid())
                .queryParam("pageNumber", "1")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        JsonArray json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(3);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-0");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-1");
        assertThat(json.get(2).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-2");

        response = jersey.target(V1_FINDING)
                .queryParam("pageNumber", "2")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(2);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-3");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-4");
    }

    @Test
    public void getAllFindingsWithPaginationTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        for (int i = 0; i < 5; i++) {
            Component component = createComponent(p1, "Component " + i, "1.0." + i);
            Vulnerability vulnerability = createVulnerability("Vuln-" + i, Severity.LOW);
            qm.addVulnerability(vulnerability, component, "none");
        }

        Response response = jersey.target(V1_FINDING)
                .queryParam("pageNumber", "1")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        JsonArray json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(3);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-0");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-1");
        assertThat(json.get(2).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-2");

        response = jersey.target(V1_FINDING)
                .queryParam("pageNumber", "2")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(2);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-3");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-4");
    }

    @Test
    public void getAllGroupedFindingsWithPaginationTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        Project p1 = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        for (int i = 0; i < 5; i++) {
            Component component = createComponent(p1, "Component " + i, "1.0." + i);
            Vulnerability vulnerability = createVulnerability("Vuln-" + i, Severity.LOW);
            qm.addVulnerability(vulnerability, component, "none");
        }

        Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("pageNumber", "1")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        JsonArray json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(3);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-0");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-1");
        assertThat(json.get(2).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-2");

        response = jersey.target(V1_FINDING)
                .queryParam("pageNumber", "2")
                .queryParam("pageSize", "3")
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("5");
        json = parseJsonArray(response);
        assertThat(json.size()).isEqualTo(2);
        assertThat(json.get(0).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-3");
        assertThat(json.get(1).asJsonObject().getJsonObject("vulnerability").getString("vulnId"))
                .isEqualTo("Vuln-4");
    }

    @Test
    public void shouldReportExactTotalCountTypeByDefault() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        for (int i = 0; i < 3; i++) {
            qm.addVulnerability(
                    createVulnerability("Vuln-" + i, Severity.HIGH),
                    createComponent(project, "Component " + i, "1.0"),
                    "none");
        }

        final Response response =
                jersey.target(V1_FINDING).request().header(X_API_KEY, apiKey).get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("3");
        assertThat(response.getHeaderString(TOTAL_COUNT_TYPE_HEADER)).isEqualTo("EXACT");
    }

    @Test
    public void shouldReportExactWhenBoundedCountRequestedBelowCap() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        for (int i = 0; i < 3; i++) {
            qm.addVulnerability(
                    createVulnerability("Vuln-" + i, Severity.HIGH),
                    createComponent(project, "Component " + i, "1.0"),
                    "none");
        }

        final Response response = jersey.target(V1_FINDING)
                .queryParam("totalCount", "BOUNDED")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("3");
        assertThat(response.getHeaderString(TOTAL_COUNT_TYPE_HEADER)).isEqualTo("EXACT");
    }

    @ParameterizedTest
    @MethodSource("portfolioFilterCombinations")
    public void shouldMatchExactCountWhenBoundedAcrossFilters(Map<String, String> filters) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        seedFilterableFindings();

        assertBoundedMatchesExact(V1_FINDING, filters);
    }

    @Test
    public void shouldReportExactGroupedCountByDefault() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        seedFilterableFindings();

        final Response response = jersey.target(V1_FINDING + "/grouped")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("6");
        assertThat(response.getHeaderString(TOTAL_COUNT_TYPE_HEADER)).isEqualTo("EXACT");
    }

    @Test
    public void shouldReportLowerBoundGroupedCountWhenBounded() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        seedFilterableFindings();

        // The grouped endpoint has no bounded count query.
        // BOUNDED skips the count and reports the rows served so far as a lower bound.
        final Response response = jersey.target(V1_FINDING + "/grouped")
                .queryParam("totalCount", "BOUNDED")
                .queryParam("pageNumber", "2")
                .queryParam("pageSize", "2")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("4");
        assertThat(response.getHeaderString(TOTAL_COUNT_TYPE_HEADER)).isEqualTo("AT_LEAST");
    }

    @ParameterizedTest
    @MethodSource("projectFilterCombinations")
    public void shouldMatchExactProjectCountWhenBoundedAcrossFilters(Map<String, String> filters) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        final Project project = seedFilterableFindings();

        // One suppressed finding so the suppressed / hasAnalysis permutations discriminate.
        final Component component = createComponent(project, "c-suppressed", "1.0");
        final Vulnerability vulnerability = createVulnerability("INT-SUPP", Severity.LOW);
        qm.addVulnerability(vulnerability, component, "none");
        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(component.getId(), vulnerability.getId()).withSuppress(true)));

        assertBoundedMatchesExact(V1_FINDING + "/project/" + project.getUuid(), filters);
    }

    @Test
    public void shouldRespectAclInBoundedTotalCount() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        enablePortfolioAccessControl();

        final Project accessible = qm.createProject("Accessible", null, "1.0", null, null, null, null, false);
        final Project forbidden = qm.createProject("Forbidden", null, "1.0", null, null, null, null, false);
        accessible.addAccessTeam(super.team);

        for (int i = 0; i < 3; i++) {
            qm.addVulnerability(
                    createVulnerability("Acc-" + i, Severity.HIGH),
                    createComponent(accessible, "Acc " + i, "1.0"),
                    "none");
        }

        for (int i = 0; i < 5; i++) {
            qm.addVulnerability(
                    createVulnerability("Forb-" + i, Severity.HIGH),
                    createComponent(forbidden, "Forb " + i, "1.0"),
                    "none");
        }

        final Response response = jersey.target(V1_FINDING)
                .queryParam("totalCount", "BOUNDED")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("3");
        assertThat(response.getHeaderString(TOTAL_COUNT_TYPE_HEADER)).isEqualTo("EXACT");
    }

    @Test
    public void shouldRejectUnknownTotalCountValue() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Response response = jersey.target(V1_FINDING)
                .queryParam("totalCount", "yes")
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(400);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 400,
                  "title": "Invalid query parameter",
                  "detail": "\\"yes\\" is not a valid value for the totalCount parameter. Valid values are: EXACT, BOUNDED."
                }
                """);
    }

    private static Stream<Arguments> getSARIFFindingsByProjectTestParameters() {
        return Stream.of(
                Arguments.of("INTERNAL", "/unit/sarif/expected-internal.sarif.json"),
                Arguments.of(null, "/unit/sarif/expected-all.sarif.json"));
    }

    private Component createComponent(Project project, String name, String version) {
        Component component = new Component();
        component.setProject(project);
        component.setName(name);
        component.setVersion(version);
        return qm.createComponent(component, false);
    }

    private Vulnerability createVulnerability(String vulnId, Severity severity) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnId(vulnId);
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(severity);
        vulnerability.setCwes(List.of(80, 666));
        return qm.createVulnerability(vulnerability);
    }

    private Vulnerability createVulnerability(
            String vulnId,
            Severity severity,
            String title,
            String description,
            String recommendation,
            Integer cweId,
            Vulnerability.Source source) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnId(vulnId);
        vulnerability.setSource(source);
        vulnerability.setSeverity(severity);
        vulnerability.setTitle(title);
        vulnerability.setDescription(description);
        vulnerability.setRecommendation(recommendation);
        vulnerability.setCwes(List.of(cweId));
        return qm.createVulnerability(vulnerability);
    }

    private Vulnerability createVulnerabilityWithEpss(String vulnId, Severity severity, BigDecimal epssScore) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnId(vulnId);
        vulnerability.setSource(Vulnerability.Source.NVD);
        vulnerability.setSeverity(severity);
        vulnerability.setCwes(List.of(80, 666));
        vulnerability = qm.createVulnerability(vulnerability);

        useJdbiHandle(handle ->
                handle.attach(EpssDao.class).createOrUpdateAll(List.of(new Epss(vulnId, epssScore, BigDecimal.ZERO))));

        return vulnerability;
    }

    private Vulnerability createVulnerabilityWithEpssPercentile(
            String vulnId, Severity severity, BigDecimal epssPercentile) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnId(vulnId);
        vulnerability.setSource(Vulnerability.Source.NVD);
        vulnerability.setSeverity(severity);
        vulnerability.setCwes(List.of(80, 666));
        vulnerability = qm.createVulnerability(vulnerability);

        useJdbiHandle(handle -> handle.attach(EpssDao.class)
                .createOrUpdateAll(List.of(new Epss(vulnId, BigDecimal.ZERO, epssPercentile))));

        return vulnerability;
    }

    /// Creates two findings on distinct components for `Vuln-1` and `Vuln-2` respectively,
    /// such that `Vuln-2` holds the higher value for every orderable column.
    /// To be used by ordering tests to assert the exact sequence for both sort directions.
    private void createOrderedFindings() {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final Component low = createComponent(project, "Component A", "1.0");
        final Component high = createComponent(project, "Component B", "2.0");

        final var vulnLow = new Vulnerability();
        vulnLow.setVulnId("Vuln-1");
        vulnLow.setSource(Vulnerability.Source.NVD);
        vulnLow.setSeverity(Severity.LOW);
        vulnLow.setTitle("Title A");
        vulnLow.setCwes(List.of(80, 666));
        vulnLow.setCvssV2BaseScore(new BigDecimal("1.1"));
        vulnLow.setCvssV3BaseScore(new BigDecimal("1.2"));
        vulnLow.setCvssV4Score(new BigDecimal("1.3"));
        vulnLow.setPublished(Date.from(Instant.parse("2020-01-01T00:00:00Z")));

        final var vulnHigh = new Vulnerability();
        vulnHigh.setVulnId("Vuln-2");
        vulnHigh.setSource(Vulnerability.Source.NVD);
        vulnHigh.setSeverity(Severity.CRITICAL);
        vulnHigh.setTitle("Title B");
        vulnHigh.setCwes(List.of(80, 666));
        vulnHigh.setCvssV2BaseScore(new BigDecimal("9.1"));
        vulnHigh.setCvssV3BaseScore(new BigDecimal("9.2"));
        vulnHigh.setCvssV4Score(new BigDecimal("9.3"));
        vulnHigh.setPublished(Date.from(Instant.parse("2024-01-01T00:00:00Z")));

        qm.addVulnerability(qm.createVulnerability(vulnLow), low, "none");
        qm.addVulnerability(qm.createVulnerability(vulnHigh), high, "none");

        useJdbiHandle(handle -> handle.attach(EpssDao.class)
                .createOrUpdateAll(List.of(
                        new Epss("Vuln-1", new BigDecimal("0.10"), new BigDecimal("0.11")),
                        new Epss("Vuln-2", new BigDecimal("0.90"), new BigDecimal("0.91")))));
    }

    private static final List<Map<String, String>> PORTFOLIO_FILTERS = List.of(
            Map.of("severity", "CRITICAL"),
            Map.of("severity", "CRITICAL,HIGH"),
            Map.of("isKev", "true"),
            Map.of("isKev", "false"),
            Map.of("epssFrom", "0.5"),
            Map.of("epssTo", "0.95"),
            Map.of("epssPercentileFrom", "0.5"),
            Map.of("epssPercentileTo", "0.5"),
            Map.of("sortName", "vulnerability.epssScore"),
            Map.of("sortName", "vulnerability.severity"));

    private static final List<Map<String, String>> PROJECT_FILTERS = List.of(
            Map.of("suppressed", "true"),
            Map.of("hasAnalysis", "true"),
            Map.of("hasAnalysis", "false"),
            Map.of("searchText", "c-crit"),
            Map.of("source", "NVD"),
            Map.of("epssFrom", "0.5"),
            Map.of("epssTo", "0.95"),
            Map.of("isKev", "true"),
            Map.of("isKev", "false"),
            Map.of("sortName", "vulnerability.epssScore"));

    private static Stream<Map<String, String>> portfolioFilterCombinations() {
        return filterCombinations(PORTFOLIO_FILTERS);
    }

    private static Stream<Map<String, String>> projectFilterCombinations() {
        return filterCombinations(PROJECT_FILTERS);
    }

    private static Stream<Map<String, String>> filterCombinations(List<Map<String, String>> filters) {
        final var combinations = new ArrayList<Map<String, String>>();
        combinations.add(Map.of());
        combinations.addAll(filters);

        for (int i = 0; i < filters.size(); i++) {
            for (int j = i + 1; j < filters.size(); j++) {
                if (!Collections.disjoint(
                        filters.get(i).keySet(), filters.get(j).keySet())) {
                    continue;
                }

                final var combined = new LinkedHashMap<>(filters.get(i));
                combined.putAll(filters.get(j));
                combinations.add(combined);
            }
        }

        return combinations.stream();
    }

    private void assertBoundedMatchesExact(String path, Map<String, String> queryParams) {
        var exactTarget = jersey.target(path);
        var boundedTarget = jersey.target(path).queryParam("totalCount", "BOUNDED");

        for (final Map.Entry<String, String> entry : queryParams.entrySet()) {
            exactTarget = exactTarget.queryParam(entry.getKey(), entry.getValue());
            boundedTarget = boundedTarget.queryParam(entry.getKey(), entry.getValue());
        }

        final var exactResponse =
                exactTarget.request().header(X_API_KEY, apiKey).get(Response.class);
        final var boundedResponse =
                boundedTarget.request().header(X_API_KEY, apiKey).get(Response.class);

        assertThat(exactResponse.getStatus())
                .as("exact status for %s", queryParams)
                .isEqualTo(200);
        assertThat(boundedResponse.getStatus())
                .as("bounded status for %s", queryParams)
                .isEqualTo(200);
        assertThat(boundedResponse.getHeaderString(TOTAL_COUNT_HEADER))
                .as("bounded count equals exact count for %s", queryParams)
                .isEqualTo(exactResponse.getHeaderString(TOTAL_COUNT_HEADER));
        assertThat(boundedResponse.getHeaderString(TOTAL_COUNT_TYPE_HEADER))
                .as("bounded type for %s", queryParams)
                .isEqualTo("EXACT");
        assertThatJson(getPlainTextBody(boundedResponse))
                .as("bounded count matches returned findings for %s", queryParams)
                .isArray()
                .hasSize(Integer.parseInt(boundedResponse.getHeaderString(TOTAL_COUNT_HEADER)));
    }

    private Project seedFilterableFindings() {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        qm.addVulnerability(
                createVulnerability("INT-CRIT", Severity.CRITICAL), createComponent(project, "c-crit", "1.0"), "none");
        qm.addVulnerability(
                createVulnerability("INT-HIGH", Severity.HIGH), createComponent(project, "c-high", "1.0"), "none");
        qm.addVulnerability(
                createVulnerability("INT-MED", Severity.MEDIUM), createComponent(project, "c-med", "1.0"), "none");

        final Vulnerability kevVuln = createVulnerability("INT-KEV", Severity.HIGH);
        qm.addVulnerability(kevVuln, createComponent(project, "c-kev", "1.0"), "none");
        useJdbiTransaction(handle -> handle.attach(KevDao.class)
                .upsertBatch(
                        "cisa",
                        List.of(new KevAssertion(
                                "INTERNAL",
                                "INT-KEV",
                                null,
                                null,
                                null,
                                null,
                                JsonNodeFactory.instance.objectNode()))));

        final Vulnerability epssVuln =
                createVulnerabilityWithEpss("CVE-2021-0001", Severity.HIGH, new BigDecimal("0.90"));
        qm.addVulnerability(epssVuln, createComponent(project, "c-epss", "1.0"), "none");

        final Vulnerability epssPercentileVuln =
                createVulnerabilityWithEpssPercentile("CVE-2021-0002", Severity.HIGH, new BigDecimal("0.80"));
        qm.addVulnerability(epssPercentileVuln, createComponent(project, "c-epss-percentile", "1.0"), "none");

        return project;
    }
}
