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
package org.dependencytrack.e2e;

import feign.Feign;
import feign.jaxrs3.JAXRS3Contract;
import org.dependencytrack.e2e.api.ApiAuthInterceptor;
import org.dependencytrack.e2e.api.ApiV1Client;
import org.dependencytrack.e2e.api.CompositeDecoder;
import org.dependencytrack.e2e.api.CompositeEncoder;
import org.dependencytrack.e2e.api.model.ApiKey;
import org.dependencytrack.e2e.api.model.BomUploadRequest;
import org.dependencytrack.e2e.api.model.CreateTeamRequest;
import org.dependencytrack.e2e.api.model.EventTokenResponse;
import org.dependencytrack.e2e.api.model.Project;
import org.dependencytrack.e2e.api.model.Team;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.PullPolicy;
import org.testcontainers.utility.DockerImageName;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * Verifies that the bundled image (PostgreSQL, API server, and frontend in one container)
 * starts without any configuration and works the way Testcontainers users would use it.
 */
class BundleImageE2ET {

    private static final DockerImageName BUNDLE_IMAGE = DockerImageName.parse("ghcr.io/dependencytrack/bundle")
            .withTag(Optional.ofNullable(System.getenv("BUNDLE_VERSION")).orElse("local"));

    private GenericContainer<?> container;
    private String baseUrl;

    @BeforeEach
    @SuppressWarnings("resource")
    void beforeEach() {
        // Deliberately no environment variables: the image must work without configuration.
        container = new GenericContainer<>(BUNDLE_IMAGE)
                .withImagePullPolicy(
                        "local".equals(BUNDLE_IMAGE.getVersionPart())
                                ? PullPolicy.defaultPolicy()
                                : PullPolicy.alwaysPull())
                .withExposedPorts(8080)
                .waitingFor(Wait.forHttp("/api/version")
                        .forPort(8080)
                        .forStatusCode(200)
                        .withStartupTimeout(Duration.ofMinutes(3)))
                .withLogConsumer(new Slf4jLogConsumer(LoggerFactory.getLogger("org.dependencytrack.e2e.bundle"))
                        .withSeparateOutputStreams());
        container.start();

        baseUrl = "http://%s:%d".formatted(container.getHost(), container.getMappedPort(8080));
    }

    @AfterEach
    void afterEach() {
        ApiAuthInterceptor.reset();
        Optional.ofNullable(container).ifPresent(GenericContainer::stop);
    }

    @Test
    void shouldServeFrontendWithSameOriginApi() throws Exception {
        try (final HttpClient httpClient = HttpClient.newHttpClient()) {
            final HttpResponse<String> indexResponse = httpClient.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/")).build(), HttpResponse.BodyHandlers.ofString());
            assertThat(indexResponse.statusCode()).isEqualTo(200);
            assertThat(indexResponse.body()).containsIgnoringCase("<!doctype html");

            // Client-side routes must fall back to index.html.
            final HttpResponse<String> routeResponse = httpClient.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/projects")).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(routeResponse.statusCode()).isEqualTo(200);
            assertThat(routeResponse.body()).isEqualTo(indexResponse.body());

            // An empty API_BASE_URL makes the frontend call the API on its own origin,
            // which is what makes it work behind Testcontainers' random port mapping.
            final HttpResponse<String> configResponse = httpClient.send(
                    HttpRequest.newBuilder(URI.create(baseUrl + "/static/config.json"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(configResponse.statusCode()).isEqualTo(200);
            assertThat(configResponse.body()).containsPattern("\"API_BASE_URL\"\\s*:\\s*(\"\"|null)");
        }
    }

    @Test
    void shouldProcessUploadedBom() throws Exception {
        final ApiV1Client client = Feign.builder()
                .contract(new JAXRS3Contract())
                .decoder(new CompositeDecoder())
                .encoder(new CompositeEncoder())
                .requestInterceptor(new ApiAuthInterceptor())
                .target(ApiV1Client.class, baseUrl);

        client.forcePasswordChange("admin", "admin", "admin123", "admin123");
        ApiAuthInterceptor.setBearerToken(client.login("admin", "admin123"));

        final Team team = client.createTeam(new CreateTeamRequest("bundle"));
        final ApiKey apiKey = client.createApiKey(team.uuid());
        client.addPermissionToTeam(team.uuid(), "BOM_UPLOAD");
        client.addPermissionToTeam(team.uuid(), "PROJECT_CREATION_UPLOAD");
        client.addPermissionToTeam(team.uuid(), "VIEW_PORTFOLIO");
        ApiAuthInterceptor.setApiKey(apiKey.key());

        final byte[] bomBytes = getClass()
                .getResourceAsStream("/dtrack-apiserver-4.5.0.bom.json")
                .readAllBytes();
        final EventTokenResponse response = client.uploadBom(new BomUploadRequest(
                "bundle", "1.0.0", true, Base64.getEncoder().encodeToString(bomBytes)));
        assertThat(response.token()).isNotEmpty();

        await("BOM processing")
                .atMost(Duration.ofSeconds(60))
                .pollDelay(Duration.ofMillis(250))
                .untilAsserted(() -> assertThat(
                                client.isEventBeingProcessed(response.token()).processing())
                        .isFalse());

        final Project project = client.lookupProject("bundle", "1.0.0");
        assertThat(project).isNotNull();
    }
}
