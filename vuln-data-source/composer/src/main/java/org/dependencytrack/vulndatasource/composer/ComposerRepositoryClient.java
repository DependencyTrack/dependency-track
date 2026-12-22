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
package org.dependencytrack.vulndatasource.composer;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/// Client for the `security-advisories` API that Composer repositories advertise in their `packages.json`.
final class ComposerRepositoryClient {

    private static final Logger LOGGER = LoggerFactory.getLogger(ComposerRepositoryClient.class);
    private static final Duration REQUEST_TIMEOUT = Duration.ofMinutes(2);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    ComposerRepositoryClient(HttpClient httpClient, ObjectMapper objectMapper) {
        this.httpClient = httpClient;
        this.objectMapper = objectMapper;
    }

    /// @return The URL of the repository's advisory API, as advertised in its `packages.json`.
    /// @throws IOException When the repository can't be reached, or doesn't advertise an advisory API.
    URI resolveAdvisoryApiUrl(URI repositoryUrl) throws IOException, InterruptedException {
        final String repositoryUrlString = repositoryUrl.toString();
        final URI packagesUrl = repositoryUrlString.endsWith(".json")
                ? repositoryUrl
                : URI.create(repositoryUrlString.replaceAll("/+$", "") + "/packages.json");

        final String apiUrl =
                getJson(packagesUrl).path("security-advisories").path("api-url").asText("");
        if (apiUrl.isBlank()) {
            throw new IOException(
                    "Repository %s does not advertise a security advisories API".formatted(repositoryUrl));
        }

        try {
            return packagesUrl.resolve(apiUrl);
        } catch (IllegalArgumentException e) {
            throw new IOException(
                    "Repository %s advertises an invalid security advisories API URL: %s"
                            .formatted(repositoryUrl, apiUrl),
                    e);
        }
    }

    /// @return All advisories of the repository. Malformed advisories, and those without ID or package name, are
    /// omitted.
    List<ComposerAdvisory> fetchAdvisories(URI repositoryUrl) throws IOException, InterruptedException {
        final URI apiUrl = resolveAdvisoryApiUrl(repositoryUrl);

        // The API returns advisories either for given packages, or for all packages when asked
        // for changes since a point in time. Asking for changes since the epoch yields everything.
        final String separator = apiUrl.getRawQuery() == null ? "?" : "&";
        final JsonNode advisoriesNode =
                getJson(URI.create(apiUrl + separator + "updatedSince=0")).path("advisories");

        final var advisories = new ArrayList<ComposerAdvisory>();
        // Repositories without advisories serve an empty array instead of an object.
        for (final JsonNode packageAdvisoriesNode : advisoriesNode) {
            for (final JsonNode advisoryNode : packageAdvisoriesNode) {
                final ComposerAdvisory advisory;
                try {
                    advisory = objectMapper.treeToValue(advisoryNode, ComposerAdvisory.class);
                } catch (JsonProcessingException e) {
                    // One malformed advisory must not keep all others from being mirrored.
                    LOGGER.warn("Skipping malformed security advisory of {}", repositoryUrl, e);
                    continue;
                }
                if (isBlank(advisory.advisoryId()) || isBlank(advisory.packageName())) {
                    continue;
                }

                advisories.add(advisory);
            }
        }

        return advisories;
    }

    private JsonNode getJson(URI url) throws IOException, InterruptedException {
        final HttpRequest request = HttpRequest.newBuilder(url)
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json")
                .GET()
                .build();

        final HttpResponse<InputStream> response = httpClient.send(request, BodyHandlers.ofInputStream());
        try (final InputStream body = response.body()) {
            if (response.statusCode() != 200) {
                throw new IOException("Unexpected response code %d from %s".formatted(response.statusCode(), url));
            }

            return objectMapper.readTree(body);
        }
    }

    private static boolean isBlank(@Nullable String value) {
        return value == null || value.isBlank();
    }
}
