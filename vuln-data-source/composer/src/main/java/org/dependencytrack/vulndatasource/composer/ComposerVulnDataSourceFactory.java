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

import com.fasterxml.jackson.databind.ObjectMapper;
import org.dependencytrack.plugin.api.ExtensionContext;
import org.dependencytrack.plugin.api.ExtensionTestResult;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.Testable;
import org.dependencytrack.plugin.api.config.ConfigRegistry;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfig;
import org.dependencytrack.plugin.api.config.RuntimeConfigSpec;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.dependencytrack.vulndatasource.api.VulnDataSourceFactory;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

final class ComposerVulnDataSourceFactory implements VulnDataSourceFactory, RuntimeConfigurable, Testable {

    private static final Logger LOGGER = LoggerFactory.getLogger(ComposerVulnDataSourceFactory.class);
    private static final URI DRUPAL_REPOSITORY_URL = URI.create("https://packages.drupal.org/8");
    private static final URI PACKAGIST_REPOSITORY_URL = URI.create("https://packagist.org");

    private final ObjectMapper objectMapper = new ObjectMapper();
    private @Nullable ConfigRegistry configRegistry;
    private @Nullable HttpClient httpClient;

    @Override
    public String extensionName() {
        return "composer";
    }

    @Override
    public String displayName() {
        return "Composer";
    }

    @Override
    public Class<? extends VulnDataSource> extensionClass() {
        return ComposerVulnDataSource.class;
    }

    @Override
    public int priority() {
        return PRIORITY_HIGHEST + 100;
    }

    @Override
    public void init(ExtensionContext context) {
        this.configRegistry = context.configRegistry();
        this.httpClient = context.httpClient();
    }

    @Override
    public RuntimeConfigSpec runtimeConfigSpec() {
        final var defaultConfig = new ComposerVulnDataSourceConfigV1()
                .withEnabled(false)
                .withAliasSyncEnabled(true)
                .withRepositoryUrls(new LinkedHashSet<>(List.of(DRUPAL_REPOSITORY_URL, PACKAGIST_REPOSITORY_URL)));

        return RuntimeConfigSpec.of(defaultConfig, config -> {
            if (!config.isEnabled()) {
                return;
            }

            final Set<URI> repositoryUrls = config.getRepositoryUrls();
            if (repositoryUrls == null || repositoryUrls.isEmpty()) {
                throw new InvalidRuntimeConfigException("No repository URL provided");
            }
            for (final URI repositoryUrl : repositoryUrls) {
                final String scheme = repositoryUrl.getScheme();
                if (repositoryUrl.getHost() == null || (!"https".equals(scheme) && !"http".equals(scheme))) {
                    throw new InvalidRuntimeConfigException(
                            "Repository URL %s is not an absolute HTTP(S) URL".formatted(repositoryUrl));
                }
            }
        });
    }

    @Override
    public boolean isDataSourceEnabled() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        return configRegistry
                .getRuntimeConfig(ComposerVulnDataSourceConfigV1.class)
                .isEnabled();
    }

    @Override
    public VulnDataSource create() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        requireNonNull(httpClient, "httpClient must not be null");

        final var config = configRegistry.getRuntimeConfig(ComposerVulnDataSourceConfigV1.class);
        if (!config.isEnabled()) {
            throw new IllegalStateException("Vulnerability data source is disabled and cannot be created");
        }

        final Set<URI> repositoryUrls = config.getRepositoryUrls();
        return new ComposerVulnDataSource(
                new ComposerRepositoryClient(httpClient, objectMapper),
                repositoryUrls != null ? repositoryUrls : Set.of(),
                !Boolean.FALSE.equals(config.getAliasSyncEnabled()));
    }

    @Override
    public ExtensionTestResult test(@Nullable RuntimeConfig runtimeConfig) {
        requireNonNull(httpClient, "httpClient must not be null");
        requireNonNull(runtimeConfig, "runtimeConfig must not be null");

        final var config = (ComposerVulnDataSourceConfigV1) runtimeConfig;
        final var testResult = ExtensionTestResult.ofChecks("advisory_api");
        if (!config.isEnabled() || config.getRepositoryUrls() == null) {
            return testResult;
        }

        final var client = new ComposerRepositoryClient(httpClient, objectMapper);
        for (final URI repositoryUrl : config.getRepositoryUrls()) {
            try {
                client.resolveAdvisoryApiUrl(repositoryUrl);
            } catch (IOException e) {
                LOGGER.warn("Failed to resolve the security advisories API of {}", repositoryUrl, e);
                return testResult.fail(
                        "advisory_api",
                        "No security advisories API found for %s, check logs for details".formatted(repositoryUrl));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return testResult.fail("advisory_api", "Interrupted while testing %s".formatted(repositoryUrl));
            }
        }

        return testResult.pass("advisory_api");
    }
}
