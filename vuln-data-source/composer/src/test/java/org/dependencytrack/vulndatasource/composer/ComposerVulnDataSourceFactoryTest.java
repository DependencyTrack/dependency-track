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

import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.config.RuntimeConfigMapper;
import org.dependencytrack.plugin.testing.AbstractExtensionFactoryTest;
import org.dependencytrack.plugin.testing.ExtensionContextBuilder;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Set;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class ComposerVulnDataSourceFactoryTest
        extends AbstractExtensionFactoryTest<VulnDataSource, ComposerVulnDataSourceFactory> {

    protected ComposerVulnDataSourceFactoryTest() {
        super(ComposerVulnDataSourceFactory.class);
    }

    @Test
    void shouldDefaultToDrupalAndPackagistRepositories() {
        final var defaultConfig = (ComposerVulnDataSourceConfigV1)
                ((RuntimeConfigurable) factory).runtimeConfigSpec().defaultConfig();

        assertThat(defaultConfig.isEnabled()).isFalse();
        assertThat(defaultConfig.getRepositoryUrls())
                .containsExactly(URI.create("https://packages.drupal.org/8"), URI.create("https://packagist.org"));
    }

    @Test
    void shouldRejectEnabledConfigWithoutRepositories() {
        final var config =
                new ComposerVulnDataSourceConfigV1().withEnabled(true).withRepositoryUrls(Set.of());

        assertThatExceptionOfType(InvalidRuntimeConfigException.class)
                .isThrownBy(() -> RuntimeConfigMapper.getInstance()
                        .validate(config, ((RuntimeConfigurable) factory).runtimeConfigSpec()));
    }

    @Test
    void shouldRejectRepositoryUrlThatIsNotHttp() {
        final var config = new ComposerVulnDataSourceConfigV1()
                .withEnabled(true)
                .withRepositoryUrls(Set.of(URI.create("file:///etc/composer")));

        assertThatExceptionOfType(InvalidRuntimeConfigException.class)
                .isThrownBy(() -> RuntimeConfigMapper.getInstance()
                        .validate(config, ((RuntimeConfigurable) factory).runtimeConfigSpec()));
    }

    @Nested
    @WireMockTest
    class TestMethodTest {

        @Test
        void shouldPassWhenRepositoryAdvertisesAdvisoryApi(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/8/packages.json"))
                    .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                            {"security-advisories": {"api-url": "/8/security-advisories"}}
                            """)));
            factory.init(new ExtensionContextBuilder().build());

            // A trailing slash must not end up as "//packages.json".
            final var config = new ComposerVulnDataSourceConfigV1()
                    .withEnabled(true)
                    .withRepositoryUrls(Set.of(URI.create(wmRuntimeInfo.getHttpBaseUrl() + "/8/")));

            assertThat(factory.test(config).isFailed()).isFalse();
        }

        @Test
        void shouldFailWhenRepositoryDoesNotAdvertiseAdvisoryApi(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/packages.json"))
                    .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                            {"packages": []}
                            """)));
            factory.init(new ExtensionContextBuilder().build());

            final var config = new ComposerVulnDataSourceConfigV1()
                    .withEnabled(true)
                    .withRepositoryUrls(Set.of(URI.create(wmRuntimeInfo.getHttpBaseUrl())));

            assertThat(factory.test(config).isFailed()).isTrue();
        }
    }
}
