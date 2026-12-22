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
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffectedVersions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.tuple;

@WireMockTest
class ComposerVulnDataSourceTest {

    @Test
    void shouldMirrorDrupalAdvisoriesUnderTheirOwnIds(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubRepository("/8", "/8/security-advisories", resource("/drupal-advisories.json"));

        final List<Bom> bovs = mirror(wmRuntimeInfo.getHttpBaseUrl() + "/8");

        assertThat(bovs).hasSize(4);
        assertThat(bovs)
                .extracting(bov -> bov.getVulnerabilities(0).getSource().getName())
                .containsOnly("DRUPAL");
        assertThat(bovs)
                .extracting(bov -> bov.getVulnerabilities(0).getId())
                .containsExactly("SA-CONTRIB-2024-002", "SA-CORE-2020-013", "SA-CORE-2023-005", "SA-CONTRIB-2017-094");

        final Vulnerability withCve = bovs.get(0).getVulnerabilities(0);
        assertThat(withCve.getReferencesList()).singleElement().satisfies(reference -> {
            assertThat(reference.getId()).isEqualTo("CVE-2024-13238");
            assertThat(reference.getSource().getName()).isEqualTo("NVD");
        });
        assertThat(bovs.get(0).getComponentsList())
                .extracting(Component::getPurl)
                .containsExactly("pkg:composer/drupal/typogrify");

        final Vulnerability unsupportedModule = bovs.get(3).getVulnerabilities(0);
        assertThat(unsupportedModule.getAffects(0).getVersionsList())
                .extracting(VulnerabilityAffectedVersions::getRange)
                .containsExactly("vers:composer/*");
    }

    @Test
    void shouldMirrorPackagistAdvisoriesUnderGhsaOrCveIdWherePossible(WireMockRuntimeInfo wmRuntimeInfo)
            throws Exception {
        stubRepository("", "/api/security-advisories/", resource("/packagist-advisories.json"));

        final List<Bom> bovs = mirror(wmRuntimeInfo.getHttpBaseUrl());

        assertThat(bovs)
                .extracting(
                        bov -> bov.getVulnerabilities(0).getId(),
                        bov -> bov.getVulnerabilities(0).getSource().getName())
                .containsExactly(
                        tuple("GHSA-4c64-w8fg-xcq2", "GITHUB"),
                        tuple("CVE-2018-7269", "NVD"),
                        tuple("PKSA-32g2-byr9-drtw", "COMPOSER"),
                        tuple("GHSA-6m7g-c5jv-w9g5", "GITHUB"));

        // yiisoft/yii2 and yiisoft/yii2-dev each have an advisory for the same GHSA.
        assertThat(bovs.get(0).getComponentsList())
                .extracting(Component::getPurl)
                .containsExactly("pkg:composer/yiisoft/yii2", "pkg:composer/yiisoft/yii2-dev");

        assertThat(bovs.get(3).getVulnerabilities(0).getAffects(0).getVersionsList())
                .extracting(VulnerabilityAffectedVersions::getRange)
                .hasSize(3);
    }

    @Test
    void shouldMergeAdvisoriesForSameVulnerabilityAcrossRepositories(WireMockRuntimeInfo wmRuntimeInfo)
            throws Exception {
        stubRepository("/a", "/a/advisories", /* language=JSON */ """
                {
                  "advisories": {
                    "acme/app": [
                      {
                        "advisoryId": "PKSA-aaaa-aaaa-aaaa",
                        "packageName": "acme/app",
                        "remoteId": "GHSA-4c64-w8fg-xcq2",
                        "affectedVersions": "<1.0"
                      }
                    ]
                  }
                }
                """);
        stubRepository("/b", "/b/advisories", /* language=JSON */ """
                {
                  "advisories": {
                    "acme/lib": [
                      {
                        "advisoryId": "PKSA-bbbb-bbbb-bbbb",
                        "packageName": "acme/lib",
                        "remoteId": "GHSA-4c64-w8fg-xcq2",
                        "affectedVersions": "<2.0"
                      }
                    ]
                  }
                }
                """);

        final List<Bom> bovs = mirror(wmRuntimeInfo.getHttpBaseUrl() + "/a", wmRuntimeInfo.getHttpBaseUrl() + "/b");

        assertThat(bovs)
                .singleElement()
                .satisfies(bov -> assertThat(bov.getComponentsList())
                        .extracting(Component::getPurl)
                        .containsExactly("pkg:composer/acme/app", "pkg:composer/acme/lib"));
    }

    @Test
    void shouldSkipMalformedAdvisoryAndMirrorTheOthers(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubRepository("", "/advisories", /* language=JSON */ """
                {
                  "advisories": {
                    "acme/app": [
                      {
                        "advisoryId": "PKSA-aaaa-aaaa-aaaa",
                        "packageName": "acme/app",
                        "affectedVersions": "<1.0",
                        "sources": "not-a-list"
                      },
                      {
                        "advisoryId": "PKSA-bbbb-bbbb-bbbb",
                        "packageName": "acme/app",
                        "affectedVersions": "<2.0"
                      }
                    ]
                  }
                }
                """);

        assertThat(mirror(wmRuntimeInfo.getHttpBaseUrl()))
                .extracting(bov -> bov.getVulnerabilities(0).getId())
                .containsExactly("PKSA-bbbb-bbbb-bbbb");
    }

    @Test
    void shouldEmitNothingWhenRepositoryHasNoAdvisories(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        // PHP serializes an empty map as an empty array.
        stubRepository("", "/advisories", /* language=JSON */ """
                {"advisories": []}
                """);

        assertThat(mirror(wmRuntimeInfo.getHttpBaseUrl())).isEmpty();
    }

    @Test
    void shouldFailWithoutEmittingWhenAnyRepositoryCanNotBeFetched(WireMockRuntimeInfo wmRuntimeInfo) {
        stubRepository("/a", "/a/advisories", resource("/drupal-advisories.json"));
        stubFor(get(urlPathEqualTo("/b/packages.json")).willReturn(aResponse().withStatus(503)));

        assertThatExceptionOfType(UncheckedIOException.class)
                .isThrownBy(() -> mirror(wmRuntimeInfo.getHttpBaseUrl() + "/a", wmRuntimeInfo.getHttpBaseUrl() + "/b"))
                .withMessageContaining("/b");
    }

    @Test
    void shouldFailWhenRepositoryDoesNotAdvertiseAdvisoryApi(WireMockRuntimeInfo wmRuntimeInfo) {
        stubFor(get(urlPathEqualTo("/packages.json"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                {"packages": []}
                """)));

        assertThatExceptionOfType(UncheckedIOException.class)
                .isThrownBy(() -> mirror(wmRuntimeInfo.getHttpBaseUrl()))
                .withStackTraceContaining("does not advertise a security advisories API");
    }

    private static void stubRepository(String repositoryPath, String advisoryApiPath, String advisoriesJson) {
        // The API URL is relative on purpose: repositories may advertise it either way.
        stubFor(get(urlPathEqualTo(repositoryPath + "/packages.json"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {"security-advisories": {"metadata": true, "api-url": "%s"}}
                        """.formatted(advisoryApiPath))));
        stubFor(get(urlPathEqualTo(advisoryApiPath))
                .withQueryParam("updatedSince", equalTo("0"))
                .willReturn(aResponse().withStatus(200).withBody(advisoriesJson)));
    }

    private static List<Bom> mirror(String... repositoryUrls) {
        final var client = new ComposerRepositoryClient(HttpClient.newHttpClient(), new ObjectMapper());
        final List<URI> urls = List.of(repositoryUrls).stream().map(URI::create).toList();

        final var bovs = new ArrayList<Bom>();
        try (final var dataSource = new ComposerVulnDataSource(client, urls, true)) {
            while (dataSource.hasNext()) {
                bovs.add(dataSource.next());
            }
        }

        return bovs;
    }

    private static String resource(String name) {
        try (final var inputStream = ComposerVulnDataSourceTest.class.getResourceAsStream(name)) {
            return new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
