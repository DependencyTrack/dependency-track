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
package org.dependencytrack.vulndatasource.nvd;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.json.JsonReadFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.google.protobuf.util.Timestamps;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffectedVersions;
import org.dependencytrack.plugin.testing.MockKeyValueStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@WireMockTest
class NvdVulnDataSourceTest {

    private NvdVulnDataSource dataSource;
    private MockKeyValueStore kvStore;

    @AfterEach
    void afterEach() {
        if (dataSource != null) {
            dataSource.close();
        }
    }

    @Test
    void shouldIterateCvesFromModifiedFeed(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0001",
                                        "lastModified": "2024-01-01T00:00:00.000",
                                        "descriptions": [
                                          {
                                            "lang": "en",
                                            "value": "Test vulnerability"
                                          }
                                        ],
                                        "metrics": {}
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        assertThat(dataSource.hasNext()).isTrue();

        final Bom bov = dataSource.next();
        assertThat(bov).isNotNull();
        assertThat(bov.getVulnerabilitiesCount()).isEqualTo(1);

        final Vulnerability vuln = bov.getVulnerabilities(0);
        assertThat(vuln.getId()).isEqualTo("CVE-2024-0001");
        assertThat(vuln.getSource().getName()).isEqualTo("NVD");
        assertThat(vuln.getDescription()).isEqualTo("Test vulnerability");

        dataSource.markProcessed(bov);

        assertThat(dataSource.hasNext()).isFalse();
    }

    @Test
    void shouldExtractAffectedCpesFromFeed(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2026-12-08T17:18:50.077Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2026-103645",
                                        "sourceIdentifier": "a59d8014-47c4-4630-ab43-e1b13cbe58e3",
                                        "lastModified": "2026-12-08T17:18:50.077",
                                        "descriptions": [
                                          {
                                            "lang": "en",
                                            "value": "Qt vulnerability with affected key"
                                          }
                                        ],
                                        "affected": [
                                          {
                                            "source": "a59d8014-47c4-4630-ab43-e1b13cbe58e3",
                                            "affectedData": [
                                              {
                                                "vendor": "qt",
                                                "product": "qt",
                                                "defaultStatus": "unaffected",
                                                "cpes": [
                                                  "cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*",
                                                  "cpe:2.3:a:qt:qtbase:*:*:*:*:*:*:*:*",
                                                  "cpe:2.3:a:qt:qt5compat:*:*:*:*:*:*:*:*"
                                                ],
                                                "versions": [
                                                  {
                                                    "version": "0",
                                                    "lessThan": "5.0.0",
                                                    "versionType": "python",
                                                    "status": "unknown"
                                                  },
                                                  {
                                                    "version": "5.0.0",
                                                    "lessThan": "6.8.9",
                                                    "versionType": "python",
                                                    "status": "affected"
                                                  },
                                                  {
                                                    "version": "6.9.0",
                                                    "lessThan": "6.11.3",
                                                    "versionType": "python",
                                                    "status": "affected"
                                                  }
                                                ]
                                              }
                                            ]
                                          }
                                        ]
                                      }
                                    },
                                    {
                                      "cve": {
                                        "id": "CVE-2026-103646",
                                        "lastModified": "2026-12-08T17:18:50.077",
                                        "descriptions": [
                                          {
                                            "lang": "en",
                                            "value": "Follow-up CVE without affected key"
                                          }
                                        ]
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        assertThat(dataSource.hasNext()).isTrue();
        final Bom firstBom = dataSource.next();
        assertThat(firstBom).isNotNull();
        assertThat(firstBom.getVulnerabilities(0).getId()).isEqualTo("CVE-2026-103645");
        assertThat(firstBom.getComponentsList())
                .extracting(Component::getCpe)
                .containsExactlyInAnyOrder(
                        "cpe:2.3:a:qt:qt:*:*:*:*:*:*:*:*",
                        "cpe:2.3:a:qt:qtbase:*:*:*:*:*:*:*:*",
                        "cpe:2.3:a:qt:qt5compat:*:*:*:*:*:*:*:*");
        assertThat(firstBom.getVulnerabilities(0).getAffectsList())
                .hasSize(3)
                .allSatisfy(affects -> assertThat(affects.getVersionsList())
                        .extracting(VulnerabilityAffectedVersions::getRange)
                        .containsExactlyInAnyOrder("vers:generic/>=5.0.0|<6.8.9", "vers:generic/>=6.9.0|<6.11.3"));
        dataSource.markProcessed(firstBom);

        assertThat(dataSource.hasNext()).isTrue();
        final Bom secondBom = dataSource.next();
        assertThat(secondBom).isNotNull();
        assertThat(secondBom.getVulnerabilities(0).getId()).isEqualTo("CVE-2026-103646");
        assertThat(secondBom.getComponentsList()).isEmpty();
        assertThat(secondBom.getVulnerabilities(0).getAffectsList()).isEmpty();
        dataSource.markProcessed(secondBom);

        assertThat(dataSource.hasNext()).isFalse();
    }

    @Test
    void shouldIgnoreAffectedWhenConfigurationsPresent(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2026-12-08T17:18:50.077Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2026-99910",
                                        "sourceIdentifier": "example-cna",
                                        "lastModified": "2026-12-08T17:18:50.077",
                                        "descriptions": [
                                          { "lang": "en", "value": "Has NIST configurations and CNA affected" }
                                        ],
                                        "configurations": [
                                          {
                                            "nodes": [
                                              {
                                                "operator": "OR",
                                                "negate": false,
                                                "cpeMatch": [
                                                  {
                                                    "vulnerable": true,
                                                    "criteria": "cpe:2.3:a:example:nist_only:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "1.0.0",
                                                    "versionEndExcluding": "2.0.0"
                                                  }
                                                ]
                                              }
                                            ]
                                          }
                                        ],
                                        "affected": [
                                          {
                                            "source": "example-cna",
                                            "affectedData": [
                                              {
                                                "defaultStatus": "unaffected",
                                                "cpes": [ "cpe:2.3:a:example:should_ignore:*:*:*:*:*:*:*:*" ],
                                                "versions": [
                                                  {
                                                    "version": "1.5.0",
                                                    "lessThan": "1.6.0",
                                                    "status": "affected"
                                                  }
                                                ]
                                              }
                                            ]
                                          }
                                        ]
                                      }
                                    },
                                    {
                                      "cve": {
                                        "id": "CVE-2026-99911",
                                        "sourceIdentifier": "example-cna",
                                        "lastModified": "2026-12-08T17:18:50.077",
                                        "descriptions": [
                                          { "lang": "en", "value": "No NIST configurations, uses CNA affected" }
                                        ],
                                        "affected": [
                                          {
                                            "source": "example-cna",
                                            "affectedData": [
                                              {
                                                "defaultStatus": "unaffected",
                                                "cpes": [ "cpe:2.3:a:example:fallback_only:*:*:*:*:*:*:*:*" ],
                                                "versions": [
                                                  {
                                                    "version": "3.0.0",
                                                    "lessThan": "3.2.0",
                                                    "status": "affected"
                                                  }
                                                ]
                                              }
                                            ]
                                          }
                                        ]
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        assertThat(dataSource.hasNext()).isTrue();
        final Bom firstBom = dataSource.next();
        assertThat(firstBom.getVulnerabilities(0).getId()).isEqualTo("CVE-2026-99910");
        assertThat(firstBom.getComponentsList())
                .extracting(Component::getCpe)
                .containsExactly("cpe:2.3:a:example:nist_only:*:*:*:*:*:*:*:*");
        assertThat(firstBom.getVulnerabilities(0).getAffects(0).getVersionsList())
                .extracting(VulnerabilityAffectedVersions::getRange)
                .containsExactly("vers:generic/>=1.0.0|<2.0.0");
        dataSource.markProcessed(firstBom);

        assertThat(dataSource.hasNext()).isTrue();
        final Bom secondBom = dataSource.next();
        assertThat(secondBom.getVulnerabilities(0).getId()).isEqualTo("CVE-2026-99911");
        assertThat(secondBom.getComponentsList())
                .extracting(Component::getCpe)
                .containsExactly("cpe:2.3:a:example:fallback_only:*:*:*:*:*:*:*:*");
        assertThat(secondBom.getVulnerabilities(0).getAffects(0).getVersionsList())
                .extracting(VulnerabilityAffectedVersions::getRange)
                .containsExactly("vers:generic/>=3.0.0|<3.2.0");
        dataSource.markProcessed(secondBom);

        assertThat(dataSource.hasNext()).isFalse();
    }

    @Test
    void shouldHandleFeedsUrlWithTrailingSlash(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip("{\"vulnerabilities\": []}"))));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl() + "/");

        assertThat(dataSource.hasNext()).isFalse();
        verify(getRequestedFor(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz")));
    }

    @Test
    void markProcessedShouldThrowWhenBovHasUnexpectedVulnCount(WireMockRuntimeInfo wmRuntimeInfo) {
        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        final var bov = Bom.newBuilder()
                .addVulnerabilities(Vulnerability.newBuilder().setId("CVE-123"))
                .addVulnerabilities(Vulnerability.newBuilder().setId("CVE-456"))
                .build();

        assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(() -> dataSource.markProcessed(bov))
                .withMessage("BOV must have exactly one vulnerability, but has 2");
    }

    @Test
    void shouldSkipCvesBelowWatermark(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        kvStore = new MockKeyValueStore();
        kvStore.put(
                "watermark",
                String.valueOf(Instant.parse("2024-06-01T00:00:00Z").toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2025-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0001",
                                        "lastModified": "2024-01-01T00:00:00.000",
                                        "descriptions": [{"lang": "en", "value": "Below watermark"}],
                                        "metrics": {}
                                      }
                                    },
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0002",
                                        "lastModified": "2024-12-01T00:00:00.000",
                                        "descriptions": [{"lang": "en", "value": "Above watermark"}],
                                        "metrics": {}
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        assertThat(dataSource.hasNext()).isTrue();
        assertThat(dataSource.next().getVulnerabilities(0).getId()).isEqualTo("CVE-2024-0002");
        assertThat(dataSource.hasNext()).isFalse();
    }

    @Test
    void shouldSkipFeedWhenDigestUnchanged(WireMockRuntimeInfo wmRuntimeInfo) {
        kvStore = new MockKeyValueStore();
        kvStore.put("feed-digest:modified", "0000000000000000000000000000000000000000000000000000000000000000");

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        assertThat(dataSource.hasNext()).isFalse();
        verify(0, getRequestedFor(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz")));
    }

    @Test
    void shouldSkipFeedWhenBelowWatermark(WireMockRuntimeInfo wmRuntimeInfo) {
        kvStore = new MockKeyValueStore();
        kvStore.put(
                "watermark",
                String.valueOf(Instant.parse("2024-06-01T00:00:00Z").toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        assertThat(dataSource.hasNext()).isFalse();
        verify(0, getRequestedFor(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz")));
    }

    @Test
    void shouldSkipYearFeedsWhenWatermarkCoveredByModifiedFeed(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        final Instant watermark = Instant.now().minus(Duration.ofDays(1));

        kvStore = new MockKeyValueStore();
        kvStore.put("watermark", String.valueOf(watermark.toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2024.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:%s
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """.formatted(watermark.minusSeconds(1)))));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:%s
                                sha256:1111111111111111111111111111111111111111111111111111111111111111
                                """.formatted(Instant.now()))));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip("{\"vulnerabilities\": []}"))));

        dataSource = createDataSource(
                wmRuntimeInfo.getHttpBaseUrl(),
                kvStore,
                List.of(new NvdDataFeed.YearDataFeed(2024), new NvdDataFeed.ModifiedDataFeed()));

        assertThat(dataSource.hasNext()).isFalse();
        verify(0, getRequestedFor(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2024.meta")));
        verify(getRequestedFor(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz")));
    }

    @Test
    void shouldNotCommitWatermarkWhenModifiedFeedDoesNotReachBackToWatermark(WireMockRuntimeInfo wmRuntimeInfo)
            throws Exception {
        final Instant watermark = Instant.now().minus(Duration.ofDays(1));

        kvStore = new MockKeyValueStore();
        kvStore.put("watermark", String.valueOf(watermark.toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:%s
                                sha256:1111111111111111111111111111111111111111111111111111111111111111
                                """.formatted(Instant.now()))));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(
                                /* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0001",
                                        "lastModified": "%s",
                                        "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                                        "metrics": {}
                                      }
                                    }
                                  ]
                                }
                                """.formatted(LocalDateTime.ofInstant(
                                        watermark.plus(Duration.ofHours(1)), ZoneOffset.UTC))))));

        dataSource = createDataSource(
                wmRuntimeInfo.getHttpBaseUrl(),
                kvStore,
                List.of(new NvdDataFeed.YearDataFeed(2024), new NvdDataFeed.ModifiedDataFeed()));

        dataSource.markProcessed(dataSource.next());
        assertThat(dataSource.hasNext()).isFalse();

        dataSource.close();
        dataSource = null;

        assertThat(kvStore.get("watermark").value()).isEqualTo(String.valueOf(watermark.toEpochMilli()));
    }

    @Test
    void shouldCommitWatermarkOnClose(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        kvStore = new MockKeyValueStore();

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0001",
                                        "lastModified": "2024-01-01T00:00:00.000",
                                        "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                                        "metrics": {}
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        final Bom bov = dataSource.next();
        dataSource.markProcessed(bov);
        assertThat(dataSource.hasNext()).isFalse();

        dataSource.close();
        dataSource = null;

        final long expectedMillis =
                Timestamps.toMillis(bov.getVulnerabilities(0).getUpdated());
        assertThat(kvStore.get("watermark").value()).isEqualTo(String.valueOf(expectedMillis));
    }

    @Test
    void shouldCommitFeedDigestOnClose(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        kvStore = new MockKeyValueStore();

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2024-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                                {
                                  "vulnerabilities": [
                                    {
                                      "cve": {
                                        "id": "CVE-2024-0001",
                                        "lastModified": "2024-01-01T00:00:00.000",
                                        "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                                        "metrics": {}
                                      }
                                    }
                                  ]
                                }
                                """))));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        while (dataSource.hasNext()) {
            dataSource.markProcessed(dataSource.next());
        }

        dataSource.close();
        dataSource = null;

        assertThat(kvStore.get("feed-digest:modified").value())
                .isEqualTo("0000000000000000000000000000000000000000000000000000000000000000");
    }

    @Test
    void shouldContinueWithRemainingFeedsWhenFeedYieldsNoCves(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        kvStore = new MockKeyValueStore();
        kvStore.put(
                "watermark",
                String.valueOf(Instant.parse("2024-06-01T00:00:00Z").toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2024.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2025-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2024.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                            {
                              "vulnerabilities": [
                                {
                                  "cve": {
                                    "id": "CVE-2024-0001",
                                    "lastModified": "2024-12-01T00:00:00.000",
                                    "descriptions": [{"lang": "en", "value": "Above watermark"}],
                                    "metrics": {}
                                  }
                                }
                              ]
                            }
                            """))));

        // Nothing modified since the watermark, i.e. this feed yields no CVEs.
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2023.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2025-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-2023.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                            {
                              "vulnerabilities": [
                                {
                                  "cve": {
                                    "id": "CVE-2023-0001",
                                    "lastModified": "2024-01-01T00:00:00.000",
                                    "descriptions": [{"lang": "en", "value": "Below watermark"}],
                                    "metrics": {}
                                  }
                                }
                              ]
                            }
                            """))));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2025-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                            {
                              "vulnerabilities": [
                                {
                                  "cve": {
                                    "id": "CVE-2025-0001",
                                    "lastModified": "2024-12-15T00:00:00.000",
                                    "descriptions": [{"lang": "en", "value": "Above watermark"}],
                                    "metrics": {}
                                  }
                                }
                              ]
                            }
                            """))));

        dataSource = createDataSource(
                wmRuntimeInfo.getHttpBaseUrl(),
                kvStore,
                List.of(
                        new NvdDataFeed.YearDataFeed(2024),
                        new NvdDataFeed.YearDataFeed(2023),
                        new NvdDataFeed.ModifiedDataFeed()));

        final var vulnIds = new ArrayList<String>();
        while (dataSource.hasNext()) {
            vulnIds.add(dataSource.next().getVulnerabilities(0).getId());
        }

        assertThat(vulnIds).containsExactly("CVE-2024-0001", "CVE-2025-0001");
    }

    @Test
    void shouldNotCommitFeedDigestForUnprocessedCves(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        kvStore = new MockKeyValueStore();

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2025-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                            {
                              "vulnerabilities": [
                                {
                                  "cve": {
                                    "id": "CVE-2024-0001",
                                    "lastModified": "2024-12-01T00:00:00.000",
                                    "descriptions": [{"lang": "en", "value": "Never persisted"}],
                                    "metrics": {}
                                  }
                                }
                              ]
                            }
                            """))));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        while (dataSource.hasNext()) {
            dataSource.next();

            // NB: No markProcessed call to simulate a consumer that batches records
            // and fails to process them before closing the data source.
        }

        dataSource.close();
        dataSource = null;

        assertThat(kvStore.get("feed-digest:modified")).isNull();
    }

    @Test
    void shouldNotCommitWatermarkOlderThanCommittedOne(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        final Instant committedWatermark = Instant.parse("2024-06-01T00:00:00.500Z");

        kvStore = new MockKeyValueStore();
        kvStore.put("watermark", String.valueOf(committedWatermark.toEpochMilli()));

        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                    lastModifiedDate:2025-01-01T00:00:00.000Z
                    sha256:0000000000000000000000000000000000000000000000000000000000000000
                    """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/gzip")
                        .withBody(gzip(/* language=JSON */ """
                            {
                              "vulnerabilities": [
                                {
                                  "cve": {
                                    "id": "CVE-2024-0001",
                                    "lastModified": "2024-06-01T00:00:00.900",
                                    "descriptions": [{"lang": "en", "value": "Above watermark"}],
                                    "metrics": {}
                                  }
                                }
                              ]
                            }
                            """))));

        dataSource =
                createDataSource(wmRuntimeInfo.getHttpBaseUrl(), kvStore, List.of(new NvdDataFeed.ModifiedDataFeed()));

        while (dataSource.hasNext()) {
            dataSource.markProcessed(dataSource.next());
        }

        dataSource.close();
        dataSource = null;

        assertThat(kvStore.get("watermark").value()).isEqualTo(String.valueOf(committedWatermark.toEpochMilli()));
    }

    @Test
    void shouldThrowWhenMetadataResponseNotOk(WireMockRuntimeInfo wmRuntimeInfo) {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(500)));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> dataSource.hasNext())
                .withMessage("""
                        Failed to retrieve metadata for feed modified: \
                        GET %s/json/cve/2.0/nvdcve-2.0-modified.meta responded with status code 500\
                        """, wmRuntimeInfo.getHttpBaseUrl());
    }

    @Test
    void shouldThrowWhenFeedDownloadNotOk(WireMockRuntimeInfo wmRuntimeInfo) {
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.meta"))
                .willReturn(aResponse().withStatus(200).withBody("""
                                lastModifiedDate:2024-01-01T00:00:00.000Z
                                sha256:0000000000000000000000000000000000000000000000000000000000000000
                                """)));
        stubFor(get(urlEqualTo("/json/cve/2.0/nvdcve-2.0-modified.json.gz"))
                .willReturn(aResponse().withStatus(500)));

        dataSource = createDataSource(wmRuntimeInfo.getHttpBaseUrl());

        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> dataSource.hasNext())
                .withMessage("""
                        Failed to download feed modified: \
                        GET %s/json/cve/2.0/nvdcve-2.0-modified.json.gz responded with status code 500\
                        """, wmRuntimeInfo.getHttpBaseUrl());
    }

    private NvdVulnDataSource createDataSource(String feedsUrl) {
        return createDataSource(feedsUrl, new MockKeyValueStore(), List.of(new NvdDataFeed.ModifiedDataFeed()));
    }

    private NvdVulnDataSource createDataSource(String feedsUrl, MockKeyValueStore kvStore, List<NvdDataFeed> feeds) {
        this.kvStore = kvStore;
        final var watermarkManager = new WatermarkManager(
                kvStore, feeds.stream().map(NvdDataFeed::name).toList());
        final ObjectMapper objectMapper = new ObjectMapper()
                .configure(JsonParser.Feature.AUTO_CLOSE_SOURCE, true)
                .configure(JsonReadFeature.ALLOW_TRAILING_COMMA.mappedFeature(), true)
                .registerModule(new JavaTimeModule());

        return new NvdVulnDataSource(watermarkManager, objectMapper, HttpClient.newHttpClient(), feedsUrl, feeds);
    }

    private static byte[] gzip(String content) throws Exception {
        final var out = new ByteArrayOutputStream();
        try (final var gzipOut = new GZIPOutputStream(out)) {
            gzipOut.write(content.getBytes());
        }

        return out.toByteArray();
    }
}
