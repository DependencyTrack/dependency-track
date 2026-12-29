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
package org.dependencytrack.tasks.scanners;

import alpine.notification.Notification;
import alpine.notification.NotificationLevel;
import alpine.notification.NotificationService;
import alpine.notification.Subscriber;
import alpine.notification.Subscription;
import alpine.security.crypto.DataEncryption;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.util.Timestamps;
import org.assertj.core.api.SoftAssertions;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.ManagedHttpClientFactory;
import org.dependencytrack.event.TrivyAnalysisEvent;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentAnalysisCache;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.model.VulnerabilityAnalysisLevel;
import org.dependencytrack.notification.NotificationGroup;
import org.dependencytrack.notification.NotificationScope;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import trivy.proto.common.CVSS;
import trivy.proto.common.DataSource;
import trivy.proto.common.PkgIdentifier;
import trivy.proto.scanner.v1.Result;
import trivy.proto.scanner.v1.ScanResponse;

import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.any;
import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_API_TOKEN;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_BASE_URL;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_ENABLED;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_IGNORE_UNFIXED;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_SCAN_LIBRARY;
import static org.dependencytrack.model.ConfigPropertyConstants.SCANNER_TRIVY_SCAN_OS;

@WireMockTest
class TrivyAnalysisTaskTest extends PersistenceCapableTest {

    @BeforeAll
    public static void setUpClass() {
        NotificationService.getInstance().subscribe(new Subscription(NotificationSubscriber.class));
    }

    @BeforeEach
    public void setUp(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        qm.createConfigProperty(
                SCANNER_TRIVY_ENABLED.getGroupName(),
                SCANNER_TRIVY_ENABLED.getPropertyName(),
                "true",
                SCANNER_TRIVY_ENABLED.getPropertyType(),
                SCANNER_TRIVY_ENABLED.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_TRIVY_API_TOKEN.getGroupName(),
                SCANNER_TRIVY_API_TOKEN.getPropertyName(),
                DataEncryption.encryptAsString("token"),
                SCANNER_TRIVY_API_TOKEN.getPropertyType(),
                SCANNER_TRIVY_API_TOKEN.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_TRIVY_BASE_URL.getGroupName(),
                SCANNER_TRIVY_BASE_URL.getPropertyName(),
                wmRuntimeInfo.getHttpBaseUrl(),
                SCANNER_TRIVY_BASE_URL.getPropertyType(),
                SCANNER_TRIVY_BASE_URL.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_TRIVY_IGNORE_UNFIXED.getGroupName(),
                SCANNER_TRIVY_IGNORE_UNFIXED.getPropertyName(),
                "false",
                SCANNER_TRIVY_IGNORE_UNFIXED.getPropertyType(),
                SCANNER_TRIVY_IGNORE_UNFIXED.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_TRIVY_SCAN_LIBRARY.getGroupName(),
                SCANNER_TRIVY_SCAN_LIBRARY.getPropertyName(),
                "true",
                SCANNER_TRIVY_SCAN_LIBRARY.getPropertyType(),
                SCANNER_TRIVY_SCAN_LIBRARY.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_TRIVY_SCAN_OS.getGroupName(),
                SCANNER_TRIVY_SCAN_OS.getPropertyName(),
                "false",
                SCANNER_TRIVY_SCAN_OS.getPropertyType(),
                SCANNER_TRIVY_SCAN_OS.getDescription()
        );
        qm.createConfigProperty(
                SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD.getGroupName(),
                SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD.getPropertyName(),
                SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD.getDefaultPropertyValue(),
                SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD.getPropertyType(),
                SCANNER_ANALYSIS_CACHE_VALIDITY_PERIOD.getDescription()
        );
    }

    @AfterEach
    public void tearDown() {
        NOTIFICATIONS.clear();
    }

    @AfterAll
    public static void tearDownClass() {
        NotificationService.getInstance().unsubscribe(new Subscription(NotificationSubscriber.class));
    }

    @Test
    void testIsCapable() {
        final var asserts = new SoftAssertions();

        for (final Map.Entry<String, Boolean> test : Map.of(
                "pkg:maven/com.fasterxml.woodstox/woodstox-core", false, // Missing version
                "pkg:xxx/github.com/CycloneDX/cyclonedx-go@0.7.0", false, // Unsupported type
                "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0", true,
                "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz", true
        ).entrySet()) {
            final var component = new Component();
            component.setPurl(test.getKey());
            asserts.assertThat(new TrivyAnalysisTask().isCapable(component)).isEqualTo(test.getValue());
        }

        asserts.assertAll();
    }

    @Test
    void testAnalyzeWithRetry() throws ParseException {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .inScenario("scanRequestWithGatewayTimeout")
                .willReturn(aResponse()
                        .withStatus(504))
                .willSetStateTo("secondAttempt"));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .inScenario("scanRequestWithGatewayTimeout")
                .whenScenarioStateIs("secondAttempt")
                .willReturn(aResponse()
                        .withStatus(504))
                .willSetStateTo("thirdAttempt"));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .inScenario("scanRequestWithGatewayTimeout")
                .whenScenarioStateIs("thirdAttempt")
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder()
                                .addResults(Result.newBuilder()
                                        .setClass_("lang-pkgs")
                                        .setTarget("java")
                                        .setType("jar")
                                        .addVulnerabilities(trivy.proto.common.Vulnerability.newBuilder()
                                                .setStatus(3)
                                                .setVulnerabilityId("CVE-2022-40152")
                                                .setPkgName("com.fasterxml.woodstox:woodstox-core")
                                                .setPkgIdentifier(PkgIdentifier.newBuilder()
                                                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz")
                                                        .build())
                                                .setInstalledVersion("5.0.0")
                                                .setFixedVersion("6.4.0, 5.4.0")
                                                .setTitle("woodstox-core: woodstox to serialise XML data was vulnerable to Denial of Service attacks")
                                                .setDescription("""
                                                        Those using Woodstox to parse XML data may be vulnerable to \
                                                        Denial of Service attacks (DOS) if DTD support is enabled. \
                                                        If the parser is running on user supplied input, an attacker \
                                                        may supply content that causes the parser to crash by stackoverflow. \
                                                        This effect may support a denial of service attack.""")
                                                .setPublishedDate(Timestamps.parse("2022-09-16T10:15:09.877Z"))
                                                .setLastModifiedDate(Timestamps.parse("2023-02-09T01:36:03.637Z"))
                                                .setSeverity(trivy.proto.common.Severity.MEDIUM)
                                                .setSeveritySource("ghsa")
                                                .putAllVendorSeverity(Map.ofEntries(
                                                        Map.entry("amazon", trivy.proto.common.Severity.MEDIUM),
                                                        Map.entry("ghsa", trivy.proto.common.Severity.MEDIUM),
                                                        Map.entry("nvd", trivy.proto.common.Severity.HIGH),
                                                        Map.entry("redhat", trivy.proto.common.Severity.MEDIUM)
                                                ))
                                                .putAllCvss(Map.ofEntries(
                                                        Map.entry("ghsa", CVSS.newBuilder()
                                                                .setV3Vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H")
                                                                .setV3Score(6.5)
                                                                .setV40Vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N")
                                                                .setV40Score(7.1)
                                                                .build()),
                                                        Map.entry("nvd", CVSS.newBuilder()
                                                                .setV3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
                                                                .setV3Score(7.5)
                                                                .build()),
                                                        Map.entry("redhat", CVSS.newBuilder()
                                                                .setV3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
                                                                .setV3Score(7.5)
                                                                .build())
                                                ))
                                                .addAllCweIds(List.of("CWE-787", "CWE-121"))
                                                .addAllReferences(List.of(
                                                        "https://access.redhat.com/security/cve/CVE-2022-40152",
                                                        "https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47434",
                                                        "https://github.com/FasterXML/woodstox",
                                                        "https://github.com/FasterXML/woodstox/issues/157",
                                                        "https://github.com/FasterXML/woodstox/issues/160",
                                                        "https://github.com/FasterXML/woodstox/pull/159",
                                                        "https://github.com/advisories/GHSA-3f7h-mf4q-vrm4",
                                                        "https://github.com/x-stream/xstream/issues/304",
                                                        "https://nvd.nist.gov/vuln/detail/CVE-2022-40152",
                                                        "https://www.cve.org/CVERecord?id=CVE-2022-40152"
                                                ))
                                                .setDataSource(DataSource.newBuilder()
                                                        .setId("ghsa")
                                                        .setName("GitHub Security Advisory Maven")
                                                        .setUrl("https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven")
                                                        .build())
                                                .build())
                                        .build())
                                .build()
                                .toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setGroup("com.fasterxml.woodstox");
        component.setName("woodstox-core");
        component.setVersion("5.0.0");
        component.setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final List<Vulnerability> vulnerabilities = qm.getAllVulnerabilities(component);
        assertThat(vulnerabilities).satisfiesExactly(vuln -> {
            assertThat(vuln.getVulnId()).isEqualTo("CVE-2022-40152");
            assertThat(vuln.getSource()).isEqualTo(Vulnerability.Source.NVD.name());
            assertThat(vuln.getTitle()).isEqualTo("woodstox-core: woodstox to serialise XML data was vulnerable to Denial of Service attacks");
            assertThat(vuln.getDescription()).isEqualTo("""
                    Those using Woodstox to parse XML data may be vulnerable to Denial of Service attacks (DOS) if DTD support is enabled. \
                    If the parser is running on user supplied input, an attacker may supply content that causes the parser to crash by stackoverflow. \
                    This effect may support a denial of service attack.""");
            assertThat(vuln.getCreated()).isNotNull();
            assertThat(vuln.getPublished()).isInSameDayAs("2022-09-16");
            assertThat(vuln.getUpdated()).isInSameDayAs("2023-02-09");
            assertThat(vuln.getCvssV2BaseScore()).isNull();
            assertThat(vuln.getCvssV2Vector()).isNull();
            assertThat(vuln.getCvssV3BaseScore()).isEqualByComparingTo("6.5");
            assertThat(vuln.getCvssV3Vector()).isEqualTo("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H");
            assertThat(vuln.getCvssV4Score()).isEqualByComparingTo("7.1");
            assertThat(vuln.getCvssV4Vector()).isEqualTo("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N");
            assertThat(vuln.getSeverity()).isEqualTo(Severity.MEDIUM);
            assertThat(vuln.getCwes()).containsOnly(121, 787);
            assertThat(vuln.getPatchedVersions()).isEqualTo("6.4.0, 5.4.0");
            assertThat(vuln.getReferences()).isEqualTo("""
                    * [https://access.redhat.com/security/cve/CVE-2022-40152](https://access.redhat.com/security/cve/CVE-2022-40152)
                    * [https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47434](https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47434)
                    * [https://github.com/FasterXML/woodstox](https://github.com/FasterXML/woodstox)
                    * [https://github.com/FasterXML/woodstox/issues/157](https://github.com/FasterXML/woodstox/issues/157)
                    * [https://github.com/FasterXML/woodstox/issues/160](https://github.com/FasterXML/woodstox/issues/160)
                    * [https://github.com/FasterXML/woodstox/pull/159](https://github.com/FasterXML/woodstox/pull/159)
                    * [https://github.com/advisories/GHSA-3f7h-mf4q-vrm4](https://github.com/advisories/GHSA-3f7h-mf4q-vrm4)
                    * [https://github.com/x-stream/xstream/issues/304](https://github.com/x-stream/xstream/issues/304)
                    * [https://nvd.nist.gov/vuln/detail/CVE-2022-40152](https://nvd.nist.gov/vuln/detail/CVE-2022-40152)
                    * [https://www.cve.org/CVERecord?id=CVE-2022-40152](https://www.cve.org/CVERecord?id=CVE-2022-40152)
                    """);
            assertThat(vuln.getVulnerableSoftware()).isEmpty();
        });

        assertThat(qm.getCount(ComponentAnalysisCache.class)).isZero();

        assertThat(NOTIFICATIONS).satisfiesExactly(
                notification ->
                        assertThat(notification.getGroup()).isEqualTo(NotificationGroup.PROJECT_CREATED.name()),
                notification ->
                        assertThat(notification.getGroup()).isEqualTo(NotificationGroup.NEW_VULNERABILITY.name())
        );

        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .withHeader("Trivy-Token", equalTo("token"))
                .withHeader("Accept", equalTo("application/protobuf"))
                .withHeader("Content-Type", equalTo("application/protobuf"))
                .withHeader("User-Agent", equalTo(ManagedHttpClientFactory.getUserAgent())));

        verify(exactly(3), postRequestedFor(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .withHeader("Trivy-Token", equalTo("token"))
                .withHeader("Accept", equalTo("application/protobuf"))
                .withHeader("Content-Type", equalTo("application/protobuf"))
                .withHeader("User-Agent", equalTo(ManagedHttpClientFactory.getUserAgent())));

        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .withHeader("Trivy-Token", equalTo("token"))
                .withHeader("Accept", equalTo("application/protobuf"))
                .withHeader("Content-Type", equalTo("application/protobuf"))
                .withHeader("User-Agent", equalTo(ManagedHttpClientFactory.getUserAgent())));
    }

    @Test
    void testAnalyzeWithNoVulnerabilities() {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder()
                                .addResults(Result.newBuilder()
                                        .setClass_("lang-pkgs")
                                        .setTarget("java")
                                        .setType("jar")
                                        .build())
                                .build()
                                .toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setGroup("com.fasterxml.woodstox");
        component.setName("woodstox-core");
        component.setVersion("5.0.0");
        component.setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final List<Vulnerability> vulnerabilities = qm.getAllVulnerabilities(component);
        assertThat(vulnerabilities).isEmpty();

        assertThat(qm.getCount(ComponentAnalysisCache.class)).isZero();

        assertThat(NOTIFICATIONS).satisfiesExactly(
                notification ->
                        assertThat(notification.getGroup()).isEqualTo(NotificationGroup.PROJECT_CREATED.name())
                );

        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob")));
        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan")));
        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs")));
    }

    @Test
    void testAnalyzeWithConnectionError() {
        stubFor(any(anyUrl())
                .willReturn(aResponse()
                        .withFault(Fault.CONNECTION_RESET_BY_PEER)));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setGroup("com.fasterxml.woodstox");
        component.setName("woodstox-core");
        component.setVersion("5.0.0");
        component.setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final List<Vulnerability> vulnerabilities = qm.getAllVulnerabilities(component);
        assertThat(vulnerabilities).hasSize(0);

        assertThat(qm.getCount(ComponentAnalysisCache.class)).isZero();

        assertThat(NOTIFICATIONS).satisfiesExactly(
                notification -> {
                    assertThat(notification.getScope()).isEqualTo(NotificationScope.PORTFOLIO.name());
                    assertThat(notification.getGroup()).isEqualTo(NotificationGroup.PROJECT_CREATED.name());
                },
                notification -> {
                    assertThat(notification.getGroup()).isEqualTo(NotificationGroup.ANALYZER.name());
                    assertThat(notification.getLevel()).isEqualTo(NotificationLevel.ERROR);
                    assertThat(notification.getContent()).isEqualTo("""
                            An error occurred while communicating with a vulnerability intelligence source. \
                            Check log for details. Connection reset""");
                }
        );

        verify(exactly(1), postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob")));
        verify(exactly(0), postRequestedFor(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan")));
        verify(exactly(0), postRequestedFor(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs")));
    }

    @Test
    void testAnalyzeRespectsConfiguredScanningOption() throws InvalidProtocolBufferException {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder()
                                .addResults(Result.newBuilder()
                                        .setClass_("lang-pkgs")
                                        .setTarget("java")
                                        .setType("jar")
                                        .build())
                                .build()
                                .toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setGroup("com.fasterxml.woodstox");
        component.setName("woodstox-core");
        component.setVersion("5.0.0");
        component.setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        verify(postRequestedFor(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan")));
        var request = WireMock.findAll(postRequestedFor(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))).get(0);
        var scanRequest = trivy.proto.scanner.v1.ScanRequest.parseFrom(request.getBody());

        assertThat(scanRequest.getOptions().getPkgTypesCount()).isEqualTo(1);
        assertThat(scanRequest.getOptions().getPkgTypes(0)).isEqualTo("library");
    }

    @Test
    void testAnalyzeComposerComponentUsesSlashSeparator() throws InvalidProtocolBufferException {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder().build().toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setGroup("symfony");
        component.setName("http-foundation");
        component.setVersion("6.4.15");
        component.setPurl("pkg:composer/symfony/http-foundation@6.4.15");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        // The PutBlob request body carries the composer coordinate sent to
        // Trivy. Packagist indexes composer packages as "vendor/package"
        // (slash), so DT must transmit "symfony/http-foundation" rather than
        // "symfony:http-foundation" for the Trivy server to match.
        var putBlobRequests = WireMock.findAll(postRequestedFor(
                urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob")));
        assertThat(putBlobRequests).hasSize(1);

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest =
                trivy.proto.cache.v1.PutBlobRequest.parseFrom(putBlobRequests.get(0).getBody());
        assertThat(putBlobRequest.getBlobInfo().getApplicationsList())
                .anySatisfy(app -> assertThat(app.getPackagesList())
                        .anySatisfy(pkg -> assertThat(pkg.getName())
                                .isEqualTo("symfony/http-foundation")));
    }

    @Test
    void testAnalyzeMatchesPurlWithDifferentlyEncodedQualifier() {
        // Trivy re-serializes PURLs without percent-encoding colons in qualifier values,
        // whereas packageurl-java encodes them as %3A.
        stubTrivyEndpoints(ScanResponse.newBuilder()
                .addResults(Result.newBuilder()
                        .setClass_("lang-pkgs")
                        .setTarget("python")
                        .setType("python-pkg")
                        .addVulnerabilities(trivy.proto.common.Vulnerability.newBuilder()
                                .setStatus(3)
                                .setVulnerabilityId("CVE-2022-11111")
                                .setPkgIdentifier(PkgIdentifier.newBuilder()
                                        .setPurl("pkg:pypi/urllib3@2.7.0?repository_url=https:%2F%2Fexample.com%2Fsimple"))
                                .setSeverity(trivy.proto.common.Severity.HIGH)
                                .build())
                        .build())
                .build());

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("urllib3");
        component.setVersion("2.7.0");
        component.setPurl("pkg:pypi/urllib3@2.7.0?repository_url=https://example.com/simple");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        assertThat(qm.getAllVulnerabilities(component)).satisfiesExactly(
                vuln -> assertThat(vuln.getVulnId()).isEqualTo("CVE-2022-11111"));
    }

    @Test
    void testAnalyzeSkipsVulnerabilityWithUnmatchedPurl() {
        stubTrivyEndpoints(ScanResponse.newBuilder()
                .addResults(Result.newBuilder()
                        .setClass_("lang-pkgs")
                        .setTarget("python")
                        .setType("python-pkg")
                        .addVulnerabilities(trivy.proto.common.Vulnerability.newBuilder()
                                .setStatus(3)
                                .setVulnerabilityId("CVE-2022-11111")
                                .setPkgIdentifier(PkgIdentifier.newBuilder().setPurl("not-a-purl"))
                                .setSeverity(trivy.proto.common.Severity.HIGH)
                                .build())
                        .build())
                .build());

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("urllib3");
        component.setVersion("2.7.0");
        component.setPurl("pkg:pypi/urllib3@2.7.0");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        assertThat(qm.getAllVulnerabilities(component)).isEmpty();
    }

    private static void stubTrivyEndpoints(final ScanResponse scanResponse) {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(scanResponse.toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));
    }

    @Test
    void testAnalyzeOsComponentWithPurl() throws InvalidProtocolBufferException {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder().build().toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")));

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var osComponent = new Component();
        osComponent.setProject(project);
        osComponent.setName("debian");
        osComponent.setVersion("13.6");
        osComponent.setPurl("pkg:generic/debian@13.6");
        osComponent.setClassifier(Classifier.OPERATING_SYSTEM);
        osComponent = qm.createComponent(osComponent, false);

        var component = new Component();
        component.setProject(project);
        component.setName("libc6");
        component.setVersion("2.41-12");
        component.setPurl("pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=debian-13.6");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(osComponent, component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        var putBlobRequests = WireMock.findAll(postRequestedFor(
                urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob")));
        assertThat(putBlobRequests).hasSize(1);

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest =
                trivy.proto.cache.v1.PutBlobRequest.parseFrom(putBlobRequests.get(0).getBody());
        assertThat(putBlobRequest.getBlobInfo().getOs().getFamily()).isEqualTo("debian");
        assertThat(putBlobRequest.getBlobInfo().getOs().getName()).isEqualTo("13.6");
    }

    @Test
    void testAnalyzeSlesOsComponentWithTrivyPurlDistroAlias() throws InvalidProtocolBufferException {
        // SBOMs generated by Trivy <= 0.55 name the SLES operating system component
        // "suse linux enterprise server", but use "sles" in the distro qualifier of OS package PURLs.
        stubOsScanEndpoints();

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var osComponent = new Component();
        osComponent.setProject(project);
        osComponent.setName("suse linux enterprise server");
        osComponent.setVersion("15.5");
        osComponent.setClassifier(Classifier.OPERATING_SYSTEM);
        osComponent = qm.createComponent(osComponent, false);

        var component = new Component();
        component.setProject(project);
        component.setName("GeoIP");
        component.setVersion("1.6.12-6.3.1");
        component.setPurl("pkg:rpm/sles/GeoIP@1.6.12-6.3.1?arch=x86_64&distro=sles-15.5");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(osComponent, component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest = findSinglePutBlobRequest();
        assertThat(putBlobRequest.getBlobInfo().getPackageInfosCount()).isEqualTo(1);
        assertThat(putBlobRequest.getBlobInfo().getOs().getFamily()).isEqualTo("suse linux enterprise server");
        assertThat(putBlobRequest.getBlobInfo().getOs().getName()).isEqualTo("15.5");
    }

    @Test
    void testAnalyzeSlesOsComponentWithMatchingPurlDistro() throws InvalidProtocolBufferException {
        // Newer Trivy versions use "sles" for both the operating system component and the PURL distro qualifier.
        stubOsScanEndpoints();

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var osComponent = new Component();
        osComponent.setProject(project);
        osComponent.setName("sles");
        osComponent.setVersion("15.5");
        osComponent.setClassifier(Classifier.OPERATING_SYSTEM);
        osComponent = qm.createComponent(osComponent, false);

        var component = new Component();
        component.setProject(project);
        component.setName("GeoIP");
        component.setVersion("1.6.12-6.3.1");
        component.setPurl("pkg:rpm/suse/GeoIP@1.6.12-6.3.1?arch=x86_64&distro=sles-15.5");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(osComponent, component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest = findSinglePutBlobRequest();
        assertThat(putBlobRequest.getBlobInfo().getOs().getFamily()).isEqualTo("sles");
        assertThat(putBlobRequest.getBlobInfo().getOs().getName()).isEqualTo("15.5");
    }

    @Test
    void testAnalyzeOsPackageWithoutOsComponent() throws InvalidProtocolBufferException {
        stubOsScanEndpoints();

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("GeoIP");
        component.setVersion("1.6.12-6.3.1");
        component.setPurl("pkg:rpm/sles/GeoIP@1.6.12-6.3.1?arch=x86_64&distro=sles-15.5");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest = findSinglePutBlobRequest();
        assertThat(putBlobRequest.getBlobInfo().getPackageInfosCount()).isEqualTo(1);
        assertThat(putBlobRequest.getBlobInfo().hasOs()).isFalse();
    }

    @Test
    void testAnalyzeSlesOsComponentDoesNotLeakIntoOtherDistros() throws InvalidProtocolBufferException {
        stubOsScanEndpoints();

        var project = new Project();
        project.setName("acme-app");
        project = qm.createProject(project, null, false);

        var osComponent = new Component();
        osComponent.setProject(project);
        osComponent.setName("suse linux enterprise server");
        osComponent.setVersion("15.5");
        osComponent.setClassifier(Classifier.OPERATING_SYSTEM);
        osComponent = qm.createComponent(osComponent, false);

        // Different distro version than the operating system component.
        var component = new Component();
        component.setProject(project);
        component.setName("GeoIP");
        component.setVersion("1.6.12-6.3.1");
        component.setPurl("pkg:rpm/sles/GeoIP@1.6.12-6.3.1?arch=x86_64&distro=sles-12.5");
        component = qm.createComponent(component, false);

        new TrivyAnalysisTask().inform(new TrivyAnalysisEvent(
                List.of(osComponent, component), VulnerabilityAnalysisLevel.BOM_UPLOAD_ANALYSIS));

        final trivy.proto.cache.v1.PutBlobRequest putBlobRequest = findSinglePutBlobRequest();
        assertThat(putBlobRequest.getBlobInfo().hasOs()).isFalse();
    }

    private static void stubOsScanEndpoints() {
        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")));

        stubFor(post(urlPathEqualTo("/twirp/trivy.scanner.v1.Scanner/Scan"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/protobuf")
                        .withBody(ScanResponse.newBuilder().build().toByteArray())));

        stubFor(post(urlPathEqualTo("/twirp/trivy.cache.v1.Cache/DeleteBlobs"))
                .willReturn(aResponse()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")));
    }

    private static trivy.proto.cache.v1.PutBlobRequest findSinglePutBlobRequest() throws InvalidProtocolBufferException {
        final var putBlobRequests = WireMock.findAll(postRequestedFor(
                urlPathEqualTo("/twirp/trivy.cache.v1.Cache/PutBlob")));
        assertThat(putBlobRequests).hasSize(1);
        return trivy.proto.cache.v1.PutBlobRequest.parseFrom(putBlobRequests.get(0).getBody());
    }
    private static final ConcurrentLinkedQueue<Notification> NOTIFICATIONS = new ConcurrentLinkedQueue<>();

    public static class NotificationSubscriber implements Subscriber {

        @Override
        public void inform(final Notification notification) {
            NOTIFICATIONS.add(notification);
        }

    }

}
