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

import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffectedVersions;
import org.cyclonedx.proto.v1_7.VulnerabilityReference;
import org.dependencytrack.vulndatasource.composer.ModelConverter.VulnIdentity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ModelConverterTest {

    @Test
    void shouldKeepDrupalIdEvenWhenAdvisoryHasCve() {
        final var advisory = advisory("SA-CONTRIB-2024-002", "drupal/typogrify", null, "CVE-2024-13238", "<1.3.0");

        assertThat(ModelConverter.identify(advisory)).isEqualTo(new VulnIdentity("SA-CONTRIB-2024-002", "DRUPAL"));
    }

    @Test
    void shouldPreferGhsaIdOverCveAndRepositoryId() {
        final var advisory =
                advisory("PKSA-pmpc-8m2s-x8bf", "yiisoft/yii2", "GHSA-4c64-w8fg-xcq2", "CVE-2017-11516", "=2.0.12");

        assertThat(ModelConverter.identify(advisory)).isEqualTo(new VulnIdentity("GHSA-4c64-w8fg-xcq2", "GITHUB"));
    }

    @Test
    void shouldFindGhsaIdInSourcesWhenRemoteIdIsNotOne() {
        final var advisory = new ComposerAdvisory(
                "PKSA-1111-2222-3333",
                "acme/app",
                "acme/app/2024-01-01.yaml",
                null,
                null,
                null,
                "<1.0",
                null,
                null,
                List.of(
                        new ComposerAdvisory.Source("FriendsOfPHP/security-advisories", "acme/app/2024-01-01.yaml"),
                        new ComposerAdvisory.Source("GitHub", "GHSA-4C64-W8FG-XCQ2")));

        assertThat(ModelConverter.identify(advisory)).isEqualTo(new VulnIdentity("GHSA-4c64-w8fg-xcq2", "GITHUB"));
    }

    @Test
    void shouldUseCveIdWhenAdvisoryHasNoGhsaId() {
        final var advisory = advisory(
                "PKSA-hb8b-2qmh-yv87", "yiisoft/yii2", "yiisoft/yii2/CVE-2018-7269.yaml", "CVE-2018-7269", "<2.0.12.1");

        assertThat(ModelConverter.identify(advisory)).isEqualTo(new VulnIdentity("CVE-2018-7269", "NVD"));
    }

    @Test
    void shouldFallBackToRepositoryIdWhenAdvisoryHasNoGhsaOrCveId() {
        final var advisory = advisory(
                "PKSA-32g2-byr9-drtw",
                "paragonie/sodium_compat",
                "paragonie/sodium_compat/2026-08-18.yaml",
                "not-a-cve",
                "<1.24.1");

        assertThat(ModelConverter.identify(advisory)).isEqualTo(new VulnIdentity("PKSA-32g2-byr9-drtw", "COMPOSER"));
    }

    @Test
    void shouldMergeAffectedPackagesOfAdvisoriesForSameVulnerability() {
        final var identity = new VulnIdentity("GHSA-4c64-w8fg-xcq2", "GITHUB");
        final var advisories = List.of(
                advisory("PKSA-pmpc-8m2s-x8bf", "yiisoft/yii2", "GHSA-4c64-w8fg-xcq2", "CVE-2017-11516", "=2.0.12"),
                advisory(
                        "PKSA-m8s5-9md2-1drh", "yiisoft/yii2-dev", "GHSA-4c64-w8fg-xcq2", "CVE-2017-11516", "<2.0.13"));

        final Bom bov = new ModelConverter().convert(identity, advisories, true);

        assertThat(bov.getComponentsList())
                .extracting(Component::getPurl)
                .containsExactly("pkg:composer/yiisoft/yii2", "pkg:composer/yiisoft/yii2-dev");
        final Vulnerability vuln = bov.getVulnerabilities(0);
        assertThat(vuln.getAffectsList())
                .satisfiesExactly(
                        affects -> {
                            assertThat(affects.getRef())
                                    .isEqualTo(bov.getComponents(0).getBomRef());
                            assertThat(affects.getVersionsList())
                                    .extracting(VulnerabilityAffectedVersions::getRange)
                                    .containsExactly("vers:composer/2.0.12.0");
                        },
                        affects -> {
                            assertThat(affects.getRef())
                                    .isEqualTo(bov.getComponents(1).getBomRef());
                            assertThat(affects.getVersionsList())
                                    .extracting(VulnerabilityAffectedVersions::getRange)
                                    .containsExactly("vers:composer/<2.0.13.0");
                        });
        assertThat(vuln.getReferencesList()).satisfiesExactly(reference -> {
            assertThat(reference.getId()).isEqualTo("CVE-2017-11516");
            assertThat(reference.getSource().getName()).isEqualTo("NVD");
        });
    }

    @Test
    void shouldNotAssertAliasesWhenAdvisoryNamesMultipleCves() {
        final var identity = new VulnIdentity("SA-CORE-2020-013", "DRUPAL");
        final var advisories = List.of(
                advisory("SA-CORE-2020-013", "drupal/core", null, "CVE-2020-28949 CVE-2020-28948", ">=7.0 <7.75"));

        final Vulnerability vuln =
                new ModelConverter().convert(identity, advisories, true).getVulnerabilities(0);

        assertThat(vuln.getReferencesList()).isEmpty();
        assertThat(vuln.getDescription()).contains("CVE-2020-28949", "CVE-2020-28948");
    }

    @Test
    void shouldNotAssertAliasesWhenAliasSyncIsDisabled() {
        final var identity = new VulnIdentity("SA-CONTRIB-2024-002", "DRUPAL");
        final var advisories =
                List.of(advisory("SA-CONTRIB-2024-002", "drupal/typogrify", null, "CVE-2024-13238", "<1.3.0"));

        final Vulnerability vuln =
                new ModelConverter().convert(identity, advisories, false).getVulnerabilities(0);

        assertThat(vuln.getReferencesList()).isEmpty();
    }

    @Test
    void shouldDeriveSeverityFromDrupalRiskLevelInTitle() {
        final var identity = new VulnIdentity("SA-CORE-2020-013", "DRUPAL");
        final var advisory = new ComposerAdvisory(
                "SA-CORE-2020-013",
                "drupal/core",
                null,
                "Drupal core - Highly critical - Arbitrary PHP code execution - SA-CORE-2020-013",
                "https://www.drupal.org/sa-core-2020-013",
                null,
                "<7.75",
                "2020-11-25 21:53:16",
                null,
                null);

        final Vulnerability vuln =
                new ModelConverter().convert(identity, List.of(advisory), true).getVulnerabilities(0);

        assertThat(vuln.getRatingsList())
                .singleElement()
                .satisfies(rating -> assertThat(rating.getSeverity()).isEqualTo(Severity.SEVERITY_CRITICAL));
        assertThat(vuln.getProperties(0).getName()).isEqualTo("dependency-track:vuln:title");
        assertThat(vuln.getProperties(0).getValue())
                .isEqualTo("Drupal core - Highly critical - Arbitrary PHP code execution - SA-CORE-2020-013");
        assertThat(vuln.getPublished().getSeconds()).isEqualTo(1606341196L);
        assertThat(vuln.getAdvisoriesList())
                .singleElement()
                .satisfies(link -> assertThat(link.getUrl()).isEqualTo("https://www.drupal.org/sa-core-2020-013"));
    }

    @Test
    void shouldEmitVulnerabilityWithoutAffectsWhenConstraintIsNotConvertible() {
        final var identity = new VulnIdentity("PKSA-1111-2222-3333", "COMPOSER");
        final var converter = new ModelConverter();

        final Bom bov = converter.convert(
                identity, List.of(advisory("PKSA-1111-2222-3333", "acme/app", null, null, "!=1.0")), true);

        assertThat(bov.getComponentsList()).isEmpty();
        assertThat(bov.getVulnerabilities(0).getAffectsList()).isEmpty();
        assertThat(bov.getVulnerabilities(0).getReferencesList())
                .extracting(VulnerabilityReference::getId)
                .isEmpty();
        assertThat(converter.unparseableConstraintCount()).isEqualTo(1);
    }

    private static ComposerAdvisory advisory(
            String advisoryId, String packageName, String remoteId, String cve, String affectedVersions) {
        return new ComposerAdvisory(
                advisoryId, packageName, remoteId, "Title", null, cve, affectedVersions, null, null, null);
    }
}
