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
package org.dependencytrack.sbomexport;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.License;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.model.OrganizationalEntity;
import org.dependencytrack.sbomexport.SbomExportDao.ProjectStatus;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.StringWriter;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class SbomCsvWriterTest {

    static Stream<Arguments> escapeCases() {
        return Stream.of(
                Arguments.of(null, ""),
                Arguments.of("", ""),
                Arguments.of("acme-lib", "acme-lib"),
                Arguments.of("1.0-beta", "1.0-beta"),
                Arguments.of("a,b", "\"a,b\""),
                // Spreadsheets in many locales split fields at semicolons.
                Arguments.of("MIT; Apache-2.0", "\"MIT; Apache-2.0\""),
                Arguments.of("x;=cmd|' /C calc'!A0", "\"x;=cmd|' /C calc'!A0\""),
                Arguments.of("say \"hi\"", "\"say \"\"hi\"\"\""),
                Arguments.of("line\nbreak", "\"line\nbreak\""),
                // Values a spreadsheet would run as a formula are neutralized.
                Arguments.of("=1+1", "'=1+1"),
                Arguments.of("+1", "'+1"),
                Arguments.of("-1", "'-1"),
                Arguments.of("@SUM(A1)", "'@SUM(A1)"),
                Arguments.of("\tx", "'\tx"),
                Arguments.of("=HYPERLINK(\"http://x\",\"y\")", "\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""));
    }

    @ParameterizedTest
    @MethodSource("escapeCases")
    void shouldEscapeValue(@Nullable String value, String expected) {
        assertThat(SbomCsvWriter.escape(value)).isEqualTo(expected);
    }

    @Test
    void shouldWriteOneRowPerComponentWithItsVulnerabilities() throws Exception {
        final var library = new Component();
        library.setBomRef("c1");
        library.setType(Component.Type.LIBRARY);
        library.setScope(Component.Scope.REQUIRED);
        library.setGroup("org.acme");
        library.setName("acme-lib");
        library.setVersion("1.2.3");
        library.setPurl("pkg:maven/org.acme/acme-lib@1.2.3");
        final var apache = new License();
        apache.setId("Apache-2.0");
        final var custom = new License();
        custom.setName("Acme License");
        final var licenses = new LicenseChoice();
        licenses.setLicenses(List.of(apache, custom));
        library.setLicenses(licenses);
        library.setHashes(List.of(new Hash(Hash.Algorithm.SHA1, "aaa"), new Hash(Hash.Algorithm.SHA_256, "bbb")));
        final var supplier = new OrganizationalEntity();
        supplier.setName("Acme, Inc.");
        library.setSupplier(supplier);

        final var minimal = new Component();
        minimal.setBomRef("c2");
        minimal.setName("bare");

        final var bom = new Bom();
        bom.setComponents(List.of(library, minimal));

        final UUID projectUuid = UUID.fromString("6a1c0b3f-2d10-4f0e-9b7e-8f1c9c3e1c39");
        final var project =
                new SbomExportProjectRow(1, projectUuid, "acme-app", "1.0", ProjectStatus.PENDING, null, null, null);

        final var csv = new StringWriter();
        SbomCsvWriter.writeHeader(csv, /* includeVulnerabilities */ true);
        SbomCsvWriter.writeRows(csv, project, bom, Map.of("c1", List.of("CVE-2026-0001", "CVE-2026-0002")));

        assertThat(csv.toString().split("\r\n", -1))
                .containsExactly(
                        "\uFEFFproject_uuid,project_name,project_version,component_uuid,group,name,version,type,scope,"
                                + "purl,cpe,licenses,sha256,supplier,author,vulnerabilities,vulnerability_count",
                        projectUuid + ",acme-app,1.0,c1,org.acme,acme-lib,1.2.3,library,required,"
                                + "pkg:maven/org.acme/acme-lib@1.2.3,,\"Apache-2.0; Acme License\",bbb,\"Acme, Inc.\",,"
                                + "\"CVE-2026-0001; CVE-2026-0002\",2",
                        projectUuid + ",acme-app,1.0,c2,,bare,,,,,,,,,,,0",
                        "");
    }

    @Test
    void shouldOmitVulnerabilityColumnsForInventory() throws Exception {
        final var component = new Component();
        component.setBomRef("c1");
        component.setName("acme-lib");
        final var bom = new Bom();
        bom.setComponents(List.of(component));
        final var project = new SbomExportProjectRow(
                1, UUID.randomUUID(), "acme-app", null, ProjectStatus.PENDING, null, null, null);

        final var csv = new StringWriter();
        SbomCsvWriter.writeHeader(csv, /* includeVulnerabilities */ false);
        SbomCsvWriter.writeRows(csv, project, bom, /* vulnIdsByComponent */ null);

        final String[] lines = csv.toString().split("\r\n");
        assertThat(lines[0]).endsWith(",supplier,author");
        assertThat(lines[1].split(",", -1)).hasSize(15);
    }
}
