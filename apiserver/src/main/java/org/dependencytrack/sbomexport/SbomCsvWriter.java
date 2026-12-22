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
import org.cyclonedx.model.LicenseChoice;
import org.dependencytrack.persistence.jdbi.FindingDao.FindingRow;
import org.dependencytrack.sbomexport.SbomExportDao.SbomExportProjectRow;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.Writer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/// Writes the components of SBOMs as rows of the combined `components.csv` of an SBOM export.
///
/// Values follow RFC 4180. Values that a spreadsheet would run as a formula are prefixed with `'`,
/// because component data comes from uploaded SBOMs and must not execute when the file is opened.
/// Values that contain `;` are quoted too, because spreadsheets in many locales split fields at `;`.
/// The file starts with a UTF-8 byte order mark, so that spreadsheets do not guess another encoding.
///
/// @since 5.3.0
final class SbomCsvWriter {

    private static final List<String> COLUMNS = List.of(
            "project_uuid",
            "project_name",
            "project_version",
            "component_uuid",
            "group",
            "name",
            "version",
            "type",
            "scope",
            "purl",
            "cpe",
            "licenses",
            "sha256",
            "supplier",
            "author");
    private static final List<String> VULNERABILITY_COLUMNS = List.of("vulnerabilities", "vulnerability_count");
    private static final String LINE_SEPARATOR = "\r\n";
    private static final String MULTI_VALUE_SEPARATOR = "; ";
    private static final char BYTE_ORDER_MARK = '\uFEFF';

    private SbomCsvWriter() {}

    /// Writes the byte order mark and the header row, which start the file.
    static void writeHeader(Writer writer, boolean includeVulnerabilities) throws IOException {
        writer.write(BYTE_ORDER_MARK);
        writeRow(
                writer,
                includeVulnerabilities
                        ? Stream.concat(COLUMNS.stream(), VULNERABILITY_COLUMNS.stream())
                                .toList()
                        : COLUMNS);
    }

    /// Writes one row per component of the SBOM, without a header.
    ///
    /// @param vulnIdsByComponent IDs of the vulnerabilities per component UUID, the components' BOM reference.
    ///                           `null` when the export does not include vulnerabilities.
    static void writeRows(
            Writer writer,
            SbomExportProjectRow project,
            Bom bom,
            @Nullable Map<String, List<String>> vulnIdsByComponent)
            throws IOException {
        if (bom.getComponents() == null) {
            return;
        }

        for (final Component component : bom.getComponents()) {
            final var values = new ArrayList<@Nullable String>(COLUMNS.size() + VULNERABILITY_COLUMNS.size());
            values.add(project.projectUuid().toString());
            values.add(project.projectName());
            values.add(project.projectVersion());
            values.add(component.getBomRef());
            values.add(component.getGroup());
            values.add(component.getName());
            values.add(component.getVersion());
            values.add(component.getType() != null ? component.getType().getTypeName() : null);
            values.add(component.getScope() != null ? component.getScope().getScopeName() : null);
            values.add(component.getPurl());
            values.add(component.getCpe());
            values.add(licenses(component.getLicenses()));
            values.add(sha256(component.getHashes()));
            values.add(component.getSupplier() != null ? component.getSupplier().getName() : null);
            values.add(component.getAuthor());
            if (vulnIdsByComponent != null) {
                final List<String> vulnIds = vulnIdsByComponent.getOrDefault(component.getBomRef(), List.of());
                values.add(String.join(MULTI_VALUE_SEPARATOR, vulnIds));
                values.add(String.valueOf(vulnIds.size()));
            }
            writeRow(writer, values);
        }
    }

    static String escape(@Nullable String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }

        final String safeValue =
                switch (value.charAt(0)) {
                    case '=', '+', '-', '@', '\t', '\r' -> "'" + value;
                    default -> value;
                };
        if (safeValue.indexOf(',') == -1
                && safeValue.indexOf(';') == -1
                && safeValue.indexOf('"') == -1
                && safeValue.indexOf('\n') == -1
                && safeValue.indexOf('\r') == -1) {
            return safeValue;
        }
        return '"' + safeValue.replace("\"", "\"\"") + '"';
    }

    private static void writeRow(Writer writer, List<? extends @Nullable String> values) throws IOException {
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                writer.write(',');
            }
            writer.write(escape(values.get(i)));
        }
        writer.write(LINE_SEPARATOR);
    }

    private static @Nullable String licenses(@Nullable LicenseChoice licenseChoice) {
        if (licenseChoice == null) {
            return null;
        }
        if (licenseChoice.getExpression() != null) {
            return licenseChoice.getExpression().getValue();
        }
        if (licenseChoice.getLicenses() == null) {
            return null;
        }
        return licenseChoice.getLicenses().stream()
                .map(license -> license.getId() != null ? license.getId() : license.getName())
                .filter(Objects::nonNull)
                .collect(Collectors.joining(MULTI_VALUE_SEPARATOR));
    }

    private static @Nullable String sha256(@Nullable List<Hash> hashes) {
        if (hashes == null) {
            return null;
        }
        return hashes.stream()
                .filter(hash -> Hash.Algorithm.SHA_256.getSpec().equals(hash.getAlgorithm()))
                .map(Hash::getValue)
                .findFirst()
                .orElse(null);
    }

    /// @return Sorted, distinct IDs of the findings' vulnerabilities per component UUID.
    static Map<String, List<String>> vulnIdsByComponent(List<FindingRow> findings) {
        final var vulnIdsByComponent = new HashMap<String, TreeSet<String>>();
        for (final FindingRow finding : findings) {
            vulnIdsByComponent
                    .computeIfAbsent(finding.componentUuid().toString(), uuid -> new TreeSet<>())
                    .add(finding.vulnId());
        }
        return vulnIdsByComponent.entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, entry -> List.copyOf(entry.getValue())));
    }
}
