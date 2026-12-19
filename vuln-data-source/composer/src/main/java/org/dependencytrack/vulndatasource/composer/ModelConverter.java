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

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import com.github.packageurl.PackageURLBuilder;
import com.google.protobuf.util.Timestamps;
import io.github.nscuro.versatile.Vers;
import org.cyclonedx.proto.v1_7.Advisory;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Classification;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Property;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Source;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffectedVersions;
import org.cyclonedx.proto.v1_7.VulnerabilityAffects;
import org.cyclonedx.proto.v1_7.VulnerabilityRating;
import org.cyclonedx.proto.v1_7.VulnerabilityReference;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/// Converts Composer security advisories to CycloneDX Bills of Vulnerabilities.
///
/// Composer repositories publish one advisory per affected package, so multiple advisories
/// can describe the same vulnerability. [#identify(ComposerAdvisory)] determines which
/// vulnerability an advisory describes, and [#convert(VulnIdentity, List, boolean)]
/// expects all advisories of that vulnerability at once.
final class ModelConverter {

    static final String SOURCE_COMPOSER = "COMPOSER";
    static final String SOURCE_DRUPAL = "DRUPAL";
    static final String SOURCE_GITHUB = "GITHUB";
    static final String SOURCE_NVD = "NVD";

    private static final Logger LOGGER = LoggerFactory.getLogger(ModelConverter.class);
    private static final String TITLE_PROPERTY = "dependency-track:vuln:title";
    private static final int MAX_TITLE_LENGTH = 255;
    private static final Pattern DRUPAL_ID_PATTERN =
            Pattern.compile("^SA-(CORE|CONTRIB)-\\d{4}-\\d+$", Pattern.CASE_INSENSITIVE);
    private static final Pattern GHSA_ID_PATTERN =
            Pattern.compile("^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$", Pattern.CASE_INSENSITIVE);
    private static final Pattern CVE_ID_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d{4,}$", Pattern.CASE_INSENSITIVE);
    private static final Pattern DRUPAL_RISK_PATTERN =
            Pattern.compile(" - (Highly critical|Critical|Moderately critical|Less critical|Not critical) - ");
    private static final DateTimeFormatter REPORTED_AT_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final List<Severity> SEVERITIES_ASCENDING = List.of(
            Severity.SEVERITY_UNKNOWN,
            Severity.SEVERITY_LOW,
            Severity.SEVERITY_MEDIUM,
            Severity.SEVERITY_HIGH,
            Severity.SEVERITY_CRITICAL);

    record VulnIdentity(String id, String source) {}

    private int unparseableConstraintCount;

    /// Determines the vulnerability an advisory describes.
    ///
    /// Identifiers that are authoritative elsewhere take precedence over identifiers that only
    /// exist in a Composer repository, so that an advisory which merely relays a GitHub or CVE
    /// record does not become a duplicate vulnerability under yet another identifier.
    /// Drupal's own identifiers are authoritative, and are thus kept even when a CVE exists.
    static VulnIdentity identify(ComposerAdvisory advisory) {
        final String advisoryId = requireNonBlank(advisory.advisoryId());
        if (DRUPAL_ID_PATTERN.matcher(advisoryId).matches()) {
            return new VulnIdentity(advisoryId.toUpperCase(Locale.ROOT), SOURCE_DRUPAL);
        }

        final Set<String> ghsaIds = ghsaIdsOf(advisory);
        if (!ghsaIds.isEmpty()) {
            return new VulnIdentity(ghsaIds.iterator().next(), SOURCE_GITHUB);
        }

        final Set<String> cveIds = cveIdsOf(advisory);
        if (cveIds.size() == 1) {
            return new VulnIdentity(cveIds.iterator().next(), SOURCE_NVD);
        }

        return new VulnIdentity(advisoryId, SOURCE_COMPOSER);
    }

    Bom convert(VulnIdentity identity, List<ComposerAdvisory> advisories, boolean aliasSyncEnabled) {
        final var bom = Bom.newBuilder();
        final var vuln = Vulnerability.newBuilder()
                .setId(identity.id())
                .setSource(Source.newBuilder().setName(identity.source()));

        final String title = advisories.stream()
                .map(ComposerAdvisory::title)
                .filter(candidate -> candidate != null && !candidate.isBlank())
                .map(String::trim)
                .findFirst()
                .orElse(null);
        if (title != null) {
            // NB: Dependency-Track only recognizes the title when it is the first property.
            vuln.addProperties(Property.newBuilder().setName(TITLE_PROPERTY).setValue(abbreviate(title)));
        }

        Instant published = null;
        Severity severity = Severity.SEVERITY_UNKNOWN;
        final var links = new LinkedHashSet<String>();
        final var relatedIds = new LinkedHashSet<String>();
        final var affectsByPurl = new LinkedHashMap<String, VulnerabilityAffects.Builder>();
        final var description = new StringBuilder();
        if (title != null) {
            description.append(title).append("\n\n");
        }
        description.append("Affected packages:\n");

        for (final ComposerAdvisory advisory : advisories) {
            final Instant reportedAt = parseReportedAt(advisory.reportedAt());
            if (reportedAt != null && (published == null || reportedAt.isBefore(published))) {
                published = reportedAt;
            }

            final Severity advisorySeverity = severityOf(identity, advisory);
            if (SEVERITIES_ASCENDING.indexOf(advisorySeverity) > SEVERITIES_ASCENDING.indexOf(severity)) {
                severity = advisorySeverity;
            }

            links.addAll(linksOf(advisory));
            relatedIds.addAll(ghsaIdsOf(advisory));
            relatedIds.addAll(cveIdsOf(advisory));

            description.append("\n* `").append(advisory.packageName()).append('`');
            if (advisory.affectedVersions() != null
                    && !advisory.affectedVersions().isBlank()) {
                description
                        .append(": `")
                        .append(advisory.affectedVersions().trim())
                        .append('`');
            }

            addAffects(identity, advisory, bom, affectsByPurl);
        }

        relatedIds.remove(identity.id());
        final List<String> relatedCveIds = relatedIds.stream()
                .filter(id -> CVE_ID_PATTERN.matcher(id).matches())
                .toList();

        // An advisory that names several CVEs covers several vulnerabilities at once.
        // Asserting all of them as aliases would make these CVEs aliases of each other.
        final boolean isCveBundle = relatedCveIds.size() > 1;
        if (isCveBundle) {
            description.append("\n\nRelated vulnerabilities: ").append(String.join(", ", relatedCveIds));
        }
        if (aliasSyncEnabled) {
            for (final String relatedId : relatedIds) {
                final boolean isCve = CVE_ID_PATTERN.matcher(relatedId).matches();
                if (isCve && isCveBundle) {
                    continue;
                }

                vuln.addReferences(VulnerabilityReference.newBuilder()
                        .setId(relatedId)
                        .setSource(Source.newBuilder().setName(isCve ? SOURCE_NVD : SOURCE_GITHUB)));
            }
        }

        vuln.setDescription(description.toString());
        if (published != null) {
            vuln.setPublished(Timestamps.fromMillis(published.toEpochMilli()));
        }
        if (severity != Severity.SEVERITY_UNKNOWN) {
            vuln.addRatings(VulnerabilityRating.newBuilder().setSeverity(severity));
        }
        for (final String link : links) {
            vuln.addAdvisories(Advisory.newBuilder().setUrl(link));
        }
        for (final VulnerabilityAffects.Builder affects : affectsByPurl.values()) {
            vuln.addAffects(affects);
        }

        return bom.addVulnerabilities(vuln).build();
    }

    /// @return Number of version constraints that could not be converted since this converter was created.
    int unparseableConstraintCount() {
        return unparseableConstraintCount;
    }

    private void addAffects(
            VulnIdentity identity,
            ComposerAdvisory advisory,
            Bom.Builder bom,
            Map<String, VulnerabilityAffects.Builder> affectsByPurl) {
        final String constraint = advisory.affectedVersions();
        if (constraint == null || constraint.isBlank()) {
            return;
        }

        final String packageName = requireNonBlank(advisory.packageName());
        final String purl = purlOf(packageName);
        if (purl == null) {
            LOGGER.debug("Skipping package {} of {}: not a valid package name", packageName, identity.id());
            return;
        }

        final ComposerConstraintParser.Result parsed = ComposerConstraintParser.parse(constraint);
        for (final String unparseable : parsed.unparseable()) {
            unparseableConstraintCount++;
            LOGGER.debug(
                    "Skipping version constraint '{}' of package {} for {}: not convertible to a version range",
                    unparseable,
                    packageName,
                    identity.id());
        }
        if (parsed.ranges().isEmpty()) {
            return;
        }

        final VulnerabilityAffects.Builder affects = affectsByPurl.computeIfAbsent(purl, _ -> {
            final String bomRef = UUID.nameUUIDFromBytes(purl.getBytes(StandardCharsets.UTF_8))
                    .toString();
            bom.addComponents(Component.newBuilder()
                    .setBomRef(bomRef)
                    .setType(Classification.CLASSIFICATION_LIBRARY)
                    .setName(packageName)
                    .setPurl(purl));
            return VulnerabilityAffects.newBuilder().setRef(bomRef);
        });

        for (final Vers range : parsed.ranges()) {
            final String rangeString = range.toString();
            final boolean isKnown = affects.getVersionsList().stream()
                    .anyMatch(versions -> versions.getRange().equals(rangeString));
            if (!isKnown) {
                affects.addVersions(VulnerabilityAffectedVersions.newBuilder().setRange(rangeString));
            }
        }
    }

    private static @Nullable String purlOf(String packageName) {
        final int separatorIndex = packageName.lastIndexOf('/');
        try {
            final PackageURLBuilder builder = PackageURLBuilder.aPackageURL()
                    .withType(PackageURL.StandardTypes.COMPOSER)
                    .withName(packageName.substring(separatorIndex + 1));
            if (separatorIndex > 0) {
                builder.withNamespace(packageName.substring(0, separatorIndex));
            }

            return builder.build().canonicalize();
        } catch (MalformedPackageURLException e) {
            return null;
        }
    }

    private static Set<String> ghsaIdsOf(ComposerAdvisory advisory) {
        final var candidates = new ArrayList<String>();
        if (advisory.remoteId() != null) {
            candidates.add(advisory.remoteId());
        }
        if (advisory.sources() != null) {
            for (final ComposerAdvisory.Source source : advisory.sources()) {
                if (source != null && source.remoteId() != null) {
                    candidates.add(source.remoteId());
                }
            }
        }

        final var ghsaIds = new LinkedHashSet<String>();
        for (final String candidate : candidates) {
            if (GHSA_ID_PATTERN.matcher(candidate.trim()).matches()) {
                // GHSA IDs are case-sensitive in Dependency-Track: upper-case prefix, lower-case remainder.
                ghsaIds.add("GHSA" + candidate.trim().substring(4).toLowerCase(Locale.ROOT));
            }
        }

        return ghsaIds;
    }

    private static Set<String> cveIdsOf(ComposerAdvisory advisory) {
        final var cveIds = new LinkedHashSet<String>();
        if (advisory.cve() == null) {
            return cveIds;
        }

        // Drupal lists multiple CVEs in the same field, separated by whitespace.
        for (final String candidate : advisory.cve().trim().split("[\\s,]+")) {
            if (CVE_ID_PATTERN.matcher(candidate).matches()) {
                cveIds.add(candidate.toUpperCase(Locale.ROOT));
            }
        }

        return cveIds;
    }

    private static List<String> linksOf(ComposerAdvisory advisory) {
        final var links = new ArrayList<String>();
        final String link = advisory.link();
        if (link != null && (link.startsWith("https://") || link.startsWith("http://"))) {
            links.add(link.trim());
        }
        if (advisory.sources() == null) {
            return links;
        }

        for (final ComposerAdvisory.Source source : advisory.sources()) {
            if (source == null || source.name() == null || source.remoteId() == null) {
                continue;
            }

            if ("GitHub".equals(source.name())
                    && GHSA_ID_PATTERN.matcher(source.remoteId()).matches()) {
                links.add("https://github.com/advisories/" + source.remoteId());
            } else if ("FriendsOfPHP/security-advisories".equals(source.name())
                    && source.remoteId().endsWith(".yaml")) {
                links.add("https://github.com/FriendsOfPHP/security-advisories/blob/master/" + source.remoteId());
            }
        }

        return links;
    }

    private static Severity severityOf(VulnIdentity identity, ComposerAdvisory advisory) {
        if (advisory.severity() != null) {
            return switch (advisory.severity().toLowerCase(Locale.ROOT)) {
                case "critical" -> Severity.SEVERITY_CRITICAL;
                case "high" -> Severity.SEVERITY_HIGH;
                case "medium", "moderate" -> Severity.SEVERITY_MEDIUM;
                case "low" -> Severity.SEVERITY_LOW;
                default -> Severity.SEVERITY_UNKNOWN;
            };
        }
        if (!SOURCE_DRUPAL.equals(identity.source()) || advisory.title() == null) {
            return Severity.SEVERITY_UNKNOWN;
        }

        // Drupal provides no severity field, but states its security risk level in the title.
        final Matcher riskMatcher = DRUPAL_RISK_PATTERN.matcher(advisory.title());
        if (!riskMatcher.find()) {
            return Severity.SEVERITY_UNKNOWN;
        }

        return switch (riskMatcher.group(1)) {
            case "Highly critical" -> Severity.SEVERITY_CRITICAL;
            case "Critical" -> Severity.SEVERITY_HIGH;
            case "Moderately critical" -> Severity.SEVERITY_MEDIUM;
            default -> Severity.SEVERITY_LOW;
        };
    }

    private static @Nullable Instant parseReportedAt(@Nullable String reportedAt) {
        if (reportedAt == null || reportedAt.isBlank()) {
            return null;
        }

        try {
            return LocalDateTime.parse(reportedAt.trim(), REPORTED_AT_FORMATTER).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static String abbreviate(String title) {
        return title.length() > MAX_TITLE_LENGTH ? title.substring(0, MAX_TITLE_LENGTH - 3) + "..." : title;
    }

    private static String requireNonBlank(@Nullable String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Advisory ID and package name must not be blank");
        }

        return value.trim();
    }
}
