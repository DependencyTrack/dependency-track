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
package org.dependencytrack.parser.cyclonedx;

import org.cyclonedx.exception.BomLinkException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.OrganizationalContact;
import org.cyclonedx.util.BomLink;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ComponentIdentity;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.parser.cyclonedx.util.ModelConverter;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.apache.commons.lang3.StringUtils.abbreviate;
import static org.apache.commons.lang3.StringUtils.isBlank;
import static org.apache.commons.lang3.StringUtils.trimToNull;
import static org.dependencytrack.parser.cyclonedx.util.ModelConverter.convertCdxVulnAnalysisJustificationToDtAnalysisJustification;
import static org.dependencytrack.parser.cyclonedx.util.ModelConverter.convertCdxVulnAnalysisStateToDtAnalysisState;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;

public class CycloneDXVexImporter {

    private static final Logger LOGGER = LoggerFactory.getLogger(CycloneDXVexImporter.class);

    private static final String DEFAULT_COMMENTER = "CycloneDX VEX";
    private static final int MAX_DESCRIBED_AUTHORS = 3;
    private static final int MAX_DOCUMENT_DESCRIPTION_LENGTH = 255;

    private final String commenter;

    /// Creates an importer that attributes audit trail entries to `CycloneDX VEX`.
    public CycloneDXVexImporter() {
        this(null);
    }

    /// Creates an importer that attributes audit trail entries to the principal that uploaded the VEX.
    ///
    /// @param uploader Name of the principal that uploaded the VEX.
    ///                 If `null` or blank, entries are attributed to `CycloneDX VEX`.
    public CycloneDXVexImporter(final @Nullable String uploader) {
        this.commenter = uploader != null && !uploader.isBlank() ? uploader : DEFAULT_COMMENTER;
    }

    public void applyVex(final QueryManager qm, final Bom bom, final Project project) {
        if (bom.getVulnerabilities() == null || bom.getVulnerabilities().isEmpty()) {
            LOGGER.info("The uploaded VEX does not contain any vulnerabilities; Skipping VEX import");
            return;
        }
        if (!qm.hasVulnerabilities(project)) {
            LOGGER.info("The project {} does not have any vulnerabilities; Skipping VEX import", project);
            return;
        }

        final List<org.cyclonedx.model.vulnerability.Vulnerability> vexVulns =
                getApplicableVexVulnerabilities(bom.getVulnerabilities());
        if (vexVulns.isEmpty()) {
            LOGGER.info("The uploaded VEX does not contain any applicable vulnerabilities; Skipping VEX import");
            return;
        }

        final String documentComment = describeDocument(bom);
        final Map<String, BomRefTarget> targetByBomRef = indexComponents(bom);
        final Map<String, List<Component>> componentsByBomRef = new HashMap<>();

        for (final org.cyclonedx.model.vulnerability.Vulnerability vexVuln : vexVulns) {
            final Vulnerability dtVuln = resolveVulnerability(qm, vexVuln);
            if (dtVuln == null) {
                continue;
            }

            List<Component> vulnerableComponents = null;

            for (final org.cyclonedx.model.vulnerability.Vulnerability.Affect affect : vexVuln.getAffects()) {
                final String affectedBomRef = affect.getRef();
                BomRefTarget target = affectedBomRef != null ? targetByBomRef.get(affectedBomRef) : null;
                boolean isBomLinkWithoutFragment = false;

                if (target == null && affectedBomRef != null && BomLink.isBomLink(affectedBomRef)) {
                    try {
                        final var bomLink = new BomLink(affectedBomRef);
                        if (bomLink.getBomRef() != null) {
                            target = targetByBomRef.get(bomLink.getBomRef());
                        } else {
                            isBomLinkWithoutFragment = true;
                        }
                    } catch (BomLinkException e) {
                        LOGGER.warn("Failed to parse BOM-Link: {}", affectedBomRef, e);
                    }
                }

                final boolean isProjectScoped = (target != null && target.isMetadataComponent())
                        || (target == null && isBomLinkWithoutFragment);

                if (isProjectScoped) {
                    if (vulnerableComponents == null) {
                        vulnerableComponents = qm.getAllVulnerableComponents(project, dtVuln);
                    }
                    for (final Component component : vulnerableComponents) {
                        updateAnalysis(qm, component, dtVuln, vexVuln, documentComment);
                    }
                } else if (target != null) {
                    final var targetComponent = target.component();
                    final List<Component> components = componentsByBomRef.computeIfAbsent(affectedBomRef, _ -> {
                        final var cid = new ComponentIdentity(targetComponent);
                        return qm.matchIdentity(project, cid);
                    });
                    for (final Component component : components) {
                        updateAnalysis(qm, component, dtVuln, vexVuln, documentComment);
                    }
                } else {
                    LOGGER.warn("""
                            Unable to locate affected element (metadata.component or components[].component) \
                            based on the BOM reference {}. The vulnerability.affects[].ref \
                            node of {}/{} is not resolvable; Skipping it\
                            """, affectedBomRef, sourceNameOf(vexVuln), vexVuln.getId());
                }
            }
        }
    }

    private static @Nullable String sourceNameOf(final org.cyclonedx.model.vulnerability.Vulnerability vexVuln) {
        if (vexVuln.getSource() == null) {
            return null;
        }

        return trimToNull(vexVuln.getSource().getName());
    }

    private static @Nullable Vulnerability resolveVulnerability(
            final QueryManager qm, final org.cyclonedx.model.vulnerability.Vulnerability vexVuln) {
        final String vexVulnId = vexVuln.getId();
        final String vexVulnSource = sourceNameOf(vexVuln);

        if (vexVulnSource != null && Vulnerability.Source.isKnownSource(vexVulnSource)) {
            final Vulnerability dtVuln = qm.getVulnerabilityByVulnId(vexVulnSource, vexVulnId);
            if (dtVuln != null) {
                return dtVuln;
            }
        }

        final List<Vulnerability> candidates = qm.getVulnerabilitiesByVulnId(vexVulnId);
        if (candidates.isEmpty()) {
            LOGGER.warn("""
                    VEX contains analysis for vulnerability {}, but the project is not affected by it. \
                    Analyses can currently only be applied to existing findings.\
                    """, vexVulnId);
            return null;
        }
        if (candidates.size() > 1) {
            LOGGER.warn(
                    """
                    VEX contains analysis for vulnerability {} from source {}, which does not identify \
                    a vulnerability in Dependency-Track. The ID alone matches vulnerabilities from \
                    multiple sources ({}); Skipping it\
                    """,
                    vexVulnId,
                    vexVulnSource,
                    candidates.stream().map(Vulnerability::getSource).toList());
            return null;
        }

        return candidates.getFirst();
    }

    private static List<org.cyclonedx.model.vulnerability.Vulnerability> getApplicableVexVulnerabilities(
            final List<org.cyclonedx.model.vulnerability.Vulnerability> vexVulns) {
        final var applicableVulns = new ArrayList<org.cyclonedx.model.vulnerability.Vulnerability>();
        for (int vexVulnPos = 0; vexVulnPos < vexVulns.size(); vexVulnPos++) {
            final var vexVuln = vexVulns.get(vexVulnPos);
            if (isBlank(vexVuln.getId())) {
                LOGGER.warn("VEX vulnerability at position #{} does not have an ID; Skipping it", vexVulnPos);
                continue;
            }

            final String vexVulnId = vexVuln.getId();
            final String vexVulnSource = sourceNameOf(vexVuln);
            if (vexVuln.getAffects() == null || vexVuln.getAffects().isEmpty()) {
                LOGGER.debug(
                        "VEX vulnerability {}/{} at position #{} does not have an affects node; Skipping it",
                        vexVulnSource,
                        vexVulnId,
                        vexVulnPos);
                continue;
            }
            if (vexVuln.getAnalysis() == null && findOwaspRating(vexVuln) == null) {
                LOGGER.debug(
                        "VEX vulnerability {}/{} at position #{} does not have an analysis or OWASP rating; Skipping it",
                        vexVulnSource,
                        vexVulnId,
                        vexVulnPos);
                continue;
            }

            applicableVulns.add(vexVuln);
        }

        return applicableVulns;
    }

    private record BomRefTarget(org.cyclonedx.model.Component component, boolean isMetadataComponent) {}

    private static Map<String, BomRefTarget> indexComponents(final Bom bom) {
        final Map<String, BomRefTarget> targetByBomRef = new HashMap<>();
        if (bom == null) {
            return targetByBomRef;
        }

        if (bom.getMetadata() != null && bom.getMetadata().getComponent() != null) {
            indexComponents(List.of(bom.getMetadata().getComponent()), targetByBomRef, true);
        }

        indexComponents(bom.getComponents(), targetByBomRef, false);
        return targetByBomRef;
    }

    private static void indexComponents(
            final List<org.cyclonedx.model.Component> components,
            final Map<String, BomRefTarget> targetByBomRef,
            final boolean metadataComponent) {
        if (components == null) {
            return;
        }

        for (final var component : components) {
            if (component.getBomRef() != null) {
                targetByBomRef.putIfAbsent(component.getBomRef(), new BomRefTarget(component, metadataComponent));
            }

            if (component.getComponents() != null && !component.getComponents().isEmpty()) {
                indexComponents(component.getComponents(), targetByBomRef, false);
            }
        }
    }

    /// Describes the VEX document for the audit trail, so every analysis it changes can be traced back to it.
    ///
    /// Authors are taken from `metadata.authors` as stated in the document; they are not verified.
    /// At most [#MAX_DESCRIBED_AUTHORS] authors are named, those listed most often first,
    /// and the description never exceeds [#MAX_DOCUMENT_DESCRIPTION_LENGTH] characters.
    static String describeDocument(final Bom bom) {
        final var description = new StringBuilder("Applied CycloneDX VEX document");
        final String serialNumber = trimToNull(bom.getSerialNumber());
        if (serialNumber != null) {
            description.append(' ').append(serialNumber);
        }
        description.append(" (version ").append(bom.getVersion()).append(')');

        final List<String> authors = rankAuthors(bom);
        if (!authors.isEmpty()) {
            description.append(". Document authors: ");

            int described = 0;
            for (final String author : authors.subList(0, Math.min(authors.size(), MAX_DESCRIBED_AUTHORS))) {
                final String separator = described == 0 ? "" : ", ";
                final String othersAfterAuthor = describeOthers(authors.size() - described - 1);
                if (described > 0
                        && description.length() + separator.length() + author.length() + othersAfterAuthor.length()
                                > MAX_DOCUMENT_DESCRIPTION_LENGTH) {
                    break;
                }
                description.append(separator).append(author);
                described++;
            }
            description.append(describeOthers(authors.size() - described));
        }

        return abbreviate(description.toString(), MAX_DOCUMENT_DESCRIPTION_LENGTH);
    }

    private static List<String> rankAuthors(final Bom bom) {
        if (bom.getMetadata() == null || bom.getMetadata().getAuthors() == null) {
            return List.of();
        }

        final var mentionsByAuthor = new LinkedHashMap<String, Integer>();
        for (final OrganizationalContact author : bom.getMetadata().getAuthors()) {
            final String name = trimToNull(author.getName());
            final String email = trimToNull(author.getEmail());
            if (name != null && email != null) {
                mentionsByAuthor.merge("%s <%s>".formatted(name, email), 1, Integer::sum);
            } else if (name != null || email != null) {
                mentionsByAuthor.merge(name != null ? name : email, 1, Integer::sum);
            }
        }

        // The sort is stable, so authors mentioned equally often keep the order of the document.
        return mentionsByAuthor.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .map(Map.Entry::getKey)
                .toList();
    }

    private static String describeOthers(final int count) {
        return switch (count) {
            case 0 -> "";
            case 1 -> " and 1 other";
            default -> " and %d others".formatted(count);
        };
    }

    private void updateAnalysis(
            final QueryManager qm,
            final Component component,
            final Vulnerability vuln,
            final org.cyclonedx.model.vulnerability.Vulnerability cdxVuln,
            final String documentComment) {
        final MakeAnalysisCommand command = convertToMakeAnalysisCommand(component, vuln, cdxVuln, documentComment);
        useJdbiHandle(qm, handle -> handle.attach(FindingAnalysisDao.class).makeAnalysis(command));
    }

    private MakeAnalysisCommand convertToMakeAnalysisCommand(
            final Component component,
            final Vulnerability vuln,
            final org.cyclonedx.model.vulnerability.Vulnerability cdxVuln,
            final String documentComment) {
        MakeAnalysisCommand command = new MakeAnalysisCommand(component.getId(), vuln.getId())
                .withCommenter(commenter)
                .withComment(documentComment)
                .withOptions(Set.of(MakeAnalysisCommand.Option.OMIT_COMMENT_IF_UNCHANGED));

        if (cdxVuln.getAnalysis() != null) {
            final AnalysisState state = convertCdxVulnAnalysisStateToDtAnalysisState(
                    cdxVuln.getAnalysis().getState());
            final AnalysisJustification justification = convertCdxVulnAnalysisJustificationToDtAnalysisJustification(
                    cdxVuln.getAnalysis().getJustification());

            // CycloneDX supports multiple responses, DT only one.
            // The decision to effectively pick the last one is legacy behavior,
            // there's no other particular reason for doing it.
            final AnalysisResponse response;
            if (cdxVuln.getAnalysis().getResponses() != null
                    && !cdxVuln.getAnalysis().getResponses().isEmpty()) {
                response = cdxVuln.getAnalysis().getResponses().stream()
                        .map(ModelConverter::convertCdxVulnAnalysisResponseToDtAnalysisResponse)
                        .toList()
                        .getLast();
            } else {
                response = null;
            }

            final boolean isSuppressed = state == AnalysisState.FALSE_POSITIVE
                    || state == AnalysisState.NOT_AFFECTED
                    || state == AnalysisState.RESOLVED;

            command = command.withState(state)
                    .withJustification(justification)
                    .withResponse(response)
                    .withDetails(cdxVuln.getAnalysis().getDetail())
                    .withSuppress(isSuppressed);
        }

        final org.cyclonedx.model.vulnerability.Vulnerability.Rating owaspRating = findOwaspRating(cdxVuln);
        if (owaspRating != null) {
            final BigDecimal score = owaspRating.getScore() != null ? BigDecimal.valueOf(owaspRating.getScore()) : null;
            command = command.withOwasp(owaspRating.getVector(), score);
        }

        return command;
    }

    private static org.cyclonedx.model.vulnerability.Vulnerability.Rating findOwaspRating(
            final org.cyclonedx.model.vulnerability.Vulnerability cdxVuln) {
        if (cdxVuln.getRatings() == null) {
            return null;
        }

        for (final org.cyclonedx.model.vulnerability.Vulnerability.Rating rating : cdxVuln.getRatings()) {
            if (rating.getMethod() == org.cyclonedx.model.vulnerability.Vulnerability.Rating.Method.OWASP
                    && (rating.getVector() != null || rating.getScore() != null)) {
                return rating;
            }
        }

        return null;
    }
}
