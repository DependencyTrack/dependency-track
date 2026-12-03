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

import org.apache.commons.io.IOUtils;
import org.cyclonedx.Version;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.OrganizationalContact;
import org.cyclonedx.parsers.BomParserFactory;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.FindingKey;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao.AnalysisTrail;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

public class CycloneDXVexImporterTest extends PersistenceCapableTest {

    private CycloneDXVexImporter vexImporter = new CycloneDXVexImporter();

    @Test
    public void shouldAuditVulnerabilityFromAllSourcesUsingVex() throws Exception {
        // Arrange
        var sources = Arrays.asList(Vulnerability.Source.values());
        var project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        final byte[] vexBytes = IOUtils.resourceToByteArray("/unit/vex-issue2549.json");
        var parser = BomParserFactory.createParser(vexBytes);
        var vex = parser.parse(vexBytes);

        List<org.cyclonedx.model.vulnerability.Vulnerability> audits = new LinkedList<>();

        var unknownVexSourceVulnerability = new Vulnerability();
        unknownVexSourceVulnerability.setVulnId("CVE-2020-25649");
        unknownVexSourceVulnerability.setSource(Vulnerability.Source.NVD);
        unknownVexSourceVulnerability.setSeverity(Severity.HIGH);
        unknownVexSourceVulnerability.setComponents(List.of(component));
        unknownVexSourceVulnerability = qm.createVulnerability(unknownVexSourceVulnerability);
        qm.addVulnerability(unknownVexSourceVulnerability, component, "none");

        var mismatchVexSourceVulnerability = new Vulnerability();
        mismatchVexSourceVulnerability.setVulnId("CVE-2020-25650");
        mismatchVexSourceVulnerability.setSource(Vulnerability.Source.NVD);
        mismatchVexSourceVulnerability.setSeverity(Severity.HIGH);
        mismatchVexSourceVulnerability.setComponents(List.of(component));
        mismatchVexSourceVulnerability = qm.createVulnerability(mismatchVexSourceVulnerability);
        qm.addVulnerability(mismatchVexSourceVulnerability, component, "none");

        var noVexSourceVulnerability = new Vulnerability();
        noVexSourceVulnerability.setVulnId("CVE-2020-25651");
        noVexSourceVulnerability.setSource(Vulnerability.Source.GITHUB);
        noVexSourceVulnerability.setSeverity(Severity.HIGH);
        noVexSourceVulnerability.setComponents(List.of(component));
        noVexSourceVulnerability = qm.createVulnerability(noVexSourceVulnerability);
        qm.addVulnerability(noVexSourceVulnerability, component, "none");

        // Build vulnerabilities for each available and known vulnerability source
        for (var source : sources) {
            var vulnId = source.name().toUpperCase() + "-001";
            var vulnerability = new Vulnerability();
            vulnerability.setVulnId(vulnId);
            vulnerability.setSource(source);
            vulnerability.setSeverity(Severity.HIGH);
            vulnerability.setComponents(List.of(component));
            vulnerability = qm.createVulnerability(vulnerability);
            qm.addVulnerability(vulnerability, component, "none");

            var audit = new org.cyclonedx.model.vulnerability.Vulnerability();
            audit.setBomRef(UUID.randomUUID().toString());
            audit.setId(vulnId);
            var auditSource = new org.cyclonedx.model.vulnerability.Vulnerability.Source();
            auditSource.setName(source.name());
            audit.setSource(auditSource);
            var analysis = new org.cyclonedx.model.vulnerability.Vulnerability.Analysis();
            analysis.setState(org.cyclonedx.model.vulnerability.Vulnerability.Analysis.State.FALSE_POSITIVE);
            analysis.setDetail("Unit test");
            analysis.setJustification(
                    org.cyclonedx.model.vulnerability.Vulnerability.Analysis.Justification
                            .PROTECTED_BY_MITIGATING_CONTROL);
            audit.setAnalysis(analysis);
            var affect = new org.cyclonedx.model.vulnerability.Vulnerability.Affect();
            affect.setRef(vex.getMetadata().getComponent().getBomRef());
            audit.setAffects(List.of(affect));
            audits.add(audit);
        }
        audits.addAll(vex.getVulnerabilities());
        vex.setVulnerabilities(audits);

        // Act
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        // Assert
        record AnalyzedFinding(String vulnId, long componentId, long vulnDbId) {}
        final List<Map.Entry<String, AnalysisTrail>> analyses = withJdbiHandle(handle -> handle
                .createQuery("""
                        SELECT v."VULNID"
                             , a."COMPONENT_ID"
                             , a."VULNERABILITY_ID"
                          FROM "ANALYSIS" AS a
                         INNER JOIN "VULNERABILITY" AS v
                            ON v."ID" = a."VULNERABILITY_ID"
                         WHERE a."PROJECT_ID" = :projectId
                        """)
                .bind("projectId", project.getId())
                .map((rs, ctx) -> new AnalyzedFinding(
                        rs.getString("VULNID"), rs.getLong("COMPONENT_ID"), rs.getLong("VULNERABILITY_ID")))
                .list()
                .stream()
                .map(finding -> Map.entry(
                        finding.vulnId(),
                        handle.attach(FindingAnalysisDao.class).getTrail(finding.componentId(), finding.vulnDbId())))
                .toList());

        // The VEX names sources three ways, and none of them matches how
        // Dependency-Track recorded the vulnerability:
        //
        // * "National Vulnerability Database" is not a name it uses.
        // * "OSSINDEX" is a name it uses but not for these vulnerabilities.
        // * The third entry has no source at all.
        //
        // All three resolve, because the vulnerability ID identifies them on its own.
        assertThat(analyses)
                .extracting(Map.Entry::getKey)
                .filteredOn(vulnId -> vulnId.startsWith("CVE-"))
                .containsExactlyInAnyOrder("CVE-2020-25649", "CVE-2020-25650", "CVE-2020-25651");

        final List<AnalysisTrail> sourceAudits = analyses.stream()
                .filter(entry -> !entry.getKey().startsWith("CVE-"))
                .map(Map.Entry::getValue)
                .toList();
        assertThat(sources.size()).isEqualTo(sourceAudits.size());
        assertThat(sourceAudits).allSatisfy(analysis -> {
            assertThat(analysis.suppressed()).isTrue();
            assertThat(analysis.comments())
                    .satisfiesExactlyInAnyOrder(
                            comment -> {
                                assertThat(comment.commenter()).isEqualTo("CycloneDX VEX");
                                assertThat(comment.comment())
                                        .isEqualTo(String.format(
                                                "Analysis: %s → %s",
                                                AnalysisState.NOT_SET, AnalysisState.FALSE_POSITIVE));
                            },
                            comment -> {
                                assertThat(comment.commenter()).isEqualTo("CycloneDX VEX");
                                assertThat(comment.comment()).isEqualTo("Details: Unit test");
                            },
                            comment -> {
                                assertThat(comment.commenter()).isEqualTo("CycloneDX VEX");
                                assertThat(comment.comment())
                                        .isEqualTo(String.format(
                                                "Justification: %s → %s",
                                                AnalysisJustification.NOT_SET,
                                                AnalysisJustification.PROTECTED_BY_MITIGATING_CONTROL));
                            },
                            comment -> {
                                assertThat(comment.commenter()).isEqualTo("CycloneDX VEX");
                                assertThat(comment.comment()).isEqualTo("Suppressed");
                            },
                            comment -> {
                                assertThat(comment.commenter()).isEqualTo("CycloneDX VEX");
                                assertThat(comment.comment()).startsWith("Applied CycloneDX VEX document");
                            });
            assertThat(analysis.details()).isEqualTo("Unit test");
        });
    }

    @Test
    public void shouldPersistLastResponseAndCommentEach() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "Acme Example",
                      "version": "1.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": { "name": "NVD" },
                      "analysis": {
                        "response": ["will_not_fix", "update"]
                      },
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        final AnalysisTrail analysis = getAnalysis(component, vuln);
        assertThat(analysis.response()).isEqualTo(AnalysisResponse.UPDATE);
        assertThat(analysis.comments())
                .extracting(AnalysisTrail.Comment::comment)
                .containsExactlyInAnyOrder(
                        "Vendor Response: NOT_SET → UPDATE", "Applied CycloneDX VEX document (version 1)");
    }

    @Test
    public void shouldApplyExportedVexAnalysisOnlyToAnalyzedComponent() throws Exception {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var componentA = new Component();
        componentA.setProject(project);
        componentA.setName("acme-lib-a");
        componentA.setVersion("1.0.0");
        qm.persist(componentA);

        final var componentB = new Component();
        componentB.setProject(project);
        componentB.setName("acme-lib-b");
        componentB.setVersion("1.0.0");
        qm.persist(componentB);

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-001");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(componentA, componentB));
        qm.persist(vuln);
        qm.addVulnerability(vuln, componentA, "none");
        qm.addVulnerability(vuln, componentB, "none");

        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(componentA.getId(), vuln.getId())
                        .withState(AnalysisState.NOT_AFFECTED)
                        .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)));

        final var exporter = new CycloneDXExporter(CycloneDXExporter.Variant.VEX, qm);
        final var vexOut = new ByteArrayOutputStream();
        exporter.export(
                exporter.create(project, Version.VERSION_16),
                CycloneDXExporter.Format.JSON,
                Version.VERSION_16,
                vexOut);
        final byte[] vexBytes = vexOut.toByteArray();

        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(componentA, vuln))
                .extracting(AnalysisTrail::state, AnalysisTrail::justification)
                .containsExactly(AnalysisState.NOT_AFFECTED, AnalysisJustification.CODE_NOT_REACHABLE);
        assertThat(getAnalysis(componentB, vuln)).isNull();
    }

    @Test
    public void shouldApplyAnalysisWhenSourceNameIsNotADependencyTrackSourceName() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": {
                        "name": "National Vulnerability Database"
                      },
                      "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable"
                      },
                      "affects": [
                        { "ref": "project" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln))
                .extracting(AnalysisTrail::state)
                .isEqualTo(AnalysisState.NOT_AFFECTED);
    }

    @Test
    public void shouldApplyAnalysisWhenSourceIsAbsent() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable"
                      },
                      "affects": [
                        { "ref": "project" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln))
                .extracting(AnalysisTrail::state)
                .isEqualTo(AnalysisState.NOT_AFFECTED);
    }

    @Test
    public void shouldApplyAnalysisWhenSourceIsKnownButNotTheOneHoldingTheVulnerability() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": { "name": "OSSINDEX" },
                      "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable"
                      },
                      "affects": [
                        { "ref": "project" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln))
                .extracting(AnalysisTrail::state)
                .isEqualTo(AnalysisState.NOT_AFFECTED);
    }

    @Test
    public void shouldUseSourceToDisambiguateVulnerabilityIdSharedByMultipleSources() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var nvdVuln = new Vulnerability();
        nvdVuln.setVulnId("CVE-2099-0001");
        nvdVuln.setSource(Vulnerability.Source.NVD);
        nvdVuln.setSeverity(Severity.HIGH);
        qm.persist(nvdVuln);
        qm.addVulnerability(nvdVuln, component, "none");

        final var osvVuln = new Vulnerability();
        osvVuln.setVulnId("CVE-2099-0001");
        osvVuln.setSource(Vulnerability.Source.OSV);
        osvVuln.setSeverity(Severity.HIGH);
        qm.persist(osvVuln);
        qm.addVulnerability(osvVuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": { "name": "NVD" },
                      "analysis": { "state": "not_affected", "justification": "code_not_reachable" },
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, nvdVuln))
                .extracting(AnalysisTrail::state)
                .isEqualTo(AnalysisState.NOT_AFFECTED);
        assertThat(getAnalysis(component, osvVuln)).isNull();
    }

    @Test
    public void shouldSkipWhenSourcelessVulnerabilityIdIsAmbiguous() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var nvdVuln = new Vulnerability();
        nvdVuln.setVulnId("CVE-2099-0001");
        nvdVuln.setSource(Vulnerability.Source.NVD);
        nvdVuln.setSeverity(Severity.HIGH);
        qm.persist(nvdVuln);
        qm.addVulnerability(nvdVuln, component, "none");

        final var osvVuln = new Vulnerability();
        osvVuln.setVulnId("CVE-2099-0001");
        osvVuln.setSource(Vulnerability.Source.OSV);
        osvVuln.setSeverity(Severity.HIGH);
        qm.persist(osvVuln);
        qm.addVulnerability(osvVuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": { "name": "Some Other Scanner" },
                      "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable"
                      },
                      "affects": [
                        { "ref": "project" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        // Guessing either one would be wrong, so neither is analyzed.
        assertThat(getAnalysis(component, nvdVuln)).isNull();
        assertThat(getAnalysis(component, osvVuln)).isNull();
    }

    @Test
    public void shouldSkipUnresolvableRefWhenSourceIsAbsent() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("1.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "component": {
                      "type": "application",
                      "bom-ref": "project",
                      "name": "acme-app",
                      "version": "1.0.0"
                    }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "analysis": {
                        "state": "not_affected",
                        "justification": "code_not_reachable"
                      },
                      "affects": [
                        { "ref": "no-such-ref" }
                      ]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln)).isNull();
    }

    private static final String OWASP_VECTOR =
            "SL:3/M:4/O:7/S:6/ED:3/EE:5/A:4/ID:8/LC:6/LI:5/LAV:7/LAC:7/FD:3/RD:4/NC:5/PV:5";

    @Test
    public void shouldApplyOwaspRatingFromVex() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "project", "name": "Acme Example", "version": "1.0" }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0001",
                      "source": { "name": "NVD" },
                      "analysis": { "state": "exploitable" },
                      "ratings": [
                        { "method": "OWASP", "vector": "%s", "score": 7.5 }
                      ],
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.formatted(OWASP_VECTOR).getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        final AnalysisTrail analysis = getAnalysis(component, vuln);
        assertThat(analysis.owaspVector()).isEqualTo(OWASP_VECTOR);
        assertThat(analysis.owaspScore()).isEqualByComparingTo(new BigDecimal("7.5"));
        // An OWASP rating import must not override the finding severity; it falls back to the vulnerability.
        assertThat(analysis.severity()).isNull();
        assertThat(analysis.comments())
                .extracting(AnalysisTrail.Comment::comment)
                .contains("OWASP Vector: (None) → " + OWASP_VECTOR, "OWASP Score: (None) → 7.5");

        final FindingAnalysisDao.Analysis storedAnalysis = getStoredAnalysis(project, component, vuln);
        assertThat(storedAnalysis.owaspRRLikelihoodScore()).isEqualByComparingTo("5.0");
        assertThat(storedAnalysis.owaspRRTechnicalImpactScore()).isEqualByComparingTo("6.25");
        assertThat(storedAnalysis.owaspRRBusinessImpactScore()).isEqualByComparingTo("4.25");
    }

    @Test
    public void shouldNotDeriveOwaspRiskScoresFromVectorOutsideMethodology() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0004");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        // M:6 is not one of the Motive options the OWASP Risk Rating Methodology defines.
        final String vector = "SL:6/M:6/O:6/S:6/ED:6/EE:6/A:6/ID:3/LC:7/LI:7/LAV:7/LAC:7/FD:4/RD:4/NC:4/PV:4";
        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "project", "name": "Acme Example", "version": "1.0" }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0004",
                      "source": { "name": "NVD" },
                      "ratings": [
                        { "method": "OWASP", "vector": "%s", "score": 40.5 }
                      ],
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.formatted(vector).getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        final FindingAnalysisDao.Analysis analysis = getStoredAnalysis(project, component, vuln);
        assertThat(analysis.owaspVector()).isEqualTo(vector);
        assertThat(analysis.owaspScore()).isEqualByComparingTo("40.5");
        assertThat(analysis.owaspRRLikelihoodScore()).isNull();
        assertThat(analysis.owaspRRTechnicalImpactScore()).isNull();
        assertThat(analysis.owaspRRBusinessImpactScore()).isNull();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", textBlock = """
            # Another scorable vector replaces the scores.
            SL:9/M:9/O:0/S:9/ED:9/EE:9/A:9/ID:9/LC:9/LI:9/LAV:9/LAC:9/FD:9/RD:9/NC:7/PV:9, 8.5, 7.875, 9.0, 8.5
            # A vector outside the methodology's options clears them.
            SL:6/M:6/O:6/S:6/ED:6/EE:6/A:6/ID:3/LC:7/LI:7/LAV:7/LAC:7/FD:4/RD:4/NC:4/PV:4, 40.5, null, null, null
            # The same vector with a new score keeps them.
            SL:3/M:4/O:7/S:6/ED:3/EE:5/A:4/ID:8/LC:6/LI:5/LAV:7/LAC:7/FD:3/RD:4/NC:5/PV:5, 9.9, 5.0, 6.25, 4.25
            """)
    void shouldUpdateOwaspRiskScoresWhenVexChangesRating(
            String vector,
            BigDecimal score,
            BigDecimal expectedLikelihoodScore,
            BigDecimal expectedTechnicalImpactScore,
            BigDecimal expectedBusinessImpactScore)
            throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0005");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final Bom firstVex = owaspVex("CVE-2099-0005", OWASP_VECTOR, "7.5");
        qm.runInTransaction(() -> vexImporter.applyVex(qm, firstVex, project));

        final Bom secondVex = owaspVex("CVE-2099-0005", vector, score.toPlainString());
        qm.runInTransaction(() -> vexImporter.applyVex(qm, secondVex, project));

        final FindingAnalysisDao.Analysis analysis = getStoredAnalysis(project, component, vuln);
        assertThat(analysis.owaspVector()).isEqualTo(vector);
        assertThat(analysis.owaspScore()).isEqualByComparingTo(score);
        assertThat(analysis)
                .extracting(
                        FindingAnalysisDao.Analysis::owaspRRLikelihoodScore,
                        FindingAnalysisDao.Analysis::owaspRRTechnicalImpactScore,
                        FindingAnalysisDao.Analysis::owaspRRBusinessImpactScore)
                .usingComparatorForType(BigDecimal::compareTo, BigDecimal.class)
                .containsExactly(expectedLikelihoodScore, expectedTechnicalImpactScore, expectedBusinessImpactScore);
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", textBlock = """
            # The scores of the previous vector.
            5.0, 6.25, 4.25
            # No scores, as for an analysis the older version created.
            null, null, null
            """)
    void shouldDeriveOwaspRiskScoresOfVectorStoredByOlderVersion(
            BigDecimal staleLikelihoodScore, BigDecimal staleTechnicalImpactScore, BigDecimal staleBusinessImpactScore)
            throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0006");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final Bom firstVex = owaspVex("CVE-2099-0006", OWASP_VECTOR, "7.5");
        qm.runInTransaction(() -> vexImporter.applyVex(qm, firstVex, project));

        // An older version writes the vector and its total, but none of the three scores.
        final String vector = "SL:9/M:9/O:0/S:9/ED:9/EE:9/A:9/ID:9/LC:9/LI:9/LAV:9/LAC:9/FD:9/RD:9/NC:7/PV:9";
        useJdbiTransaction(handle -> handle.createUpdate(/* language=SQL */ """
                        UPDATE "ANALYSIS"
                           SET "OWASPVECTOR" = :vector
                             , "OWASPSCORE" = 8.5
                             , "OWASPRRLIKELIHOODSCORE" = :likelihoodScore
                             , "OWASPRRTECHNICALIMPACTSCORE" = :technicalImpactScore
                             , "OWASPRRBUSINESSIMPACTSCORE" = :businessImpactScore
                         WHERE "COMPONENT_ID" = :componentId
                           AND "VULNERABILITY_ID" = :vulnDbId
                        """)
                .bind("vector", vector)
                .bind("likelihoodScore", staleLikelihoodScore)
                .bind("technicalImpactScore", staleTechnicalImpactScore)
                .bind("businessImpactScore", staleBusinessImpactScore)
                .bind("componentId", component.getId())
                .bind("vulnDbId", vuln.getId())
                .execute());

        final Bom secondVex = owaspVex("CVE-2099-0006", vector, "8.5");
        qm.runInTransaction(() -> vexImporter.applyVex(qm, secondVex, project));

        assertThat(getStoredAnalysis(project, component, vuln))
                .extracting(
                        FindingAnalysisDao.Analysis::owaspRRLikelihoodScore,
                        FindingAnalysisDao.Analysis::owaspRRTechnicalImpactScore,
                        FindingAnalysisDao.Analysis::owaspRRBusinessImpactScore)
                .usingComparatorForType(BigDecimal::compareTo, BigDecimal.class)
                .containsExactly(new BigDecimal("7.875"), new BigDecimal("9.0"), new BigDecimal("8.5"));
    }

    @Test
    void shouldNotUpdateAnalysisWhenVexRepeatsRatingWithBackfilledScores() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0007");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final Bom vex = owaspVex("CVE-2099-0007", OWASP_VECTOR, "7.5");
        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        // The backfill stores 5 where the API server stores 5.0.
        useJdbiTransaction(handle -> handle.createUpdate(/* language=SQL */ """
                        UPDATE "ANALYSIS"
                           SET "OWASPRRLIKELIHOODSCORE" = 5
                         WHERE "COMPONENT_ID" = :componentId
                           AND "VULNERABILITY_ID" = :vulnDbId
                        """)
                .bind("componentId", component.getId())
                .bind("vulnDbId", vuln.getId())
                .execute());
        final List<AnalysisTrail.Comment> comments =
                getAnalysis(component, vuln).comments();

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln).comments()).isEqualTo(comments);
        // An update would have stored 5.0.
        assertThat(getStoredAnalysis(project, component, vuln).owaspRRLikelihoodScore())
                .isEqualTo(new BigDecimal("5"));
    }

    @Test
    public void shouldApplyOwaspRatingWithoutAnalysisBlock() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0002");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "project", "name": "Acme Example", "version": "1.0" }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0002",
                      "source": { "name": "NVD" },
                      "ratings": [
                        { "method": "OWASP", "vector": "%s", "score": 4.2 }
                      ],
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.formatted(OWASP_VECTOR).getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        final AnalysisTrail analysis = getAnalysis(component, vuln);
        assertThat(analysis).isNotNull();
        assertThat(analysis.owaspVector()).isEqualTo(OWASP_VECTOR);
        assertThat(analysis.owaspScore()).isEqualByComparingTo(new BigDecimal("4.2"));
        assertThat(analysis.state()).isEqualTo(AnalysisState.NOT_SET);
        assertThat(analysis.suppressed()).isFalse();
    }

    @Test
    public void shouldIgnoreNonOwaspRatings() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0003");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final byte[] vexBytes = /* language=JSON */ """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "project", "name": "Acme Example", "version": "1.0" }
                  },
                  "vulnerabilities": [
                    {
                      "id": "CVE-2099-0003",
                      "source": { "name": "NVD" },
                      "analysis": { "state": "exploitable" },
                      "ratings": [
                        { "method": "CVSSv3", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8 }
                      ],
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);
        final var vex = BomParserFactory.createParser(vexBytes).parse(vexBytes);

        qm.runInTransaction(() -> vexImporter.applyVex(qm, vex, project));

        final AnalysisTrail analysis = getAnalysis(component, vuln);
        assertThat(analysis.owaspVector()).isNull();
        assertThat(analysis.owaspScore()).isNull();
    }

    @Test
    void shouldAttributeAuditTrailToUploaderAndDescribeDocument() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final var vex = BomParserFactory.createParser(VEX_WITH_AUTHORS).parse(VEX_WITH_AUTHORS);

        qm.runInTransaction(() -> new CycloneDXVexImporter("jdoe").applyVex(qm, vex, project));

        final AnalysisTrail analysis = getAnalysis(component, vuln);
        assertThat(analysis.state()).isEqualTo(AnalysisState.NOT_AFFECTED);
        assertThat(analysis.comments())
                .allSatisfy(comment -> assertThat(comment.commenter()).isEqualTo("jdoe"));
        assertThat(analysis.comments())
                .extracting(AnalysisTrail.Comment::comment)
                .containsExactlyInAnyOrder(
                        "Analysis: NOT_SET → NOT_AFFECTED",
                        "Justification: NOT_SET → CODE_NOT_REACHABLE",
                        "Details: Not reachable",
                        "Suppressed",
                        """
                        Applied CycloneDX VEX document urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79 (version 3). \
                        Document authors: Jane Doe <jane@example.com>, Bob, ci@example.com""");
    }

    @Test
    void shouldNotRepeatDocumentCommentWhenVexDoesNotChangeAnalysis() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final var vex = BomParserFactory.createParser(VEX_WITH_AUTHORS).parse(VEX_WITH_AUTHORS);
        final var importer = new CycloneDXVexImporter("jdoe");

        qm.runInTransaction(() -> importer.applyVex(qm, vex, project));
        qm.runInTransaction(() -> importer.applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln).comments())
                .extracting(AnalysisTrail.Comment::comment)
                .filteredOn(comment -> comment.startsWith("Applied CycloneDX VEX document"))
                .hasSize(1);
    }

    @Test
    void shouldAttributeAuditTrailToDefaultCommenterWhenUploaderIsBlank() throws ParseException {
        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        vuln.setComponents(List.of(component));
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "none");

        final var vex = BomParserFactory.createParser(VEX_WITH_AUTHORS).parse(VEX_WITH_AUTHORS);

        qm.runInTransaction(() -> new CycloneDXVexImporter(" ").applyVex(qm, vex, project));

        assertThat(getAnalysis(component, vuln).comments())
                .isNotEmpty()
                .allSatisfy(comment -> assertThat(comment.commenter()).isEqualTo("CycloneDX VEX"));
    }

    @Test
    void shouldDescribeMostMentionedAuthorsAndCountTheOthers() {
        final Bom bom = bomWithAuthors(
                author("Alice", null),
                author("Bob", "bob@example.com"),
                author(null, "carol@example.com"),
                author("Bob", "bob@example.com"),
                author("Dave", null),
                author(null, "carol@example.com"),
                author("Bob", "bob@example.com"),
                author("Erin", null));

        assertThat(CycloneDXVexImporter.describeDocument(bom)).isEqualTo("""
                Applied CycloneDX VEX document urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79 (version 3). \
                Document authors: Bob <bob@example.com>, carol@example.com, Alice and 2 others""");
    }

    @Test
    void shouldNameFewerAuthorsWhenDescriptionWouldExceedMaxLength() {
        final String longName = "A".repeat(120);
        final Bom bom = bomWithAuthors(
                author(longName, null), author("B".repeat(120), null), author("Carol", null), author("Dave", null));

        assertThat(CycloneDXVexImporter.describeDocument(bom))
                .hasSizeLessThanOrEqualTo(255)
                .endsWith("Document authors: " + longName + " and 3 others");
    }

    @Test
    void shouldTruncateDescriptionWhenSingleAuthorExceedsMaxLength() {
        final Bom bom = bomWithAuthors(author("A".repeat(300), null));

        assertThat(CycloneDXVexImporter.describeDocument(bom)).hasSize(255).endsWith("...");
    }

    private static Bom bomWithAuthors(final OrganizationalContact... authors) {
        final var metadata = new Metadata();
        metadata.setAuthors(List.of(authors));

        final var bom = new Bom();
        bom.setSerialNumber("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79");
        bom.setVersion(3);
        bom.setMetadata(metadata);
        return bom;
    }

    private static OrganizationalContact author(final String name, final String email) {
        final var author = new OrganizationalContact();
        author.setName(name);
        author.setEmail(email);
        return author;
    }

    private static final byte[] VEX_WITH_AUTHORS = /* language=JSON */ """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
              "version": 3,
              "metadata": {
                "authors": [
                  { "name": "Jane Doe", "email": "jane@example.com" },
                  { "name": "Bob" },
                  { "email": "ci@example.com" }
                ],
                "component": {
                  "type": "application",
                  "bom-ref": "project",
                  "name": "acme-app"
                }
              },
              "vulnerabilities": [
                {
                  "id": "CVE-2099-0001",
                  "source": { "name": "NVD" },
                  "analysis": {
                    "state": "not_affected",
                    "justification": "code_not_reachable",
                    "detail": "Not reachable"
                  },
                  "affects": [{ "ref": "project" }]
                }
              ]
            }
            """.getBytes(StandardCharsets.UTF_8);

    private static AnalysisTrail getAnalysis(Component component, Vulnerability vuln) {
        return withJdbiHandle(
                handle -> handle.attach(FindingAnalysisDao.class).getTrail(component.getId(), vuln.getId()));
    }

    private static FindingAnalysisDao.Analysis getStoredAnalysis(
            Project project, Component component, Vulnerability vuln) {
        final var findingKey = new FindingKey(component.getId(), vuln.getId());
        return withJdbiHandle(handle -> handle.attach(FindingAnalysisDao.class)
                .getAnalyses(project.getId(), List.of(findingKey))
                .get(findingKey));
    }

    private static Bom owaspVex(String vulnId, String vector, String score) throws ParseException {
        final byte[] vexBytes = /* language=JSON */
                """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.4",
                  "version": 1,
                  "metadata": {
                    "component": { "type": "application", "bom-ref": "project", "name": "Acme Example", "version": "1.0" }
                  },
                  "vulnerabilities": [
                    {
                      "id": "%s",
                      "source": { "name": "NVD" },
                      "ratings": [
                        { "method": "OWASP", "vector": "%s", "score": %s }
                      ],
                      "affects": [{ "ref": "project" }]
                    }
                  ]
                }
                """.formatted(vulnId, vector, score).getBytes(StandardCharsets.UTF_8);
        return BomParserFactory.createParser(vexBytes).parse(vexBytes);
    }
}
