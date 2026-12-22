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
package org.dependencytrack.persistence.jdbi;

import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.metrics.DependencyMetrics;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.metrics.ProjectMetrics;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.NotificationPublisher;
import org.dependencytrack.model.NotificationRule;
import org.dependencytrack.model.OrganizationalContact;
import org.dependencytrack.model.Policy;
import org.dependencytrack.model.PolicyCondition;
import org.dependencytrack.model.PolicyViolation;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ProjectMetadata;
import org.dependencytrack.model.ServiceComponent;
import org.dependencytrack.model.Vex;
import org.dependencytrack.model.ViolationAnalysisState;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.notification.NotificationLevel;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.command.MakeViolationAnalysisCommand;
import org.dependencytrack.persistence.jdbi.command.CloneProjectCommand;
import org.dependencytrack.util.DateUtil;
import org.jdbi.v3.core.Handle;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.jdo.JDOObjectNotFoundException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.tuple;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.openJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

public class ProjectDaoTest extends PersistenceCapableTest {

    private Handle jdbiHandle;
    private ProjectDao projectDao;

    @BeforeEach
    public void before() throws Exception {
        super.before();
        jdbiHandle = openJdbiHandle();
        projectDao = jdbiHandle.attach(ProjectDao.class);
    }

    @AfterEach
    public void after() {
        if (jdbiHandle != null) {
            jdbiHandle.close();
        }
        super.after();
    }

    @Test
    public void testCascadeDeleteProject() {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var author = new OrganizationalContact();
        author.setName("authorName");
        final var projectMetadata = new ProjectMetadata();
        projectMetadata.setProject(project);
        projectMetadata.setAuthors(List.of(author));
        qm.persist(projectMetadata);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);

        // Assign a vulnerability and an accompanying analysis with comments to component.
        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-123");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "internal");
        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(component.getId(), vuln.getId())
                        .withState(AnalysisState.NOT_AFFECTED)
                        .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                        .withResponse(AnalysisResponse.WORKAROUND_AVAILABLE)
                        .withDetails("analysisDetails")
                        .withComment("someComment")));

        // Create a child component to validate that deletion is indeed recursive.
        final var componentChild = new Component();
        componentChild.setProject(project);
        componentChild.setParent(component);
        componentChild.setName("acme-sub-lib");
        componentChild.setVersion("3.0.0");
        qm.persist(componentChild);

        // Assign a policy violation and an accompanying analysis with comments to componentChild.
        final var policy = new Policy();
        policy.setName("Test Policy");
        policy.setViolationState(Policy.ViolationState.WARN);
        policy.setOperator(Policy.Operator.ALL);
        policy.setProjects(List.of(project));
        qm.persist(policy);
        final var policyCondition = new PolicyCondition();
        policyCondition.setPolicy(policy);
        policyCondition.setSubject(PolicyCondition.Subject.COORDINATES);
        policyCondition.setOperator(PolicyCondition.Operator.MATCHES);
        policyCondition.setValue("someValue");
        qm.persist(policyCondition);
        final var policyViolation = new PolicyViolation();
        policyViolation.setPolicyCondition(policyCondition);
        policyViolation.setComponent(componentChild);
        policyViolation.setType(PolicyViolation.Type.OPERATIONAL);
        policyViolation.setTimestamp(new Date());
        qm.persist(policyViolation);
        useJdbiTransaction(handle -> handle.attach(ViolationAnalysisDao.class)
                .makeAnalysis(new MakeViolationAnalysisCommand(componentChild.getId(), policyViolation.getId())
                        .withState(ViolationAnalysisState.REJECTED)
                        .withCommenter("someCommenter")
                        .withComment("someComment")));

        // Create metrics for project and component.
        useJdbiHandle(handle -> {
            var dao = handle.attach(MetricsTestDao.class);
            dao.createMetricsPartitionsForDate("PROJECTMETRICS", LocalDate.of(2025, 1, 1));
            dao.createMetricsPartitionsForDate("DEPENDENCYMETRICS", LocalDate.of(2025, 1, 1));

            var projectMetrics = new ProjectMetrics();
            projectMetrics.setProjectId(project.getId());
            projectMetrics.setFirstOccurrence(Date.from(Instant.now()));
            projectMetrics.setLastOccurrence(DateUtil.parseShortDate("20250101"));
            dao.createProjectMetrics(projectMetrics);

            var dependencyMetrics = new DependencyMetrics();
            dependencyMetrics.setProjectId(project.getId());
            dependencyMetrics.setComponentId(component.getId());
            dependencyMetrics.setFirstOccurrence(Date.from(Instant.now()));
            dependencyMetrics.setLastOccurrence(DateUtil.parseShortDate("20250101"));
            dao.createDependencyMetrics(dependencyMetrics);
        });

        // Create a BOM.
        useJdbiHandle(handle -> handle.createUpdate(/* language=SQL */ """
                        INSERT INTO "BOM" ("BOM_FORMAT", "IMPORTED", "PROJECT_ID", "UUID")
                        VALUES ('CycloneDX', NOW(), :projectId, GEN_RANDOM_UUID())
                        """)
                .bind("projectId", project.getId())
                .execute());

        // Create a child project with an accompanying component.
        final var projectChild = new Project();
        projectChild.setParent(project);
        projectChild.setName("acme-sub-app");
        projectChild.setVersion("1.1.0");
        qm.persist(projectChild);
        final var projectChildComponent = new Component();
        projectChildComponent.setProject(projectChild);
        projectChildComponent.setName("acme-lib-x");
        projectChildComponent.setVersion("4.0.0");
        qm.persist(projectChildComponent);

        // Create a VEX for projectChild.
        final var vex = new Vex();
        vex.setProject(projectChild);
        vex.setImported(new Date());
        vex.setVexFormat(Vex.Format.CYCLONEDX);
        vex.setSpecVersion("1.3");
        vex.setVexVersion(1);
        vex.setSerialNumber("serialNumber");
        qm.persist(vex);

        // Create a notification rule and associate projectChild with it.
        final NotificationPublisher notificationPublisher = qm.createNotificationPublisher(
                "name", "description", "extensionName", "templateContent", "templateMimeType", true);
        final NotificationRule notificationRule = qm.createNotificationRule(
                "name", NotificationScope.PORTFOLIO, NotificationLevel.WARNING, notificationPublisher);
        notificationRule.getProjects().add(projectChild);
        qm.persist(notificationRule);

        final var serviceComponent = new ServiceComponent();
        serviceComponent.setName("service-component");
        serviceComponent.setProject(project);
        qm.persist(serviceComponent);

        projectDao.deleteProject(project.getUuid());

        // Ensure everything has been deleted as expected.
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Project.class, project.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Project.class, projectChild.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Component.class, component.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Component.class, componentChild.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Component.class, projectChildComponent.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(ProjectMetadata.class, projectMetadata.getId()));
        final boolean bomExists = withJdbiHandle(handle -> handle.createQuery(/* language=SQL */ """
                        SELECT EXISTS(SELECT 1 FROM "BOM" WHERE "PROJECT_ID" = :projectId)
                        """)
                .bind("projectId", project.getId())
                .mapTo(Boolean.class)
                .one());
        assertThat(bomExists).isFalse();
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(Vex.class, vex.getId()));
        assertThatExceptionOfType(JDOObjectNotFoundException.class)
                .isThrownBy(() -> qm.getObjectById(ServiceComponent.class, serviceComponent.getId()));

        // Ensure associated objects were NOT deleted.
        assertThatNoException().isThrownBy(() -> qm.getObjectById(Vulnerability.class, vuln.getId()));
        assertThatNoException().isThrownBy(() -> qm.getObjectById(PolicyCondition.class, policyCondition.getId()));
        assertThatNoException().isThrownBy(() -> qm.getObjectById(Policy.class, policy.getId()));
        assertThatNoException().isThrownBy(() -> qm.getObjectById(NotificationRule.class, notificationRule.getId()));
        assertThatNoException()
                .isThrownBy(() -> qm.getObjectById(NotificationPublisher.class, notificationPublisher.getId()));

        // Ensure that associations have been cleaned up.
        qm.getPersistenceManager().refresh(notificationRule);
        assertThat(notificationRule.getProjects()).isEmpty();
        qm.getPersistenceManager().refresh(policy);
        assertThat(policy.getProjects()).isEmpty();

        // Metrics are NOT deleted, see ADR 029.
        MetricsDao dao = jdbiHandle.attach(MetricsDao.class);
        assertThat(dao.getProjectMetricsSince(
                        project.getId(), DateUtil.parseShortDate("20250101").toInstant()))
                .isNotEmpty();
        assertThat(dao.getDependencyMetricsSince(
                        component.getId(), DateUtil.parseShortDate("20250101").toInstant()))
                .isNotEmpty();
    }

    @Test
    public void shouldExcludeInactiveFindingsWhenCloningProject() {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-123");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "internal");

        useJdbiTransaction(handle -> handle.attach(FindingAnalysisDao.class)
                .makeAnalysis(new MakeAnalysisCommand(component.getId(), vuln.getId())
                        .withState(AnalysisState.NOT_AFFECTED)
                        .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                        .withResponse(AnalysisResponse.WORKAROUND_AVAILABLE)
                        .withDetails("analysisDetails")
                        .withCommenter("someCommenter")
                        .withComment("someComment")));

        jdbiHandle
                .createUpdate(/* language=SQL */ """
                        UPDATE "FINDINGATTRIBUTION"
                           SET "DELETED_AT" = NOW()
                         WHERE "COMPONENT_ID" = :componentId
                           AND "VULNERABILITY_ID" = :vulnerabilityId
                        """)
                .bind("componentId", component.getId())
                .bind("vulnerabilityId", vuln.getId())
                .execute();

        final UUID clonedUuid = projectDao.cloneProject(new CloneProjectCommand(
                project.getUuid(),
                "1.1.0",
                /* targetProjectVersionIsLatest */ false,
                /* includeAcl */ false,
                /* includeComponents */ true,
                /* includeFindings */ true,
                /* includeFindingsAuditHistory */ true,
                /* includePolicyViolations */ false,
                /* includePolicyViolationsAuditHistory */ false,
                /* includeProperties */ false,
                /* includeServices */ false,
                /* includeTags */ false));

        final Long clonedComponentId = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT c."ID"
                          FROM "COMPONENT" AS c
                         INNER JOIN "PROJECT" AS p
                            ON p."ID" = c."PROJECT_ID"
                         WHERE p."UUID" = :projectUuid
                        """)
                .bind("projectUuid", clonedUuid)
                .mapTo(Long.class)
                .one();

        final long clonedCvCount = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT COUNT(*)
                          FROM "COMPONENTS_VULNERABILITIES"
                         WHERE "COMPONENT_ID" = :componentId
                        """)
                .bind("componentId", clonedComponentId)
                .mapTo(Long.class)
                .one();
        assertThat(clonedCvCount).isZero();

        final long clonedAttributionCount = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT COUNT(*)
                          FROM "FINDINGATTRIBUTION"
                         WHERE "COMPONENT_ID" = :componentId
                        """)
                .bind("componentId", clonedComponentId)
                .mapTo(Long.class)
                .one();
        assertThat(clonedAttributionCount).isZero();

        final long clonedAnalysisCount = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT COUNT(*)
                          FROM "ANALYSIS"
                         WHERE "COMPONENT_ID" = :componentId
                        """)
                .bind("componentId", clonedComponentId)
                .mapTo(Long.class)
                .one();
        assertThat(clonedAnalysisCount).isZero();

        final long clonedCommentCount = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT COUNT(*)
                          FROM "ANALYSISCOMMENT" AS ac
                         INNER JOIN "ANALYSIS" AS a
                            ON a."ID" = ac."ANALYSIS_ID"
                         WHERE a."COMPONENT_ID" = :componentId
                        """)
                .bind("componentId", clonedComponentId)
                .mapTo(Long.class)
                .one();
        assertThat(clonedCommentCount).isZero();
    }

    @Test
    public void shouldCloneActiveFindingsWhenCloningProject() {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-123");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "internal");

        final UUID clonedUuid = projectDao.cloneProject(new CloneProjectCommand(
                project.getUuid(),
                "1.1.0",
                /* targetProjectVersionIsLatest */ false,
                /* includeAcl */ false,
                /* includeComponents */ true,
                /* includeFindings */ true,
                /* includeFindingsAuditHistory */ true,
                /* includePolicyViolations */ false,
                /* includePolicyViolationsAuditHistory */ false,
                /* includeProperties */ false,
                /* includeServices */ false,
                /* includeTags */ false));

        final long clonedCvCount = jdbiHandle
                .createQuery(/* language=SQL */ """
                        SELECT COUNT(*)
                          FROM "COMPONENTS_VULNERABILITIES" cv
                         INNER JOIN "COMPONENT" c
                            ON c."ID" = cv."COMPONENT_ID"
                         INNER JOIN "PROJECT" p
                            ON p."ID" = c."PROJECT_ID"
                         WHERE p."UUID" = :projectUuid
                        """)
                .bind("projectUuid", clonedUuid)
                .mapTo(Long.class)
                .one();
        assertThat(clonedCvCount).isOne();
    }

    @Test
    public void testGetProjectId() {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        assertThat(projectDao.getProjectId(project.getUuid())).isEqualTo(null);
        qm.persist(project);
        assertThat(projectDao.getProjectId(project.getUuid())).isEqualTo(project.getId());
    }

    @Test
    public void testDeleteProjectsReturnsRequestedProjectsAndCascadeDeletedDescendants() {
        final var parent = new Project();
        parent.setName("acme-app-parent");
        parent.setVersion("1.0.0");
        qm.persist(parent);

        final var child = new Project();
        child.setParent(parent);
        child.setName("acme-app-child");
        child.setVersion("1.0.0");
        qm.persist(child);

        final var grandChild = new Project();
        grandChild.setParent(child);
        grandChild.setName("acme-app-grandchild");
        grandChild.setVersion("1.0.0");
        qm.persist(grandChild);

        final var unrelated = new Project();
        unrelated.setName("other-app");
        unrelated.setVersion("1.0.0");
        qm.persist(unrelated);

        final List<ProjectDao.DeletedProjectRow> deleted =
                withJdbiHandle(handle -> handle.attach(ProjectDao.class).deleteProjects(List.of(parent.getUuid())));

        assertThat(deleted)
                .satisfiesExactlyInAnyOrder(
                        row -> {
                            assertThat(row.uuid()).isEqualTo(parent.getUuid());
                            assertThat(row.name()).isEqualTo("acme-app-parent");
                            assertThat(row.version()).isEqualTo("1.0.0");
                            assertThat(row.ancestorUuid()).isNull();
                        },
                        row -> {
                            assertThat(row.uuid()).isEqualTo(child.getUuid());
                            assertThat(row.name()).isEqualTo("acme-app-child");
                            assertThat(row.version()).isEqualTo("1.0.0");
                            assertThat(row.ancestorUuid()).isEqualTo(parent.getUuid());
                        },
                        row -> {
                            assertThat(row.uuid()).isEqualTo(grandChild.getUuid());
                            assertThat(row.name()).isEqualTo("acme-app-grandchild");
                            assertThat(row.version()).isEqualTo("1.0.0");
                            assertThat(row.ancestorUuid()).isEqualTo(parent.getUuid());
                        });

        assertThat(projectDao.getProjectId(parent.getUuid())).isNull();
        assertThat(projectDao.getProjectId(child.getUuid())).isNull();
        assertThat(projectDao.getProjectId(grandChild.getUuid())).isNull();
        assertThat(projectDao.getProjectId(unrelated.getUuid())).isEqualTo(unrelated.getId());
    }

    @Test
    public void testDeleteProjectsAttributesDescendantsToClosestRequestedAncestor() {
        final var parent = new Project();
        parent.setName("acme-app-parent");
        parent.setVersion("1.0.0");
        qm.persist(parent);

        final var child = new Project();
        child.setParent(parent);
        child.setName("acme-app-child");
        child.setVersion("1.0.0");
        qm.persist(child);

        final var grandChild = new Project();
        grandChild.setParent(child);
        grandChild.setName("acme-app-grandchild");
        grandChild.setVersion("1.0.0");
        qm.persist(grandChild);

        // Child is explicitly requested, so it is a deletion root rather than a descendant of parent.
        final List<ProjectDao.DeletedProjectRow> deleted = withJdbiHandle(
                handle -> handle.attach(ProjectDao.class).deleteProjects(List.of(parent.getUuid(), child.getUuid())));

        assertThat(deleted)
                .satisfiesExactlyInAnyOrder(
                        row -> {
                            assertThat(row.uuid()).isEqualTo(parent.getUuid());
                            assertThat(row.ancestorUuid()).isNull();
                        },
                        row -> {
                            assertThat(row.uuid()).isEqualTo(child.getUuid());
                            assertThat(row.ancestorUuid()).isNull();
                        },
                        row -> {
                            assertThat(row.uuid()).isEqualTo(grandChild.getUuid());
                            assertThat(row.ancestorUuid()).isEqualTo(child.getUuid());
                        });
    }

    @Test
    public void testDeleteExcessProjectVersionsBreaksTimestampTiesById() throws Exception {
        final Date inactiveSince = Date.from(Instant.parse("2026-01-01T00:00:00Z"));

        final var lowerIdProject = new Project();
        lowerIdProject.setName("versioned-project-with-tied-timestamps");
        lowerIdProject.setVersion("1.0");
        lowerIdProject.setInactiveSince(inactiveSince);
        qm.persist(lowerIdProject);

        final var higherIdProject = new Project();
        higherIdProject.setName("versioned-project-with-tied-timestamps");
        higherIdProject.setVersion("2.0");
        higherIdProject.setInactiveSince(inactiveSince);
        qm.persist(higherIdProject);

        assertThat(higherIdProject.getId()).isGreaterThan(lowerIdProject.getId());

        final ProjectDao.ProjectDeletionResult<ProjectDao.DeletedProject> result = inJdbiTransaction(
                handle -> handle.attach(ProjectDao.class).deleteExcessProjectVersionsWithOriginalBomFiles(1, 25, 1000));

        assertThat(result.deletedProjects())
                .extracting(ProjectDao.DeletedProject::uuid)
                .containsExactly(lowerIdProject.getUuid());
        assertThat(projectDao.getProjectId(lowerIdProject.getUuid())).isNull();
        assertThat(projectDao.getProjectId(higherIdProject.getUuid())).isEqualTo(higherIdProject.getId());
    }

    @Test
    public void shouldThrowWhenInterruptedBeforeDeletingComponents() {
        final var project = new Project();
        project.setName("acme-app");
        project.setInactiveSince(Date.from(Instant.parse("2026-01-01T00:00:00Z")));
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        useJdbiTransaction(handle -> {
            final var dao = handle.attach(ProjectDao.class);

            Thread.currentThread().interrupt();
            assertThatExceptionOfType(InterruptedException.class)
                    .isThrownBy(() -> dao.deleteInactiveProjectsWithOriginalBomFiles(Instant.now(), 25, 1000));
        });

        assertThat(projectDao.getProjectId(project.getUuid())).isEqualTo(project.getId());
    }

    @Test
    public void shouldCloneComponentLicensesWhenCloningProject() {
        final var project = new Project();
        project.setName("acme-app");
        project.setVersion("1.0.0");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);
        qm.getPersistenceManager().flush();

        final var sourceRows = List.of(
                new ComponentLicenseDao.ComponentLicenseRow(
                        component.getId(), null, "License A", null, "https://example.com/license-a", 1, "DECLARED"),
                new ComponentLicenseDao.ComponentLicenseRow(
                        component.getId(), null, null, "MIT OR Apache-2.0", null, 2, "DECLARED"));

        jdbiHandle.attach(ComponentLicenseDao.class).createAll(sourceRows);

        final UUID clonedUuid = projectDao.cloneProject(new CloneProjectCommand(
                project.getUuid(),
                "1.1.0",
                /* targetProjectVersionIsLatest */ false,
                /* includeAcl */ false,
                /* includeComponents */ true,
                /* includeFindings */ false,
                /* includeFindingsAuditHistory */ false,
                /* includePolicyViolations */ false,
                /* includePolicyViolationsAuditHistory */ false,
                /* includeProperties */ false,
                /* includeServices */ false,
                /* includeTags */ false));

        final long clonedComponentId = jdbiHandle
                .createQuery("""
                SELECT c."ID"
                  FROM "COMPONENT" AS c
                 INNER JOIN "PROJECT" AS p
                    ON p."ID" = c."PROJECT_ID"
                 WHERE p."UUID" = :projectUuid
                """)
                .bind("projectUuid", clonedUuid)
                .mapTo(Long.class)
                .one();

        final List<ComponentLicenseDao.ComponentLicenseRow> clonedRows = jdbiHandle
                .attach(ComponentLicenseDao.class)
                .getLicenseRows(List.of(clonedComponentId))
                .get(clonedComponentId);

        assertThat(clonedRows)
                .extracting(
                        ComponentLicenseDao.ComponentLicenseRow::license,
                        ComponentLicenseDao.ComponentLicenseRow::licenseExpression,
                        ComponentLicenseDao.ComponentLicenseRow::licenseUrl,
                        ComponentLicenseDao.ComponentLicenseRow::ordinality,
                        ComponentLicenseDao.ComponentLicenseRow::acknowledgement)
                .containsExactly(
                        tuple("License A", null, "https://example.com/license-a", 1L, "DECLARED"),
                        tuple(null, "MIT OR Apache-2.0", null, 2L, "DECLARED"));

        assertThat(clonedRows).allSatisfy(row -> assertThat(row.componentId()).isEqualTo(clonedComponentId));
    }

    @Test
    public void testActivateProjectExclusively() {
        final Date earlierInactiveDate =
                Date.from(Instant.now().minus(3, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS));

        final Project v1Active = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, true, false);
        final Project versionlessActive =
                qm.createProject("acme-app", null, null, null, null, null, null, false, false);
        final Project v2Inactive =
                qm.createProject("acme-app", null, "2.0.0", null, null, null, earlierInactiveDate, false, false);
        final Project v0Inactive =
                qm.createProject("acme-app", null, "0.9.0", null, null, null, earlierInactiveDate, false, false);
        final Project unrelated = qm.createProject("other-app", null, "1.0.0", null, null, null, null, false, false);

        final int updated = projectDao.activateProjectExclusively("acme-app", v2Inactive.getId());
        // v2 reactivated + v1 and versionless deactivated = 3 rows; v0 already inactive, unrelated untouched.
        assertThat(updated).isEqualTo(3);

        qm.getPersistenceManager().evictAll();
        assertThat(qm.getObjectByUuid(Project.class, v2Inactive.getUuid()).isActive())
                .isTrue();
        assertThat(qm.getObjectByUuid(Project.class, v1Active.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, versionlessActive.getUuid())
                        .isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, v0Inactive.getUuid()).getInactiveSince())
                .isEqualTo(earlierInactiveDate);
        assertThat(qm.getObjectByUuid(Project.class, unrelated.getUuid()).isActive())
                .isTrue();

        // Verify trigger_project_last_analysis_sync kept PROJECT_LAST_ANALYSIS in sync.
        final List<Long> activeInLastAnalysis = jdbiHandle
                .createQuery("""
                        SELECT "PROJECT_ID"
                          FROM "PROJECT_LAST_ANALYSIS"
                         WHERE "PROJECT_ID" = ANY(:ids)
                        """)
                .bind("ids", new Long[] {
                    v1Active.getId(),
                    versionlessActive.getId(),
                    v2Inactive.getId(),
                    v0Inactive.getId(),
                    unrelated.getId()
                })
                .mapTo(Long.class)
                .list();
        assertThat(activeInLastAnalysis).containsExactlyInAnyOrder(v2Inactive.getId(), unrelated.getId());
    }

    @Test
    public void testConcurrentActivateProjectExclusively() throws Exception {
        final Project v1 = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false, false);
        final Project v2 = qm.createProject("acme-app", null, "2.0.0", null, null, null, null, false, false);

        final int iterations = 10;
        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            for (int i = 0; i < iterations; i++) {
                final var startLatch = new CountDownLatch(1);
                final Future<?> f1 = executor.submit(() -> {
                    awaitLatch(startLatch);
                    useJdbiTransaction(handle -> {
                        final var dao = handle.attach(ProjectDao.class);
                        dao.acquireExclusiveActivationLock("acme-app");
                        dao.activateProjectExclusively("acme-app", v1.getId());
                    });
                });
                final Future<?> f2 = executor.submit(() -> {
                    awaitLatch(startLatch);
                    useJdbiTransaction(handle -> {
                        final var dao = handle.attach(ProjectDao.class);
                        dao.acquireExclusiveActivationLock("acme-app");
                        dao.activateProjectExclusively("acme-app", v2.getId());
                    });
                });

                startLatch.countDown();
                f1.get(30, TimeUnit.SECONDS);
                f2.get(30, TimeUnit.SECONDS);

                final int activeCount =
                        jdbiHandle.createQuery("""
                                SELECT COUNT(*)
                                  FROM "PROJECT"
                                 WHERE "NAME" = 'acme-app'
                                   AND "INACTIVE_SINCE" IS NULL
                                """).mapTo(int.class).one();
                assertThat(activeCount).isEqualTo(1);
            }
        }
    }

    @Test
    public void testAcquireExclusiveActivationLockRequiresTransaction() {
        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> projectDao.acquireExclusiveActivationLock("acme-app"))
                .withMessage("Advisory locks can only be acquired within a transaction");

        assertThatNoException()
                .isThrownBy(() -> useJdbiTransaction(
                        handle -> handle.attach(ProjectDao.class).acquireExclusiveActivationLock("acme-app")));

        assertThatNoException()
                .isThrownBy(() -> qm.callInTransaction(() -> {
                    useJdbiHandle(
                            qm, handle -> handle.attach(ProjectDao.class).acquireExclusiveActivationLock("acme-app"));
                    return null;
                }));
    }

    @Test
    public void testAcquireExclusiveActivationLockBlocksConcurrently() throws Exception {
        final var holderAcquired = new CountDownLatch(1);
        final var waiterStarted = new CountDownLatch(1);
        final var waiterAcquired = new CountDownLatch(1);
        final var releaseHolder = new CountDownLatch(1);

        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            final Future<?> holder = executor.submit(() -> useJdbiTransaction(handle -> {
                handle.attach(ProjectDao.class).acquireExclusiveActivationLock("acme-app-lock-test");
                holderAcquired.countDown();
                awaitLatch(releaseHolder);
            }));

            assertThat(holderAcquired.await(10, TimeUnit.SECONDS)).isTrue();

            final Future<?> waiter = executor.submit(() -> useJdbiTransaction(handle -> {
                waiterStarted.countDown();
                handle.attach(ProjectDao.class).acquireExclusiveActivationLock("acme-app-lock-test");
                waiterAcquired.countDown();
            }));

            assertThat(waiterStarted.await(10, TimeUnit.SECONDS)).isTrue();

            // Wait deterministically until PostgreSQL reports the second transaction blocked on the advisory lock.
            final long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            boolean waiterBlocked = false;
            while (System.nanoTime() < deadlineNanos) {
                final int waitingLocks =
                        jdbiHandle.createQuery("""
                                SELECT COUNT(*)
                                  FROM pg_locks
                                 WHERE locktype = 'advisory'
                                   AND NOT granted
                                """).mapTo(int.class).one();
                if (waitingLocks > 0) {
                    waiterBlocked = true;
                    break;
                }
                Thread.onSpinWait();
            }
            assertThat(waiterBlocked).isTrue();
            assertThat(waiterAcquired.getCount()).isEqualTo(1);

            releaseHolder.countDown();
            holder.get(10, TimeUnit.SECONDS);
            waiter.get(10, TimeUnit.SECONDS);
            assertThat(waiterAcquired.await(10, TimeUnit.SECONDS)).isTrue();
        }
    }

    @Test
    public void testLockProjectForExclusiveActivationHandlesConcurrentRename() throws Exception {
        final Project oldNameActive = qm.createProject("app-old", null, "1.0.0", null, null, null, null, false, false);
        final Project target = qm.createProject("app-old", null, "2.0.0", null, null, null, new Date(), false, false);
        final Project newNameActive = qm.createProject("app-new", null, "1.0.0", null, null, null, null, false, false);

        final var renameRowLocked = new CountDownLatch(1);
        final var commitRename = new CountDownLatch(1);
        final var lockAttemptStarted = new CountDownLatch(1);

        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            final Future<?> renamer = executor.submit(() -> useJdbiTransaction(handle -> {
                handle.createUpdate("""
                                UPDATE "PROJECT"
                                   SET "NAME" = 'app-new'
                                 WHERE "ID" = :id
                                """).bind("id", target.getId()).execute();
                renameRowLocked.countDown();
                awaitLatch(commitRename);
            }));

            assertThat(renameRowLocked.await(10, TimeUnit.SECONDS)).isTrue();

            final Future<String> activator = executor.submit(() -> {
                final String[] resolvedName = new String[1];
                useJdbiTransaction(handle -> {
                    final var dao = handle.attach(ProjectDao.class);
                    lockAttemptStarted.countDown();
                    // Passes stale initial name "app-old"; must detect the in-flight rename to "app-new",
                    // re-lock under "app-new" without deadlocking, and deactivate "app-new" siblings only.
                    resolvedName[0] = dao.lockProjectForExclusiveActivation(target.getId(), "app-old");
                    assertThat(resolvedName[0]).isEqualTo("app-new");
                    dao.activateProjectExclusively(resolvedName[0], target.getId());
                });
                return resolvedName[0];
            });

            assertThat(lockAttemptStarted.await(10, TimeUnit.SECONDS)).isTrue();

            // Wait deterministically until activator holds the "app-old" advisory lock and waits on the row lock.
            final long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (System.nanoTime() < deadlineNanos) {
                final int waitingTxLocks =
                        jdbiHandle.createQuery("""
                                SELECT COUNT(*)
                                  FROM pg_locks
                                 WHERE locktype = 'transactionid'
                                   AND NOT granted
                                """).mapTo(int.class).one();
                if (waitingTxLocks > 0) {
                    break;
                }
                Thread.onSpinWait();
            }

            commitRename.countDown();
            renamer.get(10, TimeUnit.SECONDS);
            assertThat(activator.get(10, TimeUnit.SECONDS)).isEqualTo("app-new");
        }

        qm.getPersistenceManager().evictAll();
        final Project refreshedTarget = qm.getObjectByUuid(Project.class, target.getUuid());
        assertThat(refreshedTarget.getName()).isEqualTo("app-new");
        assertThat(refreshedTarget.isActive()).isTrue();
        assertThat(qm.getObjectByUuid(Project.class, newNameActive.getUuid()).isActive())
                .isFalse();
        assertThat(qm.getObjectByUuid(Project.class, oldNameActive.getUuid()).isActive())
                .isTrue();

        // Non-existent project returns null cleanly.
        useJdbiTransaction(handle -> {
            final String missing =
                    handle.attach(ProjectDao.class).lockProjectForExclusiveActivation(-9999L, "non-existent");
            assertThat(missing).isNull();
        });
    }

    private static void awaitLatch(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) {
                throw new AssertionError("Timed out waiting for start latch");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }
}
