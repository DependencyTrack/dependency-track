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
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.metrics.DependencyMetrics;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Policy;
import org.dependencytrack.model.PolicyCondition;
import org.dependencytrack.model.PolicyViolation;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.ViolationAnalysisState;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.command.MakeViolationAnalysisCommand;
import org.dependencytrack.persistence.jdbi.query.ListComponentLicensesQuery;
import org.dependencytrack.util.DateUtil;
import org.jdbi.v3.core.Handle;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.jdo.JDOObjectNotFoundException;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.tuple;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.openJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

public class ComponentLicenseDaoTest extends PersistenceCapableTest {

    private Handle jdbiHandle;
    private ComponentLicenseDao componentLicenseDao;

    @BeforeEach
    public void before() throws Exception {
        super.before();
        jdbiHandle = openJdbiHandle();
        componentLicenseDao = jdbiHandle.attach(ComponentLicenseDao.class);
    }

    @AfterEach
    public void after() {
        if (jdbiHandle != null) {
            jdbiHandle.close();
        }
        super.after();
    }

    @Test
    public void testPaginatedComponentLicenseRows() {
        final var project = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);
        qm.getPersistenceManager().flush();

        componentLicenseDao.replaceComponentLicenses(
                List.of(component.getId()),
                List.of(
                        new ComponentDao.ComponentLicenseRow(
                                null, component.getId(), null, "License A", null, null, 1, "DECLARED"),
                        new ComponentDao.ComponentLicenseRow(
                                null, component.getId(), null, "License B", null, null, 2, "DECLARED"),
                        new ComponentDao.ComponentLicenseRow(
                                null, component.getId(), null, "License C", null, null, 3, "DECLARED")));

        final var firstPage = componentLicenseDao.getPaginatedComponentLicenseRows(
                new ListComponentLicensesQuery(component.getId(), 2, null));

        assertThat(firstPage.items())
                .extracting(ComponentDao.ComponentLicenseRow::license, ComponentDao.ComponentLicenseRow::ordinality)
                .containsExactly(tuple("License A", 1L), tuple("License B", 2L));
        assertThat(firstPage.totalCount()).isNotNull();
        assertThat(firstPage.totalCount().value()).isEqualTo(3);
        assertThat(firstPage.totalCount().type()).isEqualTo(Page.TotalCount.Type.EXACT);
        assertThat(firstPage.nextPageToken()).isNotNull();

        final var secondPage = componentLicenseDao.getPaginatedComponentLicenseRows(
                new ListComponentLicensesQuery(component.getId(), 2, firstPage.nextPageToken()));

        assertThat(secondPage.items())
                .extracting(ComponentDao.ComponentLicenseRow::license, ComponentDao.ComponentLicenseRow::ordinality)
                .containsExactly(tuple("License C", 3L));
        assertThat(secondPage.totalCount().value()).isEqualTo(3);
        assertThat(secondPage.nextPageToken()).isNull();
    }

    @Test
    public void testPaginatedComponentLicenseRowsEmptyPage() {
        final var project = qm.createProject("acme-app", null, "1.0.0", null, null, null, null, false);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        component.setVersion("2.0.0");
        qm.persist(component);
        qm.getPersistenceManager().flush();

        final var page = componentLicenseDao.getPaginatedComponentLicenseRows(
                new ListComponentLicensesQuery(component.getId(), 10, null));

        assertThat(page.items()).isEmpty();
        assertThat(page.nextPageToken()).isNull();
        assertThat(page.totalCount()).isNotNull();
        assertThat(page.totalCount().value()).isZero();
        assertThat(page.totalCount().type()).isEqualTo(Page.TotalCount.Type.EXACT);
    }
}
