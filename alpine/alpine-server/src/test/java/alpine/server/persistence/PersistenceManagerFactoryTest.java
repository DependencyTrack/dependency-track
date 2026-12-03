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
package alpine.server.persistence;

import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.datanucleus.api.jdo.JDOPersistenceManagerFactory;
import org.datanucleus.management.FactoryStatistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

final class PersistenceManagerFactoryTest {

    private final SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();

    @BeforeEach
    void setUp() {
        Metrics.addRegistry(meterRegistry);
    }

    @AfterEach
    void tearDown() {
        Metrics.globalRegistry.getMeters().stream()
                .filter(meter -> meter.getId().getName().startsWith("datanucleus_"))
                .toList()
                .forEach(Metrics.globalRegistry::remove);
        Metrics.removeRegistry(meterRegistry);
        meterRegistry.close();
    }

    @Test
    void shouldReportOverflowedDataNucleusCountersAsUnsigned() {
        final var pmfMock = mock(JDOPersistenceManagerFactory.class, RETURNS_DEEP_STUBS);
        final FactoryStatistics statistics = pmfMock.getNucleusContext().getStatistics();
        when(statistics.getNumberOfDatastoreReads()).thenReturn(Integer.MIN_VALUE);
        when(statistics.getNumberOfDatastoreWrites()).thenReturn(-1);
        when(statistics.getNumberOfObjectFetches()).thenReturn(Integer.MIN_VALUE);
        when(statistics.getNumberOfObjectInserts()).thenReturn(-1);
        when(statistics.getNumberOfObjectUpdates()).thenReturn(Integer.MIN_VALUE);
        when(statistics.getNumberOfObjectDeletes()).thenReturn(-1);
        when(statistics.getQueryExecutionTotalCount()).thenReturn(Integer.MIN_VALUE);
        when(statistics.getQueryErrorTotalCount()).thenReturn(-1);
        when(statistics.getTransactionTotalCount()).thenReturn(Integer.MIN_VALUE);
        when(statistics.getTransactionCommittedTotalCount()).thenReturn(-1);
        when(statistics.getTransactionRolledBackTotalCount()).thenReturn(Integer.MIN_VALUE);

        new PersistenceManagerFactory().registerDataNucleusMetrics(pmfMock);

        assertThat(meterRegistry.get("datanucleus_datastore_reads_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
        assertThat(meterRegistry.get("datanucleus_datastore_writes_total").functionCounter().count())
                .isEqualTo(4_294_967_295.0);
        assertThat(meterRegistry.get("datanucleus_object_fetches_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
        assertThat(meterRegistry.get("datanucleus_object_inserts_total").functionCounter().count())
                .isEqualTo(4_294_967_295.0);
        assertThat(meterRegistry.get("datanucleus_object_updates_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
        assertThat(meterRegistry.get("datanucleus_object_deletes_total").functionCounter().count())
                .isEqualTo(4_294_967_295.0);
        assertThat(meterRegistry.get("datanucleus_queries_executed_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
        assertThat(meterRegistry.get("datanucleus_queries_failed_total").functionCounter().count())
                .isEqualTo(4_294_967_295.0);
        assertThat(meterRegistry.get("datanucleus_transactions_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
        assertThat(meterRegistry.get("datanucleus_transactions_committed_total").functionCounter().count())
                .isEqualTo(4_294_967_295.0);
        assertThat(meterRegistry.get("datanucleus_transactions_rolledback_total").functionCounter().count())
                .isEqualTo(2_147_483_648.0);
    }
}
