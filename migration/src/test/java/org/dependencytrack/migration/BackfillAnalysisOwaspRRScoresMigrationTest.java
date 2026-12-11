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
package org.dependencytrack.migration;

import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

@Testcontainers
class BackfillAnalysisOwaspRRScoresMigrationTest {

    @Container
    private final PostgreSQLContainer postgresContainer = new PostgreSQLContainer(
                    DockerImageName.parse("postgres:14-alpine"))
            .withCommand("postgres", "-c", "fsync=off", "-c", "full_page_writes=off")
            .withTmpFs(Map.of("/var/lib/postgresql/data", "rw"));

    @Test
    void shouldDeriveScoresFromOwaspVector() throws Exception {
        final var dataSource = new PGSimpleDataSource();
        dataSource.setUrl(postgresContainer.getJdbcUrl());
        dataSource.setUser(postgresContainer.getUsername());
        dataSource.setPassword(postgresContainer.getPassword());

        // Migrate up to the previous schema version.
        new MigrationExecutor(dataSource, "202611141251", /* skipRepeatable */ false).execute();

        try (final Connection connection = dataSource.getConnection();
                final Statement statement = connection.createStatement()) {
            statement.execute("""
                    INSERT INTO "PROJECT" ("NAME", "UUID")
                    VALUES ('acme-app', gen_random_uuid())
                    """);

            statement.execute("""
                    INSERT INTO "COMPONENT" ("PROJECT_ID", "NAME", "UUID")
                    SELECT "ID"
                         , 'acme-lib'
                         , gen_random_uuid()
                      FROM "PROJECT"
                    """);

            statement.execute("""
                    INSERT INTO "VULNERABILITY" ("VULNID", "SOURCE", "UUID")
                    SELECT v.vuln_id
                         , 'INTERNAL'
                         , gen_random_uuid()
                      FROM (
                        VALUES ('scorable')
                             , ('zero-factor')
                             , ('outside-methodology')
                             , ('malformed')
                             , ('no-vector')
                      ) AS v(vuln_id)
                    """);

            statement.execute("""
                    INSERT INTO "ANALYSIS" (
                      "PROJECT_ID"
                    , "COMPONENT_ID"
                    , "VULNERABILITY_ID"
                    , "STATE"
                    , "SUPPRESSED"
                    , "OWASPVECTOR"
                    , "OWASPSCORE"
                    )
                    SELECT c."PROJECT_ID"
                         , c."ID"
                         , v."ID"
                         , 'NOT_SET'
                         , FALSE
                         , a.owasp_vector
                         , 7.5
                      FROM "COMPONENT" AS c
                     CROSS JOIN (
                       VALUES ('scorable', 'SL:3/M:4/O:7/S:6/ED:3/EE:5/A:4/ID:8/LC:6/LI:5/LAV:7/LAC:7/FD:3/RD:4/NC:5/PV:5')
                            , ('zero-factor', 'SL:9/M:9/O:0/S:9/ED:9/EE:9/A:9/ID:9/LC:9/LI:9/LAV:9/LAC:9/FD:9/RD:9/NC:7/PV:9')
                            -- M:6 is not one of the methodology's Motive options.
                            , ('outside-methodology', 'SL:6/M:6/O:6/S:6/ED:6/EE:6/A:6/ID:3/LC:7/LI:7/LAV:7/LAC:7/FD:4/RD:4/NC:4/PV:4')
                            , ('malformed', 'OWASP/SL:1/M:1/O:0/S:2/ED:1/EE:1/A:1/ID:1/LC:2/LI:1/LAV:1/LAC:1/FD:1/RD:1/NC:2/PV:3')
                            , ('no-vector', NULL)
                     ) AS a(vuln_id, owasp_vector)
                     INNER JOIN "VULNERABILITY" AS v
                        ON v."VULNID" = a.vuln_id
                    """);
        }

        // Execute migration and backfill.
        new MigrationExecutor(dataSource, "202612021723", /* skipRepeatable */ false).execute();

        final Map<String, Scores> backfilledScores = fetchScoresByVulnId(dataSource);
        assertThat(backfilledScores)
                .containsOnly(
                        entry("scorable", new Scores(5.0, 6.25, 4.25)),
                        entry("zero-factor", new Scores(7.875, 9.0, 8.5)),
                        entry("outside-methodology", new Scores(null, null, null)),
                        entry("malformed", new Scores(null, null, null)),
                        entry("no-vector", new Scores(null, null, null)));

        // Replaying the backfill must not change any score.
        final String backfillSql;
        try (final InputStream inputStream = getClass()
                .getResourceAsStream(
                        "/org/dependencytrack/migration/V202612021723__backfill_analysis_owasp_rr_scores.sql")) {
            backfillSql = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
        }
        try (final Connection connection = dataSource.getConnection();
                final Statement statement = connection.createStatement()) {
            statement.execute(backfillSql);
        }

        assertThat(fetchScoresByVulnId(dataSource)).isEqualTo(backfilledScores);
    }

    private record Scores(Double likelihood, Double technicalImpact, Double businessImpact) {}

    private static Map<String, Scores> fetchScoresByVulnId(PGSimpleDataSource dataSource) throws Exception {
        final var scoresByVulnId = new HashMap<String, Scores>();
        try (final Connection connection = dataSource.getConnection();
                final PreparedStatement statement = connection.prepareStatement("""
                     SELECT v."VULNID"
                          , CAST(a."OWASPRRLIKELIHOODSCORE" AS DOUBLE PRECISION) AS likelihood
                          , CAST(a."OWASPRRTECHNICALIMPACTSCORE" AS DOUBLE PRECISION) AS technical_impact
                          , CAST(a."OWASPRRBUSINESSIMPACTSCORE" AS DOUBLE PRECISION) AS business_impact
                       FROM "ANALYSIS" AS a
                      INNER JOIN "VULNERABILITY" AS v
                         ON v."ID" = a."VULNERABILITY_ID"
                     """);
                final ResultSet resultSet = statement.executeQuery()) {
            while (resultSet.next()) {
                scoresByVulnId.put(
                        resultSet.getString("VULNID"),
                        new Scores(
                                resultSet.getObject("likelihood", Double.class),
                                resultSet.getObject("technical_impact", Double.class),
                                resultSet.getObject("business_impact", Double.class)));
            }
        }

        return scoresByVulnId;
    }
}
