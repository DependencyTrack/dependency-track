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

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
class SchemaConventionTest {

    @Container
    private static final PostgreSQLContainer POSTGRES_CONTAINER = new PostgreSQLContainer(
                    DockerImageName.parse("postgres:14-alpine"))
            .withCommand("postgres", "-c", "fsync=off", "-c", "full_page_writes=off")
            .withTmpFs(Map.of("/var/lib/postgresql/data", "rw"));

    private static PGSimpleDataSource dataSource;

    @BeforeAll
    static void beforeAll() {
        dataSource = new PGSimpleDataSource();
        dataSource.setUrl(POSTGRES_CONTAINER.getJdbcUrl());
        dataSource.setUser(POSTGRES_CONTAINER.getUsername());
        dataSource.setPassword(POSTGRES_CONTAINER.getPassword());

        new MigrationExecutor(dataSource).execute();
    }

    @Test
    void tablesShouldHavePrimaryKey() throws Exception {
        final List<String> tablesWithoutPrimaryKey = queryStrings(/* language=SQL */ """
            SELECT tbl.relname
              FROM pg_class AS tbl
             WHERE tbl.relnamespace = CAST('public' AS REGNAMESPACE)
               AND tbl.relkind IN ('r', 'p')
               AND NOT tbl.relispartition
               AND NOT EXISTS (
                 SELECT 1
                   FROM pg_constraint AS con
                  WHERE con.conrelid = tbl.oid
                    AND con.contype = 'p'
               )
            """);

        assertThat(tablesWithoutPrimaryKey)
                .as("""
                    Give every table a primary key instead of extending this list. \
                    For join tables, use both foreign key columns. \
                    If you fixed one of the tables listed here, remove it from the list.\
                    """)
                .containsExactlyInAnyOrder(
                        "COMPONENTS_VULNERABILITIES",
                        "LICENSEGROUP_LICENSE",
                        "NOTIFICATIONRULE_PROJECTS",
                        "POLICY_PROJECTS",
                        "SERVICECOMPONENTS_VULNERABILITIES",
                        "VULNERABLESOFTWARE_VULNERABILITIES");
    }

    @Test
    void indexNamesShouldEndWithIdx() throws Exception {
        final List<String> indexNames = queryStrings(/* language=SQL */ """
            SELECT index_class.relname
              FROM pg_index AS idx
             INNER JOIN pg_class AS index_class
                ON index_class.oid = idx.indexrelid
             WHERE index_class.relnamespace = CAST('public' AS REGNAMESPACE)
               AND NOT index_class.relispartition
               AND idx.indrelid != CAST('flyway_schema_history' AS REGCLASS)
               AND NOT EXISTS (
                 SELECT 1
                   FROM pg_constraint AS con
                  WHERE con.conindid = idx.indexrelid
                    AND con.contype IN ('p', 'u', 'x')
               )
            """);

        assertThat(indexNames).isNotEmpty();
        assertThat(indexNames)
                .as("Name indexes <TABLE>_<COLUMNS>_IDX, unique ones included.")
                .filteredOn(name -> !name.endsWith("_IDX"))
                .isEmpty();
    }

    @Test
    void foreignKeysShouldBeIndexed() throws Exception {
        final List<String> unindexedForeignKeys = queryStrings(/* language=SQL */ """
            SELECT con.conname
              FROM pg_constraint AS con
             WHERE con.contype = 'f'
               AND con.connamespace = CAST('public' AS REGNAMESPACE)
               AND con.conparentid = 0
               AND NOT EXISTS (
                 SELECT 1
                   FROM pg_index AS idx
                  WHERE idx.indrelid = con.conrelid
                    AND idx.indisvalid
                    AND idx.indnkeyatts >= CARDINALITY(con.conkey)
                    AND (CAST(idx.indkey AS INT2[]))[0:CARDINALITY(con.conkey) - 1] @> con.conkey
                    AND (
                      idx.indpred IS NULL
                      OR pg_get_expr(idx.indpred, idx.indrelid) = (
                        SELECT FORMAT('(%I IS NOT NULL)', att.attname)
                          FROM pg_attribute AS att
                         WHERE att.attrelid = con.conrelid
                           AND att.attnum = con.conkey[1]
                      )
                    )
               )
            """);

        assertThat(unindexedForeignKeys)
                .as("""
                    Without an index that starts with the foreign key columns, deleting a referenced row \
                    scans the whole referencing table. Add an index instead of extending this list. \
                    If you indexed one of the foreign keys listed here, remove it from the list.\
                    """)
                .containsExactlyInAnyOrder(
                        "ANALYSIS_VULNERABILITY_POLICY_ID_FK",
                        "NOTIFICATIONRULE_TAGS_TAG_FK",
                        "NOTIFICATIONRULE_TEAMS_TEAM_FK",
                        "POLICY_TAGS_TAG_FK",
                        "PROJECTS_TAGS_TAG_FK",
                        "PROJECT_HIERARCHY_CHILD_PROJECT_FK",
                        "TEAMS_PERMISSIONS_PERMISSION_FK",
                        "USERS_PERMISSIONS_PERMISSION_FK",
                        "VULNERABILITIES_TAGS_TAG_FK");
    }

    @Test
    void foreignKeysShouldDefineOnDelete() throws Exception {
        final List<String> foreignKeysWithoutOnDelete = queryStrings(/* language=SQL */ """
            SELECT conname
              FROM pg_constraint
             WHERE contype = 'f'
               AND connamespace = CAST('public' AS REGNAMESPACE)
               AND conparentid = 0
               AND confdeltype = 'a'
            """);

        assertThat(foreignKeysWithoutOnDelete)
                .as("""
                    Without ON DELETE, deleting a referenced row fails. Choose CASCADE or SET NULL, \
                    or RESTRICT if the delete must fail, instead of extending this list. \
                    If you fixed one of the foreign keys listed here, remove it from the list.\
                    """)
                .containsExactlyInAnyOrder(
                        "ANALYSIS_VULNERABILITY_POLICY_ID_FK",
                        "COMPONENT_LICENSE_FK",
                        "PROJECT_HIERARCHY_CHILD_PROJECT_FK",
                        "PROJECT_HIERARCHY_PARENT_PROJECT_FK",
                        "VULNERABILITY_POLICY_BUNDLE_FK");
    }

    @Test
    void foreignKeyColumnsReferencingIdShouldEndWithId() throws Exception {
        final List<String> misnamedColumns = queryStrings(/* language=SQL */ """
            SELECT ref_class.relname || '.' || att.attname
              FROM pg_constraint AS con
             INNER JOIN pg_class AS ref_class
                ON ref_class.oid = con.conrelid
             INNER JOIN pg_attribute AS att
                ON att.attrelid = con.conrelid
               AND att.attnum = con.conkey[1]
             INNER JOIN pg_attribute AS target_att
                ON target_att.attrelid = con.confrelid
               AND target_att.attnum = con.confkey[1]
             WHERE con.contype = 'f'
               AND con.connamespace = CAST('public' AS REGNAMESPACE)
               AND con.conparentid = 0
               AND target_att.attname = 'ID'
               AND att.attname NOT LIKE '%\\_ID'
            """);

        assertThat(misnamedColumns)
                .as("""
                    Name columns that reference an "ID" column <REFERENCED>_ID, e.g. "COMPONENT_ID", \
                    instead of extending this list.\
                    """)
                .containsExactlyInAnyOrder(
                        "AFFECTEDVERSIONATTRIBUTION.VULNERABILITY",
                        "AFFECTEDVERSIONATTRIBUTION.VULNERABLE_SOFTWARE",
                        "NOTIFICATIONRULE.PUBLISHER");
    }

    private static List<String> queryStrings(String query) throws SQLException {
        final var values = new ArrayList<String>();
        try (final Connection connection = dataSource.getConnection();
                final Statement statement = connection.createStatement();
                final ResultSet resultSet = statement.executeQuery(query)) {
            while (resultSet.next()) {
                values.add(resultSet.getString(1));
            }
        }

        return values;
    }
}
