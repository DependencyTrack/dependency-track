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
package org.dependencytrack.dex.engine.migration;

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
    void tableNamesShouldStartWithDex() throws Exception {
        final List<String> tableNames = queryStrings(/* language=SQL */ """
            select relname
              from pg_class
             where relnamespace = cast('public' as regnamespace)
               and relkind in ('r', 'p')
            """);

        assertThat(tableNames).isNotEmpty();
        assertThat(tableNames)
                .as("The dex schema can share a database with the main schema. Name tables dex_<name>.")
                .filteredOn(name -> !name.startsWith("dex_"))
                .isEmpty();
    }

    @Test
    void tablesShouldHavePrimaryKey() throws Exception {
        final List<String> tableNames = queryStrings(/* language=SQL */ """
            select relname
              from pg_class
             where relnamespace = cast('public' as regnamespace)
               and relkind in ('r', 'p')
            """);
        final List<String> tablesWithPrimaryKey = queryStrings(/* language=SQL */ """
            select tbl.relname
              from pg_constraint as con
             inner join pg_class as tbl
                on tbl.oid = con.conrelid
             where con.contype = 'p'
               and con.connamespace = cast('public' as regnamespace)
            """);

        assertThat(tableNames).isNotEmpty();
        assertThat(tablesWithPrimaryKey)
                .as("Give every table a primary key. For join tables, use both foreign key columns.")
                .containsAll(tableNames);
    }

    @Test
    void indexNamesShouldEndWithIdx() throws Exception {
        final List<String> indexNames = queryStrings(/* language=SQL */ """
            select index_class.relname
              from pg_index as idx
             inner join pg_class as index_class
                on index_class.oid = idx.indexrelid
             where index_class.relnamespace = cast('public' as regnamespace)
               and not index_class.relispartition
               and not exists (
                 select 1
                   from pg_constraint as con
                  where con.conindid = idx.indexrelid
                    and con.contype in ('p', 'u', 'x')
               )
            """);

        assertThat(indexNames).isNotEmpty();
        assertThat(indexNames)
                .as("Name indexes <table>_<columns>_idx, unique ones included.")
                .filteredOn(name -> !name.endsWith("_idx"))
                .isEmpty();
    }

    @Test
    void foreignKeysShouldBeIndexed() throws Exception {
        final List<String> unindexedForeignKeys = queryStrings(/* language=SQL */ """
            select con.conname
              from pg_constraint as con
             where con.contype = 'f'
               and con.connamespace = cast('public' as regnamespace)
               and con.conparentid = 0
               and not exists (
                 select 1
                   from pg_index as idx
                  where idx.indrelid = con.conrelid
                    and idx.indisvalid
                    and idx.indnkeyatts >= cardinality(con.conkey)
                    and (cast(idx.indkey as int2[]))[0:cardinality(con.conkey) - 1] @> con.conkey
                    and (
                      idx.indpred is null
                      or pg_get_expr(idx.indpred, idx.indrelid) = (
                        select format('(%I IS NOT NULL)', att.attname)
                          from pg_attribute as att
                         where att.attrelid = con.conrelid
                           and att.attnum = con.conkey[1]
                      )
                    )
               )
            """);

        assertThat(unindexedForeignKeys).as("""
            Without an index that starts with the foreign key columns, deleting a referenced row \
            scans the whole referencing table. Add an index instead of extending this list. \
            If you indexed one of the foreign keys listed here, remove it from the list.\
            """).containsExactly("dex_workflow_run_task_queue_fk");
    }

    @Test
    void foreignKeysShouldDefineOnDelete() throws Exception {
        final List<String> foreignKeysWithoutOnDelete = queryStrings(/* language=SQL */ """
            select conname
              from pg_constraint
             where contype = 'f'
               and connamespace = cast('public' as regnamespace)
               and conparentid = 0
               and confdeltype = 'a'
            """);

        assertThat(foreignKeysWithoutOnDelete).as("""
            Without ON DELETE, deleting a referenced row fails. Choose CASCADE or SET NULL, \
            or RESTRICT if the delete must fail, instead of extending this list. \
            If you fixed one of the foreign keys listed here, remove it from the list.\
            """).containsExactly("dex_activity_task_queue_fk");
    }

    @Test
    void foreignKeyColumnsReferencingIdShouldEndWithId() throws Exception {
        final List<String> foreignKeyColumns = queryStrings(/* language=SQL */ """
            select ref_class.relname || '.' || att.attname
              from pg_constraint as con
             inner join pg_class as ref_class
                on ref_class.oid = con.conrelid
             inner join pg_attribute as att
                on att.attrelid = con.conrelid
               and att.attnum = con.conkey[1]
             inner join pg_attribute as target_att
                on target_att.attrelid = con.confrelid
               and target_att.attnum = con.confkey[1]
             where con.contype = 'f'
               and con.connamespace = cast('public' as regnamespace)
               and con.conparentid = 0
               and target_att.attname = 'id'
            """);

        assertThat(foreignKeyColumns).isNotEmpty();
        assertThat(foreignKeyColumns)
                .as("Name columns that reference an id column <referenced>_id, e.g. workflow_run_id.")
                .filteredOn(name -> !name.endsWith("_id"))
                .isEmpty();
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
