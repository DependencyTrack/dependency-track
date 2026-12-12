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
package org.dependencytrack.persistence;

import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.datasource.DataSourceRegistry;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Tag;
import org.jdbi.v3.core.Handle;
import org.jdbi.v3.core.Jdbi;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

public class TagQueryManagerTest extends PersistenceCapableTest {

    @Test
    public void testTagIsCreated() {
        assertThat(qm.createTag("test-tag"))
                .satisfies(tagCreated -> assertThat(tagCreated.getName()).isEqualTo("test-tag"));
    }

    @Test
    public void testShouldGetTagByName() {
        Tag tag = new Tag();
        tag.setName("test-tag");
        Tag result = qm.persist(tag);
        assertThat(qm.getTagByName(result.getName()))
                .satisfies(tagFetched -> assertThat(tagFetched.getName()).isEqualTo("test-tag"));
    }

    @Test
    public void testShouldGetNullWhenTagNotPresent() {
        assertThat(qm.getTagByName("test-tag")).isNull();
    }

    @Test
    public void testTagsAreResolved() {

        // Resolve empty list of tags
        assertThat(qm.resolveTags(Collections.emptyList())).isEmpty();

        Tag tag1 = qm.createTag("test-tag-1");
        Tag tag2 = new Tag();
        tag2.setName("test-tag-2");

        assertThat(qm.resolveTags(List.of(tag1, tag2)))
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo(tag1.getName()),
                        tag -> assertThat(tag.getName()).isEqualTo(tag2.getName()));

        // Update name of one tag and resolve again.
        tag1.setName("test-tag-updated");
        assertThat(qm.resolveTags(List.of(tag1, tag2)))
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo(tag1.getName()),
                        tag -> assertThat(tag.getName()).isEqualTo(tag2.getName()));
    }

    @Test
    public void testTagsAreResolvedByName() {

        // Resolve empty list of tags
        assertThat(qm.resolveTagsByName(Collections.emptyList())).isEmpty();

        Tag tag1 = qm.createTag("test-tag-1");
        Tag tag2 = new Tag();
        tag2.setName("test-tag-2");

        assertThat(qm.resolveTagsByName(List.of("test-tag-1", "test-tag-2")))
                .satisfiesExactlyInAnyOrder(
                        tag -> assertThat(tag.getName()).isEqualTo(tag1.getName()),
                        tag -> assertThat(tag.getName()).isEqualTo(tag2.getName()));
    }

    @Test
    public void shouldResolveTagThatIsConcurrentlyCreatedByAnotherTransaction() throws Exception {
        // https://github.com/DependencyTrack/dependency-track/issues/8259
        final List<String> resolvedTagNames = runWhileTagCreationIsUncommitted("concurrent-tag", () -> {
            try (final var otherQm = new QueryManager()) {
                return otherQm.resolveTagsByName(List.of("concurrent-tag")).stream()
                        .map(Tag::getName)
                        .toList();
            }
        });

        assertThat(resolvedTagNames).containsExactly("concurrent-tag");
        assertThat(countTagsNamed("concurrent-tag")).isEqualTo(1);
    }

    @Test
    public void shouldCreateProjectWhoseNewTagIsConcurrentlyCreatedByAnotherTransaction() throws Exception {
        // https://github.com/DependencyTrack/dependency-track/issues/8259
        // BomResource maps a unique constraint violation raised by createProject to
        // 409 "A project with the specified name and version already exists".
        final var tag = new Tag();
        tag.setName("concurrent-tag");

        final UUID projectUuid = runWhileTagCreationIsUncommitted("concurrent-tag", () -> {
            try (final var otherQm = new QueryManager()) {
                return otherQm.createProject("acme-app", null, "1.0.0", List.of(tag), null, null, null, false)
                        .getUuid();
            }
        });

        final Project project = qm.getObjectByUuid(Project.class, projectUuid);
        assertThat(project).isNotNull();
        assertThat(project.getTags()).extracting(Tag::getName).containsExactly("concurrent-tag");
        assertThat(countTagsNamed("concurrent-tag")).isEqualTo(1);
    }

    @Test
    public void shouldCreateTagsInStableOrder() {
        // https://github.com/DependencyTrack/dependency-track/issues/8259
        // A stable order is what keeps two concurrent requests that create the same tags
        // from deadlocking on TAG_NAME_IDX: every transaction takes the row locks in the
        // same order. The insert order is observable through the identity sequence.
        qm.createTags(List.of("tag-c", "tag-a", "tag-b"));

        final long idA = qm.getTagByName("tag-a").getId();
        final long idB = qm.getTagByName("tag-b").getId();
        final long idC = qm.getTagByName("tag-c").getId();
        assertThat(idA).isLessThan(idB);
        assertThat(idB).isLessThan(idC);
    }

    /// Inserts a tag in a transaction that is kept open, runs the task in another thread,
    /// waits until the task is blocked on that uncommitted tag, then commits.
    /// This is the window in which two requests both miss a new tag and both insert it.
    private static <T> T runWhileTagCreationIsUncommitted(final String tagName, final Callable<T> task)
            throws Exception {
        final Jdbi jdbi = Jdbi.create(DataSourceRegistry.getInstance().getDefault());
        try (final ExecutorService executor = Executors.newSingleThreadExecutor();
                final Handle lockHolder = jdbi.open();
                final Handle observer = jdbi.open()) {
            lockHolder.begin();
            lockHolder.createUpdate("""
                            INSERT INTO "TAG" ("NAME") VALUES (:name)
                            """).bind("name", tagName).execute();

            final Future<T> taskRun = executor.submit(task);

            await("Task to wait for the uncommitted tag")
                    .atMost(Duration.ofSeconds(30))
                    .untilAsserted(() -> assertThat(
                                    observer.createQuery("""
                                    SELECT COUNT(*)
                                      FROM pg_stat_activity
                                     WHERE wait_event_type = 'Lock'
                                       AND datname = current_database()
                                       AND query LIKE '%INSERT INTO "TAG"%'
                                    """).mapTo(Long.class).one())
                            .isEqualTo(1));

            lockHolder.commit();
            return taskRun.get(30, TimeUnit.SECONDS);
        }
    }

    private static long countTagsNamed(final String tagName) {
        return withJdbiHandle(handle ->
                handle.createQuery("""
                        SELECT COUNT(*) FROM "TAG" WHERE "NAME" = :name
                        """).bind("name", tagName).mapTo(Long.class).one());
    }
}
