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

import org.cyclonedx.proto.v1_7.Bom;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.dependencytrack.vulndatasource.composer.ModelConverter.VulnIdentity;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

/// A [VulnDataSource] for security advisories of Composer repositories.
///
/// All repositories are fetched in full before the first vulnerability is emitted.
/// Dependency-Track treats the affected packages of an emitted vulnerability as complete,
/// and Composer repositories publish one advisory per affected package. Emitting a
/// vulnerability from only a part of its advisories would thus drop the remaining packages.
/// For the same reason, a repository that can't be fetched fails the whole run.
final class ComposerVulnDataSource implements VulnDataSource {

    private static final Logger LOGGER = LoggerFactory.getLogger(ComposerVulnDataSource.class);

    private final ComposerRepositoryClient client;
    private final Collection<URI> repositoryUrls;
    private final boolean aliasSyncEnabled;
    private final ModelConverter modelConverter = new ModelConverter();
    private @Nullable Iterator<Map.Entry<VulnIdentity, List<ComposerAdvisory>>> advisoriesByIdentity;
    private boolean isSummaryLogged;

    ComposerVulnDataSource(ComposerRepositoryClient client, Collection<URI> repositoryUrls, boolean aliasSyncEnabled) {
        this.client = client;
        this.repositoryUrls = List.copyOf(repositoryUrls);
        this.aliasSyncEnabled = aliasSyncEnabled;
    }

    @Override
    public boolean hasNext() {
        if (advisoriesByIdentity == null) {
            advisoriesByIdentity = fetchAdvisories();
        }
        if (advisoriesByIdentity.hasNext()) {
            return true;
        }

        if (!isSummaryLogged && modelConverter.unparseableConstraintCount() > 0) {
            LOGGER.warn("""
                    {} version constraints could not be converted to version ranges and were skipped; \
                    Enable debug logging for details""", modelConverter.unparseableConstraintCount());
        }
        isSummaryLogged = true;
        return false;
    }

    @Override
    public Bom next() {
        if (!hasNext() || advisoriesByIdentity == null) {
            throw new NoSuchElementException();
        }

        final Map.Entry<VulnIdentity, List<ComposerAdvisory>> entry = advisoriesByIdentity.next();
        return modelConverter.convert(entry.getKey(), entry.getValue(), aliasSyncEnabled);
    }

    private Iterator<Map.Entry<VulnIdentity, List<ComposerAdvisory>>> fetchAdvisories() {
        final var advisoriesByIdentity = new LinkedHashMap<VulnIdentity, List<ComposerAdvisory>>();

        for (final URI repositoryUrl : repositoryUrls) {
            final List<ComposerAdvisory> advisories;
            try {
                advisories = client.fetchAdvisories(repositoryUrl);
            } catch (IOException e) {
                throw new UncheckedIOException(
                        "Failed to fetch security advisories from %s".formatted(repositoryUrl), e);
            } catch (InterruptedException e) {
                // Emit nothing rather than vulnerabilities assembled from a part of the repositories.
                Thread.currentThread().interrupt();
                return Collections.emptyIterator();
            }

            LOGGER.info("Fetched {} security advisories from {}", advisories.size(), repositoryUrl);
            for (final ComposerAdvisory advisory : advisories) {
                advisoriesByIdentity
                        .computeIfAbsent(ModelConverter.identify(advisory), _ -> new ArrayList<>())
                        .add(advisory);
            }
        }

        return advisoriesByIdentity.entrySet().iterator();
    }
}
