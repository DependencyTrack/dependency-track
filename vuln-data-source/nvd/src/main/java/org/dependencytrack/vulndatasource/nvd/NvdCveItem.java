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
package org.dependencytrack.vulndatasource.nvd;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.github.jeremylong.openvulnerability.client.nvd.CveItem;
import io.github.jeremylong.openvulnerability.client.nvd.LangString;
import io.github.jeremylong.openvulnerability.client.nvd.Reference;
import org.jspecify.annotations.Nullable;

import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;

final class NvdCveItem extends CveItem {

    private final @Nullable List<CnaAffected> affected;

    @JsonCreator
    NvdCveItem(
            @JsonProperty("id") String id,
            @JsonProperty("published") ZonedDateTime published,
            @JsonProperty("lastModified") ZonedDateTime lastModified,
            @JsonProperty("descriptions") List<LangString> descriptions,
            @JsonProperty("references") List<Reference> references,
            @JsonProperty("affected") @Nullable List<CnaAffected> affected) {
        super(id, published, lastModified, descriptions, references);
        this.affected = affected != null ? List.copyOf(affected) : null;
    }

    @Nullable
    List<CnaAffected> getAffected() {
        return affected;
    }

    /// Returns affected products asserted by the CVE's own CNA, excluding ADP blocks.
    List<CnaAffected.Product> cnaProducts() {
        final String sourceIdentifier = getSourceIdentifier();
        if (sourceIdentifier == null || affected == null || affected.isEmpty()) {
            return List.of();
        }

        final var products = new ArrayList<CnaAffected.Product>();
        for (final CnaAffected block : affected) {
            if (sourceIdentifier.equals(block.source())) {
                products.addAll(block.affectedData());
            }
        }
        return List.copyOf(products);
    }
}
