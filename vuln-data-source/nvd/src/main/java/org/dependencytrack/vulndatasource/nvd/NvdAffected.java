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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Subset of NVD's {@code cve.affected} schema ({@code cve_affected_1.0.json})
 * used until {@code open-vulnerability-clients} provides native bindings.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
record NvdAffected(@Nullable String source, @Nullable List<AffectedData> affectedData) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    record AffectedData(
            @Nullable List<String> cpes,
            @Nullable String defaultStatus,
            @Nullable List<VersionRange> versions) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record VersionRange(
            @Nullable String version,
            @Nullable String status,
            @Nullable String versionType,
            @Nullable String lessThan,
            @Nullable String lessThanOrEqual) {}
}
