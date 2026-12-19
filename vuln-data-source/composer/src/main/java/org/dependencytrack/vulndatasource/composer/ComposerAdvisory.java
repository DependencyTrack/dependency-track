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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.jspecify.annotations.Nullable;

import java.util.List;

/// A security advisory as served by the `security-advisories` API of a Composer repository.
@JsonIgnoreProperties(ignoreUnknown = true)
record ComposerAdvisory(
        @Nullable String advisoryId,
        @Nullable String packageName,
        @Nullable String remoteId,
        @Nullable String title,
        @Nullable String link,
        @Nullable String cve,
        @Nullable String affectedVersions,
        @Nullable String reportedAt,
        @Nullable String severity,
        @Nullable List<Source> sources) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Source(@Nullable String name, @Nullable String remoteId) {}
}
