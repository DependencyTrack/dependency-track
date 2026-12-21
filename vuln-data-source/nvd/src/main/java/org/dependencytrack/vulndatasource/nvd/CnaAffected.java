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

/// Affected products asserted by one provider (CNA or ADP) in an NVD CVE record.
@JsonIgnoreProperties(ignoreUnknown = true)
record CnaAffected(String source, List<Product> affectedData) {

    /// One affected product, with the version statements that apply to it.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Product(
            @Nullable String vendor,
            @Nullable String product,
            @Nullable List<String> cpes,
            @Nullable String defaultStatus,
            @Nullable List<Version> versions) {}

    /// Status of a single version or a version range, as defined by CVE JSON 5.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Version(
            String version,
            @Nullable String lessThan,
            @Nullable String lessThanOrEqual,
            String status,
            @Nullable String versionType,
            @Nullable List<Change> changes) {}

    /// Status change at a version within a version range.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Change(String at, String status) {}
}
