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
package org.dependencytrack.persistence.jdbi.query;

import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/// Filter criteria for projects, shared by the project list and SBOM exports.
///
/// A project must match all given criteria. `null` means the criterion is not applied.
///
/// @since 5.3.0
public record ProjectListFilter(
        @Nullable String nameContains,
        @Nullable String versionContains,
        @Nullable List<String> tags,
        @Nullable List<String> teams,
        @Nullable UUID parentUuid,
        @Nullable UUID ancestorUuid,
        @Nullable Boolean onlyRoot,
        @Nullable Boolean isActive,
        @Nullable Boolean isLatest,
        @Nullable Instant lastBomImportSince,
        @Nullable Instant lastBomImportBefore,
        @Nullable List<String> classifiers) {}
