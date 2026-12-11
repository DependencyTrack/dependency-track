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
package org.dependencytrack.sbomexport;

import alpine.model.auth.ApiKeyPrincipal;
import alpine.model.auth.Principal;
import alpine.model.auth.UserPrincipal;
import org.jspecify.annotations.Nullable;

/// Owner of an SBOM export: a user (including service accounts), or a team API key.
/// Exactly one of the IDs is set.
///
/// @since 5.3.0
public record SbomExportOwner(
        @Nullable Long userId, @Nullable Long apiKeyId) {

    public SbomExportOwner {
        if ((userId == null) == (apiKeyId == null)) {
            throw new IllegalArgumentException("Exactly one of userId and apiKeyId must be set");
        }
    }

    public static SbomExportOwner of(Principal principal) {
        return switch (principal) {
            case UserPrincipal user -> new SbomExportOwner(user.id(), null);
            case ApiKeyPrincipal apiKey -> new SbomExportOwner(null, apiKey.id());
        };
    }
}
