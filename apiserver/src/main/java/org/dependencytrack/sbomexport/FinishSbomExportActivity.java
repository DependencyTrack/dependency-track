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

import org.dependencytrack.dex.api.Activity;
import org.dependencytrack.dex.api.ActivityContext;
import org.dependencytrack.dex.api.ActivitySpec;
import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.proto.internal.workflow.v1.FinishSbomExportArg;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// Completes or fails an SBOM export, and sets the time when it expires.
///
/// @since 5.3.0
@ActivitySpec(name = "finish-sbom-export")
public final class FinishSbomExportActivity implements Activity<FinishSbomExportArg, Void> {

    private static final Logger LOGGER = LoggerFactory.getLogger(FinishSbomExportActivity.class);

    private final Duration retention;

    public FinishSbomExportActivity(Duration retention) {
        this.retention = retention;
    }

    @Override
    public @Nullable Void execute(ActivityContext ctx, @Nullable FinishSbomExportArg arg) throws Exception {
        if (arg == null) {
            throw new TerminalApplicationFailureException("No argument provided");
        }

        final UUID exportId = UUID.fromString(arg.getExportId());
        final String failureReason = arg.hasFailureReason() ? arg.getFailureReason() : null;
        final Instant expiresAt = Instant.now().plus(retention);

        final int updated = withJdbiHandle(
                handle -> handle.attach(SbomExportDao.class).finishExport(exportId, failureReason, expiresAt));
        if (updated == 0) {
            LOGGER.debug("SBOM export {} no longer exists or is already finished", exportId);
        } else if (failureReason != null) {
            LOGGER.warn("SBOM export {} failed: {}", exportId, failureReason);
        } else {
            LOGGER.info("SBOM export {} completed", exportId);
        }

        return null;
    }
}
