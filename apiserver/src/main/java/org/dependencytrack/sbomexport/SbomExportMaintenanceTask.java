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

import org.dependencytrack.filestorage.api.FileStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.UUID;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// Deletes expired SBOM exports, and finished exports whose owner was deleted, with their files.
///
/// @since 5.3.0
public final class SbomExportMaintenanceTask implements Runnable {

    private static final Logger LOGGER = LoggerFactory.getLogger(SbomExportMaintenanceTask.class);
    private static final int BATCH_SIZE = 100;
    private static final int MAX_ITERATIONS = 100;

    private final SbomExportDeleter deleter;

    public SbomExportMaintenanceTask(FileStorage fileStorage) {
        this.deleter = new SbomExportDeleter(fileStorage);
    }

    @Override
    public void run() {
        int deleted = 0;
        for (int iteration = 0; iteration < MAX_ITERATIONS; iteration++) {
            final List<UUID> exportIds =
                    withJdbiHandle(handle -> handle.attach(SbomExportDao.class).getExportIdsToDelete(BATCH_SIZE));
            for (final UUID exportId : exportIds) {
                try {
                    deleter.delete(exportId);
                    deleted++;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    LOGGER.info("Interrupted after deleting {} SBOM exports", deleted);
                    return;
                }
            }

            if (exportIds.size() < BATCH_SIZE) {
                break;
            }
        }

        if (deleted > 0) {
            LOGGER.info("Deleted {} expired or orphaned SBOM exports", deleted);
        }
    }
}
