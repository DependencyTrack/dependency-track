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
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;

/// Deletes SBOM exports together with their files.
///
/// @since 5.3.0
public final class SbomExportDeleter {

    private static final Logger LOGGER = LoggerFactory.getLogger(SbomExportDeleter.class);
    private static final int INTERRUPT_CHECK_INTERVAL = 100;

    private final FileStorage fileStorage;

    public SbomExportDeleter(FileStorage fileStorage) {
        this.fileStorage = fileStorage;
    }

    /// Deletes an export, then its files.
    ///
    /// The rows go first, in one transaction. A batch of the export that is still running
    /// can then no longer record its results, and deletes the files it stored itself.
    /// A file that cannot be deleted is left behind, but nothing references it anymore.
    public void delete(UUID exportId) throws InterruptedException {
        final List<byte[]> fileMetadataList = inJdbiTransaction(handle -> {
            final var dao = handle.attach(SbomExportDao.class);
            final List<byte[]> deletedFileMetadata = dao.deleteProjectsWithFiles(exportId);
            dao.deleteExport(exportId);
            return deletedFileMetadata;
        });

        for (int i = 0; i < fileMetadataList.size(); i++) {
            if (i % INTERRUPT_CHECK_INTERVAL == 0 && Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }

            try {
                fileStorage.delete(FileMetadata.parseFrom(fileMetadataList.get(i)));
            } catch (IOException e) {
                LOGGER.warn("Failed to delete a file of SBOM export {}; it is no longer referenced", exportId, e);
            }
        }
    }
}
