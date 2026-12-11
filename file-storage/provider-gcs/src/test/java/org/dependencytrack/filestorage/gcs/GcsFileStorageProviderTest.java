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
package org.dependencytrack.filestorage.gcs;

import io.smallrye.config.SmallRyeConfigBuilder;
import org.eclipse.microprofile.config.Config;
import org.junit.jupiter.api.Test;

import java.net.ProxySelector;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class GcsFileStorageProviderTest {

    @Test
    void createShouldThrowWhenEndpointIsInvalid() {
        final Config config = configOf(Map.ofEntries(
                Map.entry("dt.file-storage.gcs.endpoint", "not a url"),
                Map.entry("dt.file-storage.gcs.bucket", "test")));

        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> new GcsFileStorageProvider().create(config, ProxySelector.getDefault()))
                .withMessage("Invalid endpoint: not a url");
    }

    @Test
    void createShouldThrowWhenCompressionLevelIsInvalid() {
        final Config config = configOf(Map.ofEntries(
                Map.entry("dt.file-storage.gcs.bucket", "test"),
                Map.entry("dt.file-storage.gcs.compression-level", "23")));

        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> new GcsFileStorageProvider().create(config, ProxySelector.getDefault()))
                .withMessageStartingWith("Invalid compression level");
    }

    @Test
    void createShouldThrowWhenCredentialsSourceIsInvalid() {
        final Config config = configOf(Map.ofEntries(
                Map.entry("dt.file-storage.gcs.bucket", "test"),
                Map.entry("dt.file-storage.gcs.credentials-source", "bogus")));

        assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(() -> new GcsFileStorageProvider().create(config, ProxySelector.getDefault()));
    }

    private static Config configOf(Map<String, String> configValues) {
        return new SmallRyeConfigBuilder().withDefaultValues(configValues).build();
    }
}
