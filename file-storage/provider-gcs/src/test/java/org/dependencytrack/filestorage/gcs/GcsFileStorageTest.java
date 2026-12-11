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
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.eclipse.microprofile.config.Config;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.ProxySelector;
import java.nio.file.NoSuchFileException;
import java.util.Map;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@Testcontainers
class GcsFileStorageTest {

    @Container
    private static final GenericContainer<?> fakeGcsContainer = createFakeGcsContainer();

    @BeforeAll
    static void beforeAll() throws Exception {
        createBucket(endpointOf(fakeGcsContainer), "test");
    }

    @Test
    void shouldThrowWhenBucketDoesNotExist() {
        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> {
                    try (final FileStorage _ = createStorage(Map.ofEntries(
                            Map.entry("dt.file-storage.gcs.endpoint", endpointOf(fakeGcsContainer)),
                            Map.entry("dt.file-storage.gcs.credentials-source", "none"),
                            Map.entry("dt.file-storage.gcs.bucket", "does-not-exist")))) {}
                })
                .withMessage("Bucket does-not-exist does not exist");
    }

    @Test
    void shouldThrowWhenBucketExistenceCheckFailed() {
        assertThatExceptionOfType(IllegalStateException.class)
                .isThrownBy(() -> {
                    try (final FileStorage _ = createStorage(Map.ofEntries(
                            Map.entry("dt.file-storage.gcs.endpoint", "http://localhost:1"),
                            Map.entry("dt.file-storage.gcs.credentials-source", "none"),
                            Map.entry("dt.file-storage.gcs.bucket", "does-not-exist"),
                            Map.entry("dt.file-storage.gcs.connect-timeout-ms", "500")))) {}
                })
                .withMessage("Failed to determine if bucket does-not-exist exists");
    }

    @Test
    void shouldStoreAndGetAndDeleteFile() throws Exception {
        try (final FileStorage storage = createStorage()) {
            final FileMetadata fileMetadata = storage.store("foo/bar", new ByteArrayInputStream("baz".getBytes()));
            assertThat(fileMetadata.getProviderName()).isEqualTo("gcs");
            assertThat(fileMetadata.getLocation()).isEqualTo("gcs://test/foo/bar");
            assertThat(fileMetadata.getMediaType()).isEqualTo("application/octet-stream");
            assertThat(fileMetadata.getSha256Digest())
                    .isEqualTo("018e647e32f8c2b320b731ddd7de9842616209d93a3aeeea985a48b7fe0e5eda");

            try (final InputStream fileStream = storage.get(fileMetadata)) {
                assertThat(fileStream.readAllBytes()).asString().isEqualTo("baz");
            }

            assertThat(storage.delete(fileMetadata)).isTrue();
            assertThatExceptionOfType(NoSuchFileException.class).isThrownBy(() -> storage.get(fileMetadata));
        }
    }

    @Test
    void shouldStoreAndGetAndDeleteFileWhenBucketNameIsNotValidHostname() throws Exception {
        createBucket(endpointOf(fakeGcsContainer), "test_bucket");

        try (final FileStorage storage = createStorage(Map.ofEntries(
                Map.entry("dt.file-storage.gcs.endpoint", endpointOf(fakeGcsContainer)),
                Map.entry("dt.file-storage.gcs.credentials-source", "none"),
                Map.entry("dt.file-storage.gcs.bucket", "test_bucket")))) {
            final FileMetadata fileMetadata = storage.store("foo/bar", new ByteArrayInputStream("baz".getBytes()));
            assertThat(fileMetadata.getLocation()).isEqualTo("gcs://test_bucket/foo/bar");

            try (final InputStream fileStream = storage.get(fileMetadata)) {
                assertThat(fileStream.readAllBytes()).asString().isEqualTo("baz");
            }

            assertThat(storage.delete(fileMetadata)).isTrue();
        }
    }

    @Test
    void storeShouldStoreObjectUnderFileName() throws Exception {
        try (final FileStorage storage = createStorage()) {
            storage.store("foo/qux", new ByteArrayInputStream("baz".getBytes()));

            final var httpClient = new OkHttpClient();
            final var request = new Request.Builder()
                    .url(endpointOf(fakeGcsContainer) + "/storage/v1/b/test/o/foo%2Fqux")
                    .build();
            try (final Response response = httpClient.newCall(request).execute()) {
                assertThat(response.code()).isEqualTo(200);
                assertThat(response.body().string()).contains("\"name\":\"foo/qux\"");
            }
        }
    }

    @Test
    void storeShouldOverwriteExistingFile() throws Exception {
        try (final FileStorage storage = createStorage()) {
            final FileMetadata fileMetadataA = storage.store("foo/bar", new ByteArrayInputStream("baz".getBytes()));
            final FileMetadata fileMetadataB = storage.store("foo/bar", new ByteArrayInputStream("qux".getBytes()));

            assertThat(storage.get(fileMetadataA).readAllBytes()).asString().isEqualTo("qux");
            assertThat(storage.get(fileMetadataB).readAllBytes()).asString().isEqualTo("qux");
        }
    }

    @Test
    void storeShouldStreamLargeFile() throws Exception {
        final var content = new byte[20 * 1024 * 1024];
        new Random(42).nextBytes(content);

        try (final FileStorage storage = createStorage()) {
            final FileMetadata fileMetadata = storage.store("large", new ByteArrayInputStream(content));

            try (final InputStream fileStream = storage.get(fileMetadata)) {
                assertThat(fileStream.readAllBytes()).isEqualTo(content);
            }
        }
    }

    @Test
    void storeShouldThrowWhenFileHasInvalidName() throws Exception {
        try (final FileStorage storage = createStorage()) {
            assertThatExceptionOfType(IllegalArgumentException.class)
                    .isThrownBy(() -> storage.store("foo$bar", new ByteArrayInputStream("bar".getBytes())))
                    .withMessage("fileName 'foo$bar' does not match pattern: [a-zA-Z0-9_/\\-.]+");
        }
    }

    @Test
    void getShouldThrowWhenFileDoesNotExist() throws Exception {
        try (final FileStorage storage = createStorage()) {
            assertThatExceptionOfType(NoSuchFileException.class)
                    .isThrownBy(() -> storage.get(FileMetadata.newBuilder()
                            .setLocation("gcs://test/foo/does-not-exist")
                            .build()));
        }
    }

    @Test
    void getShouldThrowWhenLocationHasUnexpectedScheme() throws Exception {
        try (final FileStorage storage = createStorage()) {
            assertThatExceptionOfType(IllegalArgumentException.class)
                    .isThrownBy(() -> storage.get(FileMetadata.newBuilder()
                            .setLocation("s3://test/foo/bar")
                            .build()))
                    .withMessage("s3://test/foo/bar: Unexpected scheme s3, expected gcs");
        }
    }

    @Test
    void deleteShouldReturnFalseWhenFileDoesNotExist() throws Exception {
        try (final FileStorage storage = createStorage()) {
            assertThat(storage.delete(FileMetadata.newBuilder()
                            .setLocation("gcs://test/foo/does-not-exist")
                            .build()))
                    .isFalse();
        }
    }

    @Nested
    class WhenHostIsUnavailable {

        private static GenericContainer<?> ephemeralContainer;
        private static FileStorage storage;
        private static FileMetadata storedFileMetadata;

        @BeforeAll
        static void beforeAll() throws Exception {
            ephemeralContainer = createFakeGcsContainer();
            ephemeralContainer.start();
            createBucket(endpointOf(ephemeralContainer), "test");

            storage = createStorage(Map.ofEntries(
                    Map.entry("dt.file-storage.gcs.endpoint", endpointOf(ephemeralContainer)),
                    Map.entry("dt.file-storage.gcs.credentials-source", "none"),
                    Map.entry("dt.file-storage.gcs.bucket", "test")));

            storedFileMetadata = storage.store("foo", new ByteArrayInputStream("bar".getBytes()));

            ephemeralContainer.stop();
        }

        @AfterAll
        static void afterAll() throws Exception {
            if (storage != null) {
                storage.close();
            }
            if (ephemeralContainer != null) {
                ephemeralContainer.close();
            }
        }

        @Test
        void storeShouldThrowWhenHostIsUnavailable() {
            assertThatExceptionOfType(IOException.class)
                    .isThrownBy(() -> storage.store("foo", new ByteArrayInputStream("bar".getBytes())))
                    .withRootCauseInstanceOf(ConnectException.class);
        }

        @Test
        void getShouldThrowWhenHostIsUnavailable() {
            assertThatExceptionOfType(IOException.class)
                    .isThrownBy(() -> storage.get(storedFileMetadata))
                    .withRootCauseInstanceOf(ConnectException.class);
        }

        @Test
        void deleteShouldThrowWhenHostIsUnavailable() {
            assertThatExceptionOfType(IOException.class)
                    .isThrownBy(() -> storage.delete(storedFileMetadata))
                    .withRootCauseInstanceOf(ConnectException.class);
        }
    }

    private static GenericContainer<?> createFakeGcsContainer() {
        return new GenericContainer<>("fsouza/fake-gcs-server:1.56.1")
                .withCommand("-scheme", "http", "-port", "4443", "-backend", "memory")
                .withExposedPorts(4443)
                .waitingFor(Wait.forHttp("/storage/v1/b").forPort(4443));
    }

    private static String endpointOf(GenericContainer<?> container) {
        return "http://%s:%d".formatted(container.getHost(), container.getMappedPort(4443));
    }

    private static void createBucket(String endpoint, String bucketName) throws IOException {
        final var request = new Request.Builder()
                .url(endpoint + "/storage/v1/b?project=test")
                .post(RequestBody.create("{\"name\":\"%s\"}".formatted(bucketName), MediaType.get("application/json")))
                .build();
        try (final Response response = new OkHttpClient().newCall(request).execute()) {
            assertThat(response.isSuccessful()).isTrue();
        }
    }

    private FileStorage createStorage() {
        return createStorage(Map.ofEntries(
                Map.entry("dt.file-storage.gcs.endpoint", endpointOf(fakeGcsContainer)),
                Map.entry("dt.file-storage.gcs.credentials-source", "none"),
                Map.entry("dt.file-storage.gcs.bucket", "test")));
    }

    private static FileStorage createStorage(Map<String, String> configValues) {
        final Config config =
                new SmallRyeConfigBuilder().withDefaultValues(configValues).build();
        return new GcsFileStorageProvider().create(config, ProxySelector.getDefault());
    }
}
