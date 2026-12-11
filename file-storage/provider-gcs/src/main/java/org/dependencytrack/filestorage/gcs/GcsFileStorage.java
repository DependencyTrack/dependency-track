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

import com.github.luben.zstd.ZstdInputStream;
import com.github.luben.zstd.ZstdOutputStream;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okio.BufferedSink;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.file.NoSuchFileException;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import static java.util.Objects.requireNonNull;
import static org.dependencytrack.filestorage.api.FileStorage.requireValidFileName;

/// @since 5.3.0
final class GcsFileStorage implements FileStorage {

    private static final Logger LOGGER = LoggerFactory.getLogger(GcsFileStorage.class);
    private static final MediaType ZSTD_MEDIA_TYPE = MediaType.get("application/zstd");

    private final OkHttpClient httpClient;
    private final HttpUrl endpoint;
    private final String bucketName;
    private final int compressionLevel;

    GcsFileStorage(OkHttpClient httpClient, HttpUrl endpoint, String bucketName, int compressionLevel) {
        this.httpClient = httpClient;
        this.endpoint = endpoint;
        this.bucketName = bucketName;
        this.compressionLevel = compressionLevel;
    }

    @Override
    public String name() {
        return GcsFileStorageProvider.NAME;
    }

    @Override
    public void close() {
        LOGGER.debug("Closing HTTP client");
        httpClient.dispatcher().executorService().shutdown();
        httpClient.connectionPool().evictAll();
    }

    private record GcsFileLocation(String bucket, String object) {

        private static GcsFileLocation from(FileMetadata fileMetadata) {
            final URI locationUri = URI.create(fileMetadata.getLocation());
            if (!GcsFileStorageProvider.NAME.equals(locationUri.getScheme())) {
                throw new IllegalArgumentException("%s: Unexpected scheme %s, expected %s"
                        .formatted(locationUri, locationUri.getScheme(), GcsFileStorageProvider.NAME));
            }
            // Bucket names may contain underscores, which URI#getHost rejects as invalid hostnames.
            final String bucket = locationUri.getAuthority();
            if (bucket == null) {
                throw new IllegalArgumentException(
                        "Authority portion of URI %s not set; Unable to determine bucket".formatted(locationUri));
            }
            if (locationUri.getPath() == null || locationUri.getPath().isEmpty()) {
                throw new IllegalArgumentException(
                        "Path portion of URI %s not set; Unable to determine object name".formatted(locationUri));
            }

            // URI#getPath always has a leading slash, which is not part of the object name.
            return new GcsFileLocation(bucket, locationUri.getPath().replaceFirst("^/", ""));
        }

        private URI asURI() {
            return URI.create("%s://%s/%s".formatted(GcsFileStorageProvider.NAME, bucket, object));
        }
    }

    @Override
    public FileMetadata store(String fileName, String mediaType, InputStream contentStream) throws IOException {
        requireValidFileName(fileName);
        requireNonNull(contentStream, "contentStream must not be null");

        final var fileLocation = new GcsFileLocation(bucketName, fileName);

        final MessageDigest messageDigest;
        try {
            messageDigest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }

        final HttpUrl url = endpoint.newBuilder()
                .addPathSegments("upload/storage/v1/b")
                .addPathSegment(fileLocation.bucket())
                .addPathSegment("o")
                .addQueryParameter("uploadType", "media")
                .addQueryParameter("name", fileLocation.object())
                .build();
        final var request = new Request.Builder()
                .url(url)
                .post(new CompressingRequestBody(contentStream, messageDigest, compressionLevel))
                .build();

        try (final Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw unexpectedResponse("store", fileLocation, response);
            }
        }

        return FileMetadata.newBuilder()
                .setProviderName(GcsFileStorageProvider.NAME)
                .setLocation(fileLocation.asURI().toString())
                .setMediaType(mediaType)
                .setSha256Digest(HexFormat.of().formatHex(messageDigest.digest()))
                .build();
    }

    @Override
    public InputStream get(FileMetadata fileMetadata) throws IOException {
        requireNonNull(fileMetadata, "fileMetadata must not be null");

        final var fileLocation = GcsFileLocation.from(fileMetadata);
        final var request = new Request.Builder()
                .url(objectUrl(fileLocation)
                        .newBuilder()
                        .addQueryParameter("alt", "media")
                        .build())
                .get()
                .build();

        final Response response = httpClient.newCall(request).execute();
        try {
            if (response.code() == 404) {
                throw new NoSuchFileException(fileMetadata.getLocation());
            }
            if (!response.isSuccessful()) {
                throw unexpectedResponse("get", fileLocation, response);
            }

            return new ZstdInputStream(response.body().byteStream());
        } catch (IOException | RuntimeException e) {
            response.close();
            throw e;
        }
    }

    @Override
    public boolean delete(FileMetadata fileMetadata) throws IOException {
        requireNonNull(fileMetadata, "fileMetadata must not be null");

        final var fileLocation = GcsFileLocation.from(fileMetadata);
        final var request =
                new Request.Builder().url(objectUrl(fileLocation)).delete().build();

        try (final Response response = httpClient.newCall(request).execute()) {
            if (response.code() == 404) {
                return false;
            }
            if (!response.isSuccessful()) {
                throw unexpectedResponse("delete", fileLocation, response);
            }

            return true;
        }
    }

    private HttpUrl objectUrl(GcsFileLocation fileLocation) {
        return endpoint.newBuilder()
                .addPathSegments("storage/v1/b")
                .addPathSegment(fileLocation.bucket())
                .addPathSegment("o")
                .addPathSegment(fileLocation.object())
                .build();
    }

    private static IOException unexpectedResponse(String operation, GcsFileLocation fileLocation, Response response) {
        return new IOException("Failed to %s file %s: unexpected response code %d"
                .formatted(operation, fileLocation.asURI(), response.code()));
    }

    private static final class CompressingRequestBody extends RequestBody {

        private final InputStream contentStream;
        private final MessageDigest messageDigest;
        private final int compressionLevel;

        private CompressingRequestBody(InputStream contentStream, MessageDigest messageDigest, int compressionLevel) {
            this.contentStream = contentStream;
            this.messageDigest = messageDigest;
            this.compressionLevel = compressionLevel;
        }

        @Override
        public @Nullable MediaType contentType() {
            return ZSTD_MEDIA_TYPE;
        }

        @Override
        public long contentLength() {
            return -1;
        }

        @Override
        public boolean isOneShot() {
            return true;
        }

        @Override
        public void writeTo(BufferedSink sink) throws IOException {
            try (final var zstdOutputStream = new ZstdOutputStream(
                    new DigestOutputStream(new NonClosingOutputStream(sink.outputStream()), messageDigest),
                    compressionLevel)) {
                contentStream.transferTo(zstdOutputStream);
            }
        }
    }

    // OkHttp owns the request sink and closes it itself after writing the body.
    private static final class NonClosingOutputStream extends FilterOutputStream {

        private NonClosingOutputStream(OutputStream delegate) {
            super(delegate);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
        }

        @Override
        public void close() throws IOException {
            flush();
        }
    }
}
