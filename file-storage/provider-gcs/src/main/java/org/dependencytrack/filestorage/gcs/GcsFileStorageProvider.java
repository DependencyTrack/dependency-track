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

import com.github.luben.zstd.Zstd;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.auth.http.HttpTransportFactory;
import com.google.auth.oauth2.GoogleCredentials;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.api.FileStorageProvider;
import org.eclipse.microprofile.config.Config;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URISyntaxException;
import java.net.URL;
import java.time.Duration;
import java.util.List;

/// A [FileStorageProvider] for [Google Cloud Storage](https://cloud.google.com/storage).
///
/// @since 5.3.0
public final class GcsFileStorageProvider implements FileStorageProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(GcsFileStorageProvider.class);
    static final String NAME = "gcs";
    static final String DEFAULT_ENDPOINT = "https://storage.googleapis.com";
    static final String STORAGE_SCOPE = "https://www.googleapis.com/auth/devstorage.read_write";

    enum CredentialsSource {
        ADC,
        NONE
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public FileStorage create(Config config, ProxySelector proxySelector) {
        final HttpUrl endpoint = parseEndpoint(config.getOptionalValue("dt.file-storage.gcs.endpoint", String.class)
                .orElse(DEFAULT_ENDPOINT));
        final var bucketName = config.getValue("dt.file-storage.gcs.bucket", String.class);

        final int compressionLevel = config.getOptionalValue("dt.file-storage.gcs.compression-level", int.class)
                .orElse(5);
        if (compressionLevel < Zstd.minCompressionLevel() || compressionLevel > Zstd.maxCompressionLevel()) {
            throw new IllegalStateException("Invalid compression level: must be between %d and %d, but is %d"
                    .formatted(Zstd.minCompressionLevel(), Zstd.maxCompressionLevel(), compressionLevel));
        }

        final GoogleCredentials credentials = resolveCredentials(config, createHttpTransportFactory(proxySelector));

        final var httpClientBuilder = new OkHttpClient.Builder().proxySelector(proxySelector);
        config.getOptionalValue("dt.file-storage.gcs.connect-timeout-ms", long.class)
                .map(Duration::ofMillis)
                .ifPresent(httpClientBuilder::connectTimeout);
        config.getOptionalValue("dt.file-storage.gcs.read-timeout-ms", long.class)
                .map(Duration::ofMillis)
                .ifPresent(httpClientBuilder::readTimeout);
        config.getOptionalValue("dt.file-storage.gcs.write-timeout-ms", long.class)
                .map(Duration::ofMillis)
                .ifPresent(httpClientBuilder::writeTimeout);
        if (credentials != null) {
            httpClientBuilder.addInterceptor(new GoogleCredentialsInterceptor(credentials));
        }
        final OkHttpClient httpClient = httpClientBuilder.build();

        final var storage = new GcsFileStorage(httpClient, endpoint, bucketName, compressionLevel);
        try {
            LOGGER.debug("Verifying existence of bucket {}", bucketName);
            requireBucketExists(httpClient, endpoint, bucketName);
        } catch (RuntimeException e) {
            storage.close();
            throw e;
        }

        return storage;
    }

    static @Nullable GoogleCredentials resolveCredentials(Config config, HttpTransportFactory httpTransportFactory) {
        final CredentialsSource credentialsSource = config.getOptionalValue(
                        "dt.file-storage.gcs.credentials-source", CredentialsSource.class)
                .orElse(CredentialsSource.ADC);

        return switch (credentialsSource) {
            case NONE -> null;
            case ADC -> {
                try {
                    yield GoogleCredentials.getApplicationDefault(httpTransportFactory)
                            .createScoped(List.of(STORAGE_SCOPE));
                } catch (IOException e) {
                    throw new IllegalStateException("Failed to resolve Google Application Default Credentials", e);
                }
            }
        };
    }

    private static HttpUrl parseEndpoint(String endpoint) {
        final HttpUrl url = HttpUrl.parse(endpoint);
        if (url == null) {
            throw new IllegalStateException("Invalid endpoint: %s".formatted(endpoint));
        }

        return url;
    }

    private static HttpTransportFactory createHttpTransportFactory(ProxySelector proxySelector) {
        final NetHttpTransport httpTransport = new NetHttpTransport.Builder()
                .setConnectionFactory(url -> (HttpURLConnection) url.openConnection(selectProxy(proxySelector, url)))
                .build();
        return () -> httpTransport;
    }

    private static Proxy selectProxy(ProxySelector proxySelector, URL url) throws IOException {
        final List<Proxy> proxies;
        try {
            proxies = proxySelector.select(url.toURI());
        } catch (URISyntaxException e) {
            throw new IOException(e);
        }

        return proxies == null || proxies.isEmpty() ? Proxy.NO_PROXY : proxies.getFirst();
    }

    // Listing objects instead of fetching bucket metadata only requires object-level permissions.
    private static void requireBucketExists(OkHttpClient httpClient, HttpUrl endpoint, String bucketName) {
        final HttpUrl url = endpoint.newBuilder()
                .addPathSegments("storage/v1/b")
                .addPathSegment(bucketName)
                .addPathSegment("o")
                .addQueryParameter("maxResults", "1")
                .build();

        final int responseCode;
        try (final Response response =
                httpClient.newCall(new Request.Builder().url(url).get().build()).execute()) {
            responseCode = response.code();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to determine if bucket %s exists".formatted(bucketName), e);
        }

        if (responseCode == 404) {
            throw new IllegalStateException("Bucket %s does not exist".formatted(bucketName));
        }
        if (responseCode < 200 || responseCode > 299) {
            throw new IllegalStateException("Failed to determine if bucket %s exists: unexpected response code %d"
                    .formatted(bucketName, responseCode));
        }
    }
}
