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

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.util.Timestamps;
import io.github.jeremylong.openvulnerability.client.nvd.DefCveItem;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.zip.GZIPInputStream;

import static java.util.Objects.requireNonNull;

/**
 * @since 5.0.0
 */
final class NvdVulnDataSource implements VulnDataSource {

    private record ConsumedFeed(String name, String sha256, long totalCvesConsumed) {}

    private static final Logger LOGGER = LoggerFactory.getLogger(NvdVulnDataSource.class);
    private static final Duration FEED_REQUEST_TIMEOUT = Duration.ofMinutes(10);
    private static final Duration META_REQUEST_TIMEOUT = Duration.ofSeconds(30);

    // NVD claims the modified feed covers the last 8 days.
    // 6 is more conservative in case that ever changes or slips.
    private static final Duration MODIFIED_FEED_COVERAGE = Duration.ofDays(6);

    private final WatermarkManager watermarkManager;
    private final String feedsUrl;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final List<NvdDataFeed> feeds;
    private final boolean skipYearFeeds;
    private @Nullable NvdDataFeed currentFeed;
    private @Nullable String currentFeedSha256;
    private int currentFeedIndex = 0;
    private int currentFeedCvesConsumed = 0;
    private int currentFeedCvesSkipped = 0;
    private @Nullable InputStream currentFileInputStream;
    private @Nullable JsonParser currentJsonParser;
    private boolean hasNextCalled = false;
    private boolean completedSuccessfully = false;
    private @Nullable Bom nextItem;
    private final List<ConsumedFeed> consumedFeeds = new ArrayList<>();
    private long cvesConsumed = 0;
    private long cvesProcessed = 0;
    private @Nullable Instant oldestModifiedFeedCveLastModified;

    NvdVulnDataSource(
            final WatermarkManager watermarkManager,
            final ObjectMapper objectMapper,
            final HttpClient httpClient,
            final String feedsUrl,
            final List<NvdDataFeed> feeds) {
        this.watermarkManager = watermarkManager;
        this.objectMapper = objectMapper;
        this.httpClient = httpClient;
        this.feedsUrl = feedsUrl.replaceAll("/+$", "");
        this.feeds = feeds;
        this.skipYearFeeds = watermarkManager.getWatermark() != null
                && watermarkManager.getWatermark().isAfter(Instant.now().minus(MODIFIED_FEED_COVERAGE));
    }

    @Override
    public boolean hasNext() {
        if (hasNextCalled && nextItem != null) {
            return true;
        }

        hasNextCalled = true;

        // Feeds can yield no items at all, for example when none of its CVEs were modified since the watermark.
        // Keep iterating until an item is found, or no feeds are left.
        while (currentJsonParser != null || currentFeedIndex < feeds.size()) {
            if (currentJsonParser == null && !openNextFeed()) {
                currentFeedIndex++;
                continue;
            }

            final Bom item = readNextItem();
            if (item != null) {
                nextItem = item;
                return true;
            }

            markCurrentFeedConsumed();
            logCurrentFeedSummary();
            closeCurrentFeed();
            currentFeedIndex++;
        }

        completedSuccessfully = true;
        nextItem = null;
        return false;
    }

    @Override
    public Bom next() {
        if (!hasNext()) {
            throw new NoSuchElementException();
        }

        final Bom item = requireNonNull(nextItem);
        nextItem = null;
        hasNextCalled = false;
        return item;
    }

    @Override
    public void markProcessed(final Bom bov) {
        requireNonNull(bov, "bov must not be null");
        if (bov.getVulnerabilitiesCount() != 1) {
            throw new IllegalArgumentException(
                    "BOV must have exactly one vulnerability, but has " + bov.getVulnerabilitiesCount());
        }

        final Vulnerability vuln = bov.getVulnerabilities(0);

        final Instant updatedAt =
                vuln.hasUpdated() ? Instant.ofEpochMilli(Timestamps.toMillis(vuln.getUpdated())) : null;
        watermarkManager.maybeAdvance(updatedAt);

        cvesProcessed++;
    }

    @Override
    public void close() {
        recordDigestsOfProcessedFeeds();

        if (completedSuccessfully && !hasModifiedFeedCoverageGap()) {
            // Feed file contents are not ordered by modification date.
            // Committing the watermark is only safe when *all* feed files
            // have been successfully processed.
            watermarkManager.maybeCommit();
        }

        // Digests are committed regardless of whether all feeds completed successfully.
        // This enables skipping already-processed feeds on retry.
        watermarkManager.commitFeedDigests();

        closeCurrentFeed();
    }

    private boolean openNextFeed() {
        if (currentFeedIndex >= feeds.size()) {
            return false;
        }

        currentFeed = feeds.get(currentFeedIndex);
        currentFeedCvesConsumed = 0;
        currentFeedCvesSkipped = 0;

        if (skipYearFeeds && currentFeed instanceof NvdDataFeed.YearDataFeed) {
            LOGGER.info("Skipping {}: Changes since watermark are covered by modified feed", currentFeed);
            currentFeedIndex++;
            return openNextFeed();
        }

        final NvdDataFeedMetadata feedMetadata = retrieveFeedMetadata(currentFeed);

        if (feedMetadata.sha256() != null) {
            final String committedDigest = watermarkManager.getFeedDigest(currentFeed.name());
            if (feedMetadata.sha256().equals(committedDigest)) {
                LOGGER.info("Skipping {}: Digest unchanged", currentFeed);
                currentFeedIndex++;
                return openNextFeed();
            }
        }

        if (watermarkManager.getWatermark() != null
                && !watermarkManager.getWatermark().isBefore(feedMetadata.lastModifiedAt())) {
            LOGGER.info("Skipping {}: Below watermark", currentFeed);
            currentFeedIndex++;
            return openNextFeed();
        }

        currentFeedSha256 = feedMetadata.sha256();

        final Path feedFilePath = downloadFeedFile(currentFeed);

        try {
            currentFileInputStream = Files.newInputStream(feedFilePath, StandardOpenOption.DELETE_ON_CLOSE);
            final var bufferedInputStream = new BufferedInputStream(currentFileInputStream);
            final var gzipInputStream = new GZIPInputStream(bufferedInputStream);
            currentJsonParser = objectMapper.createParser(gzipInputStream);

            // Position cursor at first token.
            currentJsonParser.nextToken();

            // Move cursor to the vulnerabilities array.
            JsonToken currentToken;
            while (currentJsonParser.nextToken() != JsonToken.END_OBJECT) {
                String fieldName = currentJsonParser.currentName();
                currentToken = currentJsonParser.nextToken();

                if ("vulnerabilities".equals(fieldName)) {
                    if (currentToken == JsonToken.START_ARRAY) {
                        LOGGER.info("Processing feed {}", currentFeed);
                        return true;
                    } else {
                        currentJsonParser.skipChildren();
                    }
                } else {
                    currentJsonParser.skipChildren();
                }
            }
        } catch (IOException e) {
            closeCurrentFeed();
            throw new UncheckedIOException("Failed to open %s".formatted(currentFeed), e);
        }

        LOGGER.warn("Skipping {}: No vulnerabilities array found", currentFeed);
        closeCurrentFeed();
        return false;
    }

    private @Nullable Bom readNextItem() {
        if (currentJsonParser == null) {
            return null;
        }

        final Instant watermark = watermarkManager.getWatermark();

        DefCveItem defCveItem = null;
        List<NvdAffected> affected = null;
        while (defCveItem == null) {
            affected = null;
            try {
                JsonToken token = currentJsonParser.nextToken();
                if (token == JsonToken.END_ARRAY || token == null) {
                    return null; // End of array or end of file
                }

                final JsonNode itemNode = objectMapper.readTree(currentJsonParser);
                if (itemNode == null) {
                    return null;
                }
                defCveItem = objectMapper.treeToValue(itemNode, DefCveItem.class);
                final Instant cveLastModified =
                        defCveItem.getCve().getLastModified().toInstant();

                if (currentFeed instanceof NvdDataFeed.ModifiedDataFeed
                        && (oldestModifiedFeedCveLastModified == null
                                || cveLastModified.isBefore(oldestModifiedFeedCveLastModified))) {
                    oldestModifiedFeedCveLastModified = cveLastModified;
                }

                if (watermark != null && !watermark.isBefore(cveLastModified)) {
                    LOGGER.debug(
                            "Skipping CVE {}: Below watermark",
                            defCveItem.getCve().getId());
                    currentFeedCvesSkipped++;
                    defCveItem = null;
                    continue;
                }

                final boolean hasConfigurations = defCveItem.getCve().getConfigurations() != null
                        && !defCveItem.getCve().getConfigurations().isEmpty();
                if (!hasConfigurations) {
                    final JsonNode affectedNode = itemNode.path("cve").get("affected");
                    if (affectedNode != null && affectedNode.isArray() && !affectedNode.isEmpty()) {
                        affected = objectMapper.convertValue(affectedNode, new TypeReference<List<NvdAffected>>() {});
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to parse CVE", e);
            }
        }

        currentFeedCvesConsumed++;
        cvesConsumed++;
        return ModelConverter.convert(defCveItem, affected);
    }

    private boolean hasModifiedFeedCoverageGap() {
        final Instant watermark = watermarkManager.getWatermark();
        if (!skipYearFeeds
                || watermark == null
                || oldestModifiedFeedCveLastModified == null
                || !oldestModifiedFeedCveLastModified.isAfter(watermark)) {
            return false;
        }

        // NB: Committing would advance the watermark past changes that only
        // the skipped year feeds contain. Leaving it in place lets it age out
        // of the coverage window, forcing a full mirror later.
        LOGGER.warn("""
            Not committing watermark: Year feeds were skipped, but the oldest CVE
            in the modified feed ({}) is newer than the watermark ({})\
            """, oldestModifiedFeedCveLastModified, watermark);
        return true;
    }

    private void logCurrentFeedSummary() {
        if (currentFeed == null) {
            return;
        }

        LOGGER.info(
                "Finished {}: consumed {} CVE(s), skipped {} below watermark",
                currentFeed,
                currentFeedCvesConsumed,
                currentFeedCvesSkipped);
    }

    private void markCurrentFeedConsumed() {
        if (currentFeed != null && currentFeedSha256 != null) {
            consumedFeeds.add(new ConsumedFeed(currentFeed.name(), currentFeedSha256, cvesConsumed));
        }
    }

    private void recordDigestsOfProcessedFeeds() {
        for (final ConsumedFeed feed : consumedFeeds) {
            if (feed.totalCvesConsumed() <= cvesProcessed) {
                watermarkManager.recordFeedDigest(feed.name(), feed.sha256());
            }
        }
    }

    private void closeCurrentFeed() {
        try {
            if (currentJsonParser != null) {
                currentJsonParser.close();
                currentJsonParser = null;
            }
            if (currentFileInputStream != null) {
                currentFileInputStream.close();
                currentFileInputStream = null;
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to close current feed", e);
        }

        currentFeed = null;
        currentFeedSha256 = null;
    }

    private NvdDataFeedMetadata retrieveFeedMetadata(final NvdDataFeed feed) {
        final var feedMetadataUri = URI.create("%s/json/cve/2.0/nvdcve-2.0-%s.meta".formatted(feedsUrl, feed.name()));

        final HttpRequest request = HttpRequest.newBuilder()
                .uri(feedMetadataUri)
                .timeout(META_REQUEST_TIMEOUT)
                .GET()
                .build();

        final HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new IllegalStateException("Failed to retrieve feed metadata from " + feedMetadataUri, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while retrieving feed metadata from " + feedMetadataUri, e);
        }

        if (response.statusCode() != 200) {
            throw new IllegalStateException(
                    "Failed to retrieve metadata for feed %s: GET %s responded with status code %d"
                            .formatted(feed.name(), feedMetadataUri, response.statusCode()));
        }

        return NvdDataFeedMetadata.of(response.body());
    }

    private Path downloadFeedFile(final NvdDataFeed feed) {
        final var feedFileUri = URI.create("%s/json/cve/2.0/nvdcve-2.0-%s.json.gz".formatted(feedsUrl, feed.name()));

        final HttpRequest request = HttpRequest.newBuilder()
                .uri(feedFileUri)
                .timeout(FEED_REQUEST_TIMEOUT)
                .GET()
                .build();

        final Path tempFile;
        try {
            tempFile = Files.createTempFile(null, null);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to create temp file", e);
        }

        LOGGER.info("Downloading feed {} from {}", feed, feedFileUri);
        LOGGER.debug("Download destination: {}", tempFile);
        try {
            final HttpResponse<Path> response = httpClient.send(request, HttpResponse.BodyHandlers.ofFile(tempFile));

            if (response.statusCode() != 200) {
                throw new IllegalStateException("Failed to download feed %s: GET %s responded with status code %d"
                        .formatted(feed.name(), feedFileUri, response.statusCode()));
            }

            return response.body();
        } catch (IOException e) {
            tryDelete(tempFile);
            throw new IllegalStateException("Failed to download feed file from " + feedFileUri, e);
        } catch (InterruptedException e) {
            tryDelete(tempFile);
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while downloading feed file from " + feedFileUri, e);
        } catch (RuntimeException e) {
            tryDelete(tempFile);
            throw e;
        }
    }

    private static void tryDelete(Path filePath) {
        try {
            Files.deleteIfExists(filePath);
        } catch (IOException e) {
            LOGGER.warn("Failed to delete temp file {}", filePath, e);
        }
    }
}
