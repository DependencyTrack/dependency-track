/*
 * This file is part of Alpine.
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

package alpine.server.auth;

import alpine.common.util.ProxyConfig;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.http.ReadOnlyHTTPRequest;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.HttpHeaders;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.ParseException;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * HTTP transport for OIDC requests.
 * <p>
 * Nimbus' default transport supports HTTP proxies, but not TLS connections to
 * the proxy itself. Apache HttpClient is used for HTTPS proxies while the
 * existing Nimbus transport remains in place for all other requests.
 *
 * @since 5.3.0
 */
final class OidcHttpClient {

    private OidcHttpClient() {
    }

    static HTTPResponse send(final HTTPRequest request, final ProxyConfig proxyConfig) throws IOException {
        if (proxyConfig == null || !proxyConfig.shouldProxy(request.getURL())) {
            return request.send();
        }

        if (!"https".equalsIgnoreCase(proxyConfig.getScheme())) {
            request.setProxy(proxyConfig.getProxy());
            return request.send();
        }

        return send(request, proxyConfig, OidcHttpClient::createHttpClient);
    }

    static HTTPResponse send(
            final HTTPRequest request,
            final ProxyConfig proxyConfig,
            final Function<ProxyConfig, CloseableHttpClient> clientFactory) throws IOException {
        return request.send(readOnlyRequest -> {
            try (final CloseableHttpClient client = clientFactory.apply(proxyConfig)) {
                return client.execute(createRequest(readOnlyRequest), OidcHttpClient::createResponse);
            }
        });
    }

    private static CloseableHttpClient createHttpClient(final ProxyConfig proxyConfig) {
        return HttpClients.custom()
                .setProxy(new HttpHost(proxyConfig.getScheme(), proxyConfig.getHost(), proxyConfig.getPort()))
                .build();
    }

    private static ClassicHttpRequest createRequest(final ReadOnlyHTTPRequest request) {
        final String body = request.getBody();
        final ClassicRequestBuilder requestBuilder = ClassicRequestBuilder.create(request.getMethod().name())
                .setUri(request.getURI());

        request.getHeaderMap().forEach((name, values) -> {
            if (body == null || !HttpHeaders.CONTENT_TYPE.equalsIgnoreCase(name)) {
                values.forEach(value -> requestBuilder.addHeader(name, value));
            }
        });

        if (body != null) {
            final String contentTypeHeader = request.getHeaderMap().entrySet().stream()
                    .filter(entry -> HttpHeaders.CONTENT_TYPE.equalsIgnoreCase(entry.getKey()))
                    .flatMap(entry -> entry.getValue().stream())
                    .findFirst()
                    .orElse(null);
            final ContentType contentType = contentTypeHeader == null
                    ? ContentType.DEFAULT_TEXT
                    : ContentType.parse(contentTypeHeader);
            requestBuilder.setEntity(new StringEntity(body, contentType));
        }

        return requestBuilder.build();
    }

    private static HTTPResponse createResponse(final ClassicHttpResponse apacheResponse) throws IOException {
        final HTTPResponse response = new HTTPResponse(apacheResponse.getCode());
        if (apacheResponse.getReasonPhrase() != null) {
            response.setStatusMessage(apacheResponse.getReasonPhrase());
        }

        final HttpEntity entity = apacheResponse.getEntity();
        if (entity != null) {
            try {
                response.setContent(EntityUtils.toString(entity, StandardCharsets.UTF_8));
            } catch (ParseException e) {
                throw new IOException("Could not decode OIDC response body", e);
            }
        }

        final Map<String, ArrayList<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (final var header : apacheResponse.getHeaders()) {
            headers.computeIfAbsent(header.getName(), ignored -> new ArrayList<>()).add(header.getValue());
        }
        headers.forEach((name, values) -> response.setHeader(name, values.toArray(String[]::new)));

        return response;
    }
}
