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

package alpine.server.auth;

import alpine.common.util.ProxyConfig;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder;
import org.apache.hc.client5.http.ssl.TrustAllStrategy;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

@WireMockTest(httpsEnabled = true)
public class OidcHttpClientTest {

    @Test
    public void sendShouldUseTlsForHttpsProxy(final WireMockRuntimeInfo wireMockRuntimeInfo) throws Exception {
        WireMock.stubFor(WireMock.get(WireMock.anyUrl())
                .willReturn(WireMock.aResponse()
                        .withStatus(200)
                        .withBody("proxied")));

        final var proxyConfig = new ProxyConfig();
        proxyConfig.setScheme("https");
        proxyConfig.setHost("localhost");
        proxyConfig.setPort(wireMockRuntimeInfo.getHttpsPort());

        final var sslSocketFactory = SSLConnectionSocketFactoryBuilder.create()
                .setSslContext(SSLContextBuilder.create()
                        .loadTrustMaterial(TrustAllStrategy.INSTANCE)
                        .build())
                .setHostnameVerifier(NoopHostnameVerifier.INSTANCE)
                .build();

        final var request = new HTTPRequest(
                HTTPRequest.Method.GET,
                URI.create("http://example.invalid/resource").toURL());

        final var response = OidcHttpClient.send(request, proxyConfig, config -> HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setSSLSocketFactory(sslSocketFactory)
                        .build())
                .setProxy(new HttpHost(config.getScheme(), config.getHost(), config.getPort()))
                .build());

        assertThat(response.getStatusCode()).isEqualTo(200);
        assertThat(response.getContent()).isEqualTo("proxied");
        WireMock.verify(1, WireMock.getRequestedFor(WireMock.anyUrl()));
    }

}
