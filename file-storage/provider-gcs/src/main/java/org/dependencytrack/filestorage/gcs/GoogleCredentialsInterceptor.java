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

import com.google.auth.Credentials;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/// Attaches the request metadata of [Credentials], e.g. an `Authorization` header, to requests.
/// Credentials cache and refresh access tokens themselves.
final class GoogleCredentialsInterceptor implements Interceptor {

    private final Credentials credentials;

    GoogleCredentialsInterceptor(Credentials credentials) {
        this.credentials = credentials;
    }

    @Override
    public Response intercept(Chain chain) throws IOException {
        final Request request = chain.request();
        final Request.Builder requestBuilder = request.newBuilder();
        for (final Map.Entry<String, List<String>> header :
                credentials.getRequestMetadata(request.url().uri()).entrySet()) {
            for (final String value : header.getValue()) {
                requestBuilder.addHeader(header.getKey(), value);
            }
        }

        return chain.proceed(requestBuilder.build());
    }
}
