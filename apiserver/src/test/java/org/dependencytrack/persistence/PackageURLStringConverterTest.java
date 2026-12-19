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
package org.dependencytrack.persistence;

import com.github.packageurl.PackageURL;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

public class PackageURLStringConverterTest {

    @Test
    public void testConvertToAttributeStr() throws Exception {
        PackageURLStringConverter converter = new PackageURLStringConverter();
        PackageURL purl = converter.convertToAttribute("pkg:maven/acme/example@1.0.0?type=jar");
        assertThat(purl.toString()).isEqualTo("pkg:maven/acme/example@1.0.0?type=jar");
    }

    @Test
    public void testConvertToDatastoreUrl() throws Exception {
        PackageURLStringConverter converter = new PackageURLStringConverter();
        String purlString = converter.convertToDatastore(new PackageURL("pkg:maven/acme/example@1.0.0?type=jar"));
        assertThat(purlString).isEqualTo("pkg:maven/acme/example@1.0.0?type=jar");
    }
}
