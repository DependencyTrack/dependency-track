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
package org.dependencytrack.model;

import com.github.packageurl.PackageURL;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;

public class ComponentIdentityTest {

    @SuppressWarnings("unused")
    private static Object[] testEqualsAndHashCodeParams() throws Exception {
        return new Object[] {
            // Equal
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                true
            },
            // Different coordinates
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"),
                        "cpe",
                        "swidTagId",
                        "otherGroup",
                        "otherName",
                        "otherVersion"),
                false
            },
            // Different version
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"),
                        "cpe",
                        "swidTagId",
                        "group",
                        "name",
                        "otherVersion"),
                false
            },
            // Different PURLs
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/otherGroup/otherName@otherVersion"),
                        "cpe",
                        "swidTagId",
                        "group",
                        "name",
                        "version"),
                false
            },
            // Different CPEs
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"),
                        "otherCpe",
                        "swidTagId",
                        "group",
                        "name",
                        "version"),
                false
            },
            // Different SWID Tag ID
            new Object[] {
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"), "cpe", "swidTagId", "group", "name", "version"),
                new ComponentIdentity(
                        new PackageURL("pkg:maven/group/name@version"),
                        "cpe",
                        "otherSwidTagId",
                        "group",
                        "name",
                        "version"),
                false
            }
        };
    }

    @ParameterizedTest
    @CsvSource(
            value = {
                "NULL, NULL, true",
                "NULL, REQUIRED, true",
                "REQUIRED, NULL, true",
                "REQUIRED, REQUIRED, true",
                "NULL, OPTIONAL, false",
                "NULL, EXCLUDED, false",
                "REQUIRED, OPTIONAL, false",
                "REQUIRED, EXCLUDED, false",
                "OPTIONAL, OPTIONAL, true",
                "EXCLUDED, EXCLUDED, true",
                "OPTIONAL, EXCLUDED, false"
            },
            nullValues = "NULL")
    void testScopeIdentity(final Scope leftScope, final Scope rightScope, final boolean expectEqual) {
        final var leftComponent = new Component();
        leftComponent.setName("name");
        leftComponent.setVersion("1.0");
        leftComponent.setPurl("pkg:maven/group/name@1.0");
        leftComponent.setScope(leftScope);

        final var rightComponent = new Component();
        rightComponent.setName("name");
        rightComponent.setVersion("1.0");
        rightComponent.setPurl("pkg:maven/group/name@1.0");
        rightComponent.setScope(rightScope);

        final var cdxComponent = new org.cyclonedx.model.Component();
        cdxComponent.setName("name");
        cdxComponent.setVersion("1.0");
        cdxComponent.setPurl("pkg:maven/group/name@1.0");
        if (rightScope != null) {
            cdxComponent.setScope(org.cyclonedx.model.Component.Scope.valueOf(rightScope.name()));
        }

        final var left = new ComponentIdentity(leftComponent, true);
        final var right = new ComponentIdentity(rightComponent, true);
        final var incoming = new ComponentIdentity(cdxComponent);

        assertThat(incoming).isEqualTo(right).hasSameHashCodeAs(right);
        if (expectEqual) {
            assertThat(left).isEqualTo(right).isEqualTo(incoming).hasSameHashCodeAs(right);
            assertThat(right).isEqualTo(left);
            assertThat(incoming).isEqualTo(left);
        } else {
            assertThat(left).isNotEqualTo(right).isNotEqualTo(incoming);
            assertThat(right).isNotEqualTo(left);
            assertThat(incoming).isNotEqualTo(left);
        }
        assertThat(leftComponent.getScope()).isEqualTo(leftScope);
        assertThat(rightComponent.getScope()).isEqualTo(rightScope);
        assertThat(left.getScope()).isEqualTo(leftScope);
        assertThat(right.getScope()).isEqualTo(rightScope);
        assertThat(incoming.getScope()).isEqualTo(rightScope);
        assertThat(left.toJSON().path("scope").asText(null)).isEqualTo(leftScope == null ? null : leftScope.name());
        assertThat(right.toJSON().path("scope").asText(null)).isEqualTo(rightScope == null ? null : rightScope.name());
        assertThat(incoming.toJSON().path("scope").asText(null))
                .isEqualTo(rightScope == null ? null : rightScope.name());
    }

    @ParameterizedTest
    @MethodSource("testEqualsAndHashCodeParams")
    public void testEqualsAndHashCode(
            final ComponentIdentity left, final ComponentIdentity right, final boolean expectEqual) {
        if (expectEqual) {
            assertThat(left).isEqualTo(right);
            assertThat(right).isEqualTo(left);
            assertThat(left.hashCode()).isEqualTo(right.hashCode());
        } else {
            assertThat(left).isNotEqualTo(right);
            assertThat(right).isNotEqualTo(left);
            assertThat(left.hashCode()).isNotEqualTo(right.hashCode());
        }
    }
}
