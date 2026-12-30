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
package org.dependencytrack.parser.cyclonedx;

import org.dependencytrack.model.Project;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class CycloneDXVexImporterDescribesProjectTest {

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            nullValues = "",
            value = {
                // Project purl matches the declared purl.
                "shop-api|1.4.2||pkg:generic/shop-api@1.4.2|shop-api|1.4.2||pkg:generic/shop-api@1.4.2|true",
                // The declared purl identifies another package.
                "shop-api|1.4.2||pkg:generic/shop-api@1.4.2|shop-api|1.4.2||pkg:maven/com.example/shop-api@1.4.2|false",
                // Purls take precedence over the declared name.
                "Shop API|1.4.2||pkg:generic/shop-api@1.4.2|shop-api|1.4.2||pkg:generic/shop-api@1.4.2|true",
                // The project purl has no version, so the declared name and version decide.
                "shop-api|1.4.2||pkg:generic/shop-api|shop-api|1.4.2||pkg:generic/shop-api@1.4.2|true",
                // Without purls, name and version decide.
                "shop-api|1.4.2|||shop-api|1.4.2|||true",
                "shop-api|1.4.2|||unrelated-product|1.4.2|||false",
                "shop-api|1.4.2|||shop-api|0.9.0|||false",
                "shop-api|1.4.2|||shop-api||||false",
                // A tag in the declared name is compared like a version field.
                "prom/prometheus|v3.8.1|||prom/prometheus:v3.8.1||||true",
                "prom/prometheus|v3.8.1|||prom/prometheus:v3.9.0||||false",
                "prom/prometheus|v3.8.1|||prom/prometheus:v3.8.1|v3.8.1|||true",
                "prom/prometheus|v3.8.1|||prom/prometheus:v3.8.1|v3.9.0|||false",
                // A colon that separates a host from a port is not a tag.
                "localhost|1.0|||localhost:5000/app||||false",
                // A group is only compared when the declared component has one.
                "shop-api|1.4.2|com.acme||shop-api|1.4.2|com.acme||true",
                "shop-api|1.4.2|com.acme||shop-api|1.4.2|com.other||false",
                "shop-api|1.4.2|com.acme||shop-api|1.4.2|||true",
                // Projects without a version are exported with a version of "SNAPSHOT".
                "shop-api||||shop-api|SNAPSHOT|||true",
                "shop-api|1.4.2|||shop-api|SNAPSHOT|||false",
                // A declared component without a name cannot be matched.
                "shop-api|1.4.2||||1.4.2|||false"
            })
    void shouldDetermineWhetherDeclaredRootDescribesProject(
            final String projectName,
            final String projectVersion,
            final String projectGroup,
            final String projectPurl,
            final String declaredName,
            final String declaredVersion,
            final String declaredGroup,
            final String declaredPurl,
            final boolean expected) {
        final var project = new Project();
        project.setName(projectName);
        project.setVersion(projectVersion);
        project.setGroup(projectGroup);
        project.setPurl(projectPurl);

        final var declaredRoot = new org.cyclonedx.model.Component();
        declaredRoot.setName(declaredName);
        declaredRoot.setVersion(declaredVersion);
        declaredRoot.setGroup(declaredGroup);
        declaredRoot.setPurl(declaredPurl);

        assertThat(CycloneDXVexImporter.describesProject(declaredRoot, project)).isEqualTo(expected);
    }
}
