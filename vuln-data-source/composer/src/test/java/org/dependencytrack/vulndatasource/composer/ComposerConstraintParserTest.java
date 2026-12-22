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
package org.dependencytrack.vulndatasource.composer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ComposerConstraintParserTest {

    @ParameterizedTest
    @CsvSource(
            delimiter = ';',
            value = {
                // constraint; versions it covers; versions it doesn't cover
                "<1.35.0; 1.34.9, 0.1; 1.35.0, 2.0",
                ">=4.0.0,<4.4.6; 4.0.0, 4.4.5; 3.9.9, 4.4.6",
                ">=9.4.0 <9.4.14; 9.4.0, 9.4.13; 9.3.9, 9.4.14",
                ">= 8.0.0 <8.8.12; 8.0.0, 8.8.11; 7.9, 8.8.12",
                ">1.0 <=2.0; 1.0.1, 2.0; 1.0, 2.0.1",
                "=2.0.12; 2.0.12; 2.0.11, 2.0.13",
                "==2.0.12; 2.0.12; 2.0.13",
                "8.1.0; 8.1.0, 8.1; 8.1.1",
                "v1.2.3; 1.2.3; 1.2.4",
                "<v1.2.3; 1.2.2; 1.2.3",
                ">=2.0.0@RC <=2.2.17; 2.0.0, 2.2.17; 1.9, 2.2.18",
                "*; 0.0.1, 99.0; ''",
                "8.0.*; 8.0.0, 8.0.99, 8.0.0-alpha1; 7.9.9, 8.1.0, 8.1.0-alpha1",
                "8.x; 8.0.0, 8.99.0; 7.9, 9.0.0, 9.0.0-beta1",
                "2.28.0 - 2.28.1; 2.28.0, 2.28.1; 2.27.9, 2.28.2",
                "1.0 - 2.1; 1.0, 2.1.0, 2.1.9; 0.9, 2.2.0, 2.2.0-RC1",
                "1.0 - 2; 1.0, 2.9.9; 3.0.0",
                "^3; 3.0.0, 3.9.9; 2.9, 4.0.0, 4.0.0-alpha1",
                "^1.2.3; 1.2.3, 1.9.0; 1.2.2, 2.0.0",
                "^0.3.1; 0.3.1, 0.3.9; 0.3.0, 0.4.0",
                "~1.2.3; 1.2.3, 1.2.9; 1.2.2, 1.3.0",
                "~1.2; 1.2.0, 1.9.0; 1.1.9, 2.0.0",
                // Repeated bounds intersect, as they do in Composer.
                "<5.74.8,<6.44.3; 5.74.7; 5.74.8, 6.0.0",
                "<=2.1 <=2.0.5; 2.0.5; 2.0.6, 2.1",
                ">=1.0 >=1.2 <2.0; 1.2, 1.9; 1.1, 2.0",
                ">=2.0.0 >2.3.0; 2.3.1, 9.0; 2.3.0, 2.0.0",
                "^1 <= 1.0.0; 1.0.0; 1.0.1, 0.9",
                "<=2.26.0|2.27.0|2.28.0 - 2.28.1; 2.26.0, 2.27.0, 2.28.1; 2.26.1, 2.27.1, 2.29.0",
                "<7.96.0 || >=9.4.0 <9.4.14 || 8.0.*; 7.95.0, 9.4.13, 8.0.5; 7.96.0, 9.4.14, 8.1.0",
            })
    void shouldCoverSameVersionsAsConstraint(String constraint, String covered, String notCovered) {
        final ComposerConstraintParser.Result result = ComposerConstraintParser.parse(constraint);

        assertThat(result.unparseable()).isEmpty();
        assertThat(covered.split(", "))
                .allSatisfy(version -> assertThat(result.ranges())
                        .as("ranges covering %s", version)
                        .anyMatch(range -> range.contains(version)));
        assertThat(notCovered.split(", "))
                .filteredOn(version -> !version.isEmpty())
                .allSatisfy(version -> assertThat(result.ranges())
                        .as("ranges covering %s", version)
                        .noneMatch(range -> range.contains(version)));
    }

    @Test
    void shouldConvertEachDisjunctToItsOwnRange() {
        final ComposerConstraintParser.Result result = ComposerConstraintParser.parse("<1.0 || >=2.0 <2.1 | <1.0");

        assertThat(result.unparseable()).isEmpty();
        assertThat(result.ranges()).hasSize(2);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Excluding a version would need two intervals.
                "!=1.2.3",
                ">=1.0 !=1.2.3",
                "1.2.3 <2.0",
                ">=",
                "<1.0;rm",
                "^99999999999999999999",
            })
    void shouldReportConjunctionItCanNotExpressAsRange(String constraint) {
        final ComposerConstraintParser.Result result = ComposerConstraintParser.parse(constraint);

        assertThat(result.ranges()).isEmpty();
        assertThat(result.unparseable()).containsExactly(constraint);
    }

    @Test
    void shouldKeepConvertibleDisjunctsWhenOthersAreNot() {
        final ComposerConstraintParser.Result result = ComposerConstraintParser.parse("<1.0 || !=1.5 || >=2.0 <2.1");

        assertThat(result.ranges()).hasSize(2);
        assertThat(result.ranges()).anyMatch(range -> range.contains("2.0.5"));
        assertThat(result.unparseable()).isEqualTo(List.of("!=1.5"));
    }
}
