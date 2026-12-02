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

import org.cyclonedx.model.vulnerability.Vulnerability.Analysis;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.parser.cyclonedx.util.ModelConverter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class ModelConverterVulnAnalysisStateTest {

    @ParameterizedTest
    @CsvSource({
        "EXPLOITABLE, EXPLOITABLE",
        "FALSE_POSITIVE, FALSE_POSITIVE",
        "IN_TRIAGE, IN_TRIAGE",
        "NOT_AFFECTED, NOT_AFFECTED",
        "RESOLVED, RESOLVED",
        "RESOLVED_WITH_PEDIGREE, RESOLVED"
    })
    void shouldConvertCdxAnalysisStateToDtAnalysisState(
            final Analysis.State cdxState, final AnalysisState expectedState) {
        assertThat(ModelConverter.convertCdxVulnAnalysisStateToDtAnalysisState(cdxState))
                .isEqualTo(expectedState);
    }
}
