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
import com.fasterxml.jackson.core.json.JsonReadFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.github.jeremylong.openvulnerability.client.nvd.CpeMatch;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CnaCpeMatchExtractorTest {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .configure(JsonParser.Feature.AUTO_CLOSE_SOURCE, true)
            .configure(JsonReadFeature.ALLOW_TRAILING_COMMA.mappedFeature(), true)
            .registerModule(new JavaTimeModule());

    @Test
    void shouldRewriteCpeVersionForExactVersionInterval() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0001",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "unaffected",
                            "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"],
                            "versions": [
                              {"version": "2.4.1", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        final List<CpeMatch> matches = CnaCpeMatchExtractor.extract(cveRecord.cve());

        assertThat(matches)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example:app:2.4.1:*:*:*:*:*:*:*", "cna-affected", null, null, null, null));
    }

    @Test
    void shouldConvertCpe22ToCpe23() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0002",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "unaffected",
                            "cpes": ["cpe:/a:example:app"],
                            "versions": [
                              {"version": "1.0", "lessThan": "2.0", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        final List<CpeMatch> matches = CnaCpeMatchExtractor.extract(cveRecord.cve());

        assertThat(matches)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "cna-affected", null, "1.0", "2.0", null));
    }

    @Test
    void shouldEmitNotApplicableCpeWhenAllVersionsAreAffected() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0003",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "affected",
                            "cpes": ["cpe:2.3:h:example:device:-:*:*:*:*:*:*:*"]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        final List<CpeMatch> matches = CnaCpeMatchExtractor.extract(cveRecord.cve());

        assertThat(matches)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:h:example:device:-:*:*:*:*:*:*:*", "cna-affected", null, null, null, null));
    }

    @Test
    void shouldSkipNotApplicableCpeWhenRangeIsBounded() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0004",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "unaffected",
                            "cpes": ["cpe:2.3:h:example:device:-:*:*:*:*:*:*:*"],
                            "versions": [
                              {"version": "1.0", "lessThan": "2.0", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        assertThat(CnaCpeMatchExtractor.extract(cveRecord.cve())).isEmpty();
    }

    @Test
    void shouldSkipUnparseableCpeAndKeepValidOnes() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0005",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "unaffected",
                            "cpes": [
                              "not-a-valid-cpe",
                              "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"
                            ],
                            "versions": [
                              {"version": "1.0", "lessThanOrEqual": "1.5", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        final List<CpeMatch> matches = CnaCpeMatchExtractor.extract(cveRecord.cve());

        assertThat(matches)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "cna-affected", null, "1.0", null, "1.5"));
    }

    @Test
    void shouldReturnEmptyWhenSourceIdentifierIsNull() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0006",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "defaultStatus": "affected",
                            "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        assertThat(CnaCpeMatchExtractor.extract(cveRecord.cve())).isEmpty();
    }
}
