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

class CnaCpeMatchNarrowerTest {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .configure(JsonParser.Feature.AUTO_CLOSE_SOURCE, true)
            .configure(JsonReadFeature.ALLOW_TRAILING_COMMA.mappedFeature(), true)
            .registerModule(new JavaTimeModule());

    @Test
    void shouldNarrowNistRangeUsingDirectCpePairing() throws Exception {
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
                              {"version": "1.0", "lessThan": "2.0", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);
        final var nistMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "cna-affected", null, "1.0", "2.0", null));
    }

    @Test
    void shouldNarrowNistRangeUsingBorrowedVendorPairing() throws Exception {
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
                            "vendor": "Example Corp",
                            "product": "Example App",
                            "defaultStatus": "unaffected",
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
        final var nistMatch =
                new CpeMatch(true, "cpe:2.3:a:example_corp:app:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example_corp:app:*:*:*:*:*:*:*:*", "cna-affected", null, "1.0", "2.0", null));
    }

    @Test
    void shouldKeepNistMatchWhenVendorHasMultipleNistProducts() throws Exception {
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
                            "vendor": "Example",
                            "product": "App One",
                            "defaultStatus": "unaffected",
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
        final var firstMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app_one:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);
        final var secondMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app_two:*:*:*:*:*:*:*:*", "nist-2", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(firstMatch, secondMatch));

        assertThat(narrowed).containsExactly(firstMatch, secondMatch);
    }

    @Test
    void shouldKeepNistMatchWhenVendorHasMultipleUsableCnaProductsWithoutCpes() throws Exception {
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
                            "vendor": "Example",
                            "product": "Edition A",
                            "defaultStatus": "unaffected",
                            "versions": [
                              {"version": "1.0", "lessThan": "2.0", "status": "affected"}
                            ]
                          },
                          {
                            "vendor": "Example",
                            "product": "Edition B",
                            "defaultStatus": "unaffected",
                            "versions": [
                              {"version": "1.0", "lessThan": "2.5", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);
        final var nistMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed).containsExactly(nistMatch);
    }

    @Test
    void shouldKeepNistMatchWhenIntersectionIsEmpty() throws Exception {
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
                            "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"],
                            "versions": [
                              {"version": "5.0", "lessThan": "6.0", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);
        final var nistMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed).containsExactly(nistMatch);
    }

    @Test
    void shouldKeepExactVersionNistMatchAsExactWhenInsideCnaRange() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0006",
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
                              {"version": "2.0", "lessThan": "3.0", "status": "affected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);
        final var nistMatch = new CpeMatch(true, "cpe:2.3:a:example:app:2.5:*:*:*:*:*:*:*", "nist-1");

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed)
                .containsExactly(new CpeMatch(
                        true, "cpe:2.3:a:example:app:2.5:*:*:*:*:*:*:*", "cna-affected", null, null, null, null));
    }

    @Test
    void shouldKeepNotApplicableCpeUnchanged() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0007",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "cna@example.com",
                        "affectedData": [
                          {
                            "vendor": "Example",
                            "product": "Device",
                            "defaultStatus": "unaffected",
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
        final var nistMatch = new CpeMatch(true, "cpe:2.3:h:example:device:-:*:*:*:*:*:*:*", "nist-1");

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed).containsExactly(nistMatch);
    }

    @Test
    void shouldIgnoreAdpAffectedData() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0008",
                    "sourceIdentifier": "cna@example.com",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                        "affectedData": [
                          {
                            "defaultStatus": "unaffected",
                            "cpes": ["cpe:2.3:a:example:app:*:*:*:*:*:*:*:*"],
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
        final var nistMatch =
                new CpeMatch(true, "cpe:2.3:a:example:app:*:*:*:*:*:*:*:*", "nist-1", null, "1.0", "3.0", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed).containsExactly(nistMatch);
    }

    @Test
    void shouldIgnoreGitOnlyCnaProductDuringBorrowedPairing() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0009",
                    "sourceIdentifier": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "affected": [
                      {
                        "source": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                        "affectedData": [
                          {
                            "vendor": "Linux",
                            "product": "Linux",
                            "defaultStatus": "unaffected",
                            "versions": [
                              {"version": "abc123", "lessThan": "def456", "versionType": "git", "status": "affected"}
                            ]
                          },
                          {
                            "vendor": "Linux",
                            "product": "Linux",
                            "defaultStatus": "affected",
                            "versions": [
                              {"version": "0", "lessThan": "4.19", "versionType": "semver", "status": "unaffected"},
                              {"version": "6.6.144", "lessThanOrEqual": "6.6.*", "versionType": "semver", "status": "unaffected"},
                              {"version": "7.0.4", "lessThan": "*", "versionType": "semver", "status": "unaffected"}
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);
        final var nistMatch = new CpeMatch(
                true, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "nist-1", null, "4.19", "7.0.4", null);

        final List<CpeMatch> narrowed = CnaCpeMatchNarrower.narrow(cveRecord.cve(), List.of(nistMatch));

        assertThat(narrowed)
                .containsExactly(
                        new CpeMatch(
                                true,
                                "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                "cna-affected",
                                null,
                                "4.19",
                                "6.6.144",
                                null),
                        new CpeMatch(
                                true,
                                "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                "cna-affected",
                                null,
                                "6.7",
                                "7.0.4",
                                null));
    }
}
