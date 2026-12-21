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
import org.junit.jupiter.api.Test;

import java.time.ZonedDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class NvdCveRecordTest {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .configure(JsonParser.Feature.AUTO_CLOSE_SOURCE, true)
            .configure(JsonReadFeature.ALLOW_TRAILING_COMMA.mappedFeature(), true)
            .registerModule(new JavaTimeModule());

    @Test
    void shouldDeserializeAffectedAndInheritedFields() throws Exception {
        final String json = /* language=JSON */ """
                {
                  "unknownWrapperField": "ignored",
                  "cve": {
                    "unknownCveField": "ignored",
                    "id": "CVE-2026-46054",
                    "sourceIdentifier": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                    "published": "2026-01-10T10:15:30.000",
                    "lastModified": "2026-01-12T14:20:45.123",
                    "descriptions": [
                      {
                        "lang": "en",
                        "value": "Test vulnerability"
                      }
                    ],
                    "references": [
                      {
                        "url": "https://example.com/advisory"
                      }
                    ],
                    "configurations": [
                      {
                        "nodes": [
                          {
                            "operator": "OR",
                            "cpeMatch": [
                              {
                                "vulnerable": true,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                "matchCriteriaId": "11111111-1111-1111-1111-111111111111"
                              }
                            ]
                          }
                        ]
                      }
                    ],
                    "affected": [
                      {
                        "source": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                        "unknownAffectedField": true,
                        "affectedData": [
                          {
                            "vendor": "Linux",
                            "product": "Linux",
                            "defaultStatus": "affected",
                            "cpes": [
                              "cpe:2.3:a:qt:qtbase:*:*:*:*:*:*:*:*"
                            ],
                            "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
                            "programFiles": [
                              "net/core/dev.c"
                            ],
                            "platforms": [
                              "Linux"
                            ],
                            "collectionURL": "https://example.com",
                            "packageName": "linux",
                            "versions": [
                              {
                                "version": "0",
                                "lessThan": "4.19",
                                "versionType": "semver",
                                "status": "unaffected",
                                "unknownVersionField": 1
                              },
                              {
                                "version": "6.6.144",
                                "lessThanOrEqual": "6.6.*",
                                "versionType": "semver",
                                "status": "unaffected"
                              },
                              {
                                "version": "1.0",
                                "lessThan": "2.0",
                                "status": "affected",
                                "changes": [
                                  {
                                    "at": "1.5",
                                    "status": "unaffected",
                                    "unknownChangeField": "ignored"
                                  }
                                ]
                              }
                            ]
                          }
                        ]
                      }
                    ]
                  }
                }
                """;

        final NvdCveRecord cveRecord = objectMapper.readValue(json, NvdCveRecord.class);
        final NvdCveItem cve = cveRecord.cve();

        assertThat(cve.getId()).isEqualTo("CVE-2026-46054");
        assertThat(cve.getSourceIdentifier()).isEqualTo("416baaa9-dc9f-4396-8d5f-8c081fb06d67");
        assertThat(cve.getPublished()).isEqualTo(ZonedDateTime.parse("2026-01-10T10:15:30Z"));
        assertThat(cve.getLastModified()).isEqualTo(ZonedDateTime.parse("2026-01-12T14:20:45.123Z"));
        assertThat(cve.getConfigurations()).hasSize(1);

        assertThat(cve.getAffected()).hasSize(1);
        final CnaAffected cnaAffected = cve.getAffected().getFirst();
        assertThat(cnaAffected.source()).isEqualTo("416baaa9-dc9f-4396-8d5f-8c081fb06d67");
        assertThat(cnaAffected.affectedData()).hasSize(1);

        final CnaAffected.Product product = cnaAffected.affectedData().getFirst();
        assertThat(product.vendor()).isEqualTo("Linux");
        assertThat(product.product()).isEqualTo("Linux");
        assertThat(product.cpes()).containsExactly("cpe:2.3:a:qt:qtbase:*:*:*:*:*:*:*:*");
        assertThat(product.defaultStatus()).isEqualTo("affected");
        assertThat(product.versions())
                .containsExactly(
                        new CnaAffected.Version("0", "4.19", null, "unaffected", "semver", null),
                        new CnaAffected.Version("6.6.144", null, "6.6.*", "unaffected", "semver", null),
                        new CnaAffected.Version(
                                "1.0",
                                "2.0",
                                null,
                                "affected",
                                null,
                                List.of(new CnaAffected.Change("1.5", "unaffected"))));
    }

    @Test
    void shouldLeaveAffectedNullWhenAbsent() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0001",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [
                      {
                        "lang": "en",
                        "value": "No affected block"
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        assertThat(cveRecord.cve().getAffected()).isNull();
    }

    @Test
    void shouldAllowAffectedDataWithoutOptionalFields() throws Exception {
        final NvdCveRecord cveRecord = objectMapper.readValue(/* language=JSON */ """
                {
                  "cve": {
                    "id": "CVE-2026-0002",
                    "lastModified": "2026-01-01T00:00:00.000",
                    "descriptions": [
                      {
                        "lang": "en",
                        "value": "Minimal affectedData"
                      }
                    ],
                    "affected": [
                      {
                        "source": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
                        "affectedData": [
                          {}
                        ]
                      }
                    ]
                  }
                }
                """, NvdCveRecord.class);

        assertThat(cveRecord.cve().getAffected()).hasSize(1);
        final CnaAffected.Product emptyProduct =
                cveRecord.cve().getAffected().getFirst().affectedData().getFirst();
        assertThat(emptyProduct).isEqualTo(new CnaAffected.Product(null, null, null, null, null));
    }
}
