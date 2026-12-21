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

import io.github.jeremylong.openvulnerability.client.nvd.CpeMatch;
import org.dependencytrack.vulndatasource.nvd.CnaVersionInterpreter.Bound;
import org.dependencytrack.vulndatasource.nvd.CnaVersionInterpreter.Interval;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import us.springett.parsers.cpe.Cpe;
import us.springett.parsers.cpe.CpeBuilder;
import us.springett.parsers.cpe.CpeParser;
import us.springett.parsers.cpe.exceptions.CpeParsingException;
import us.springett.parsers.cpe.exceptions.CpeValidationException;

import java.util.ArrayList;
import java.util.List;

import static java.util.Objects.requireNonNull;

/// Builds CPE matches from the CNA's affected data, for CVEs that NIST has not analysed.
final class CnaCpeMatchExtractor {

    private static final Logger LOGGER = LoggerFactory.getLogger(CnaCpeMatchExtractor.class);
    private static final String MATCH_CRITERIA_ID = "cna-affected";

    private CnaCpeMatchExtractor() {}

    static List<CpeMatch> extract(NvdCveItem cve) {
        final String sourceIdentifier = cve.getSourceIdentifier();
        final List<CnaAffected> affectedBlocks = cve.getAffected();
        if (sourceIdentifier == null || affectedBlocks == null || affectedBlocks.isEmpty()) {
            return List.of();
        }

        final var matches = new ArrayList<CpeMatch>();
        for (final CnaAffected block : affectedBlocks) {
            if (!sourceIdentifier.equals(block.source())) {
                continue;
            }
            for (final CnaAffected.Product product : block.affectedData()) {
                extractFromProduct(cve.getId(), product, matches);
            }
        }
        return List.copyOf(matches);
    }

    private static void extractFromProduct(String cveId, CnaAffected.Product product, List<CpeMatch> out) {
        final List<String> cpes = product.cpes();
        if (cpes == null || cpes.isEmpty()) {
            return;
        }

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);
        if (intervals.isEmpty()) {
            return;
        }

        for (final String rawCpe : cpes) {
            final Cpe cpe;
            try {
                cpe = CpeParser.parse(rawCpe);
            } catch (CpeParsingException e) {
                LOGGER.warn("Failed to parse CPE of {}; Skipping", cveId, e);
                continue;
            }
            addMatchesForCpe(cveId, cpe, intervals, out);
        }
    }

    private static void addMatchesForCpe(String cveId, Cpe cpe, List<Interval> intervals, List<CpeMatch> out) {
        final String cpeVersion = cpe.getVersion();
        if ("-".equals(cpeVersion)) {
            if (isSingleUnbounded(intervals)) {
                out.add(new CpeMatch(true, cpe.toCpe23FS(), MATCH_CRITERIA_ID));
            }
            return;
        }
        if (!"*".equals(cpeVersion)) {
            return;
        }

        for (final Interval interval : intervals) {
            final CpeMatch match = toCpeMatch(cveId, cpe, interval);
            if (match != null) {
                out.add(match);
            }
        }
    }

    private static @Nullable CpeMatch toCpeMatch(String cveId, Cpe cpe, Interval interval) {
        if (isExactVersion(interval)) {
            final String criteria =
                    withVersion(cveId, cpe, requireNonNull(interval.lower()).version());
            return criteria != null ? new CpeMatch(true, criteria, MATCH_CRITERIA_ID) : null;
        }

        final Bound lower = interval.lower();
        final Bound upper = interval.upper();
        final String startExcluding = lower != null && !lower.inclusive() ? lower.version() : null;
        final String startIncluding = lower != null && lower.inclusive() ? lower.version() : null;
        final String endExcluding = upper != null && !upper.inclusive() ? upper.version() : null;
        final String endIncluding = upper != null && upper.inclusive() ? upper.version() : null;
        return new CpeMatch(
                true, cpe.toCpe23FS(), MATCH_CRITERIA_ID, startExcluding, startIncluding, endExcluding, endIncluding);
    }

    private static boolean isExactVersion(Interval interval) {
        final Bound lower = interval.lower();
        final Bound upper = interval.upper();
        return lower != null
                && upper != null
                && lower.inclusive()
                && upper.inclusive()
                && lower.version().equals(upper.version());
    }

    private static @Nullable String withVersion(String cveId, Cpe cpe, String version) {
        try {
            return new CpeBuilder()
                    .part(cpe.getPart())
                    .wfVendor(cpe.getWellFormedVendor())
                    .wfProduct(cpe.getWellFormedProduct())
                    .version(version)
                    .wfUpdate(cpe.getWellFormedUpdate())
                    .wfEdition(cpe.getWellFormedEdition())
                    .wfLanguage(cpe.getWellFormedLanguage())
                    .wfSwEdition(cpe.getWellFormedSwEdition())
                    .wfTargetSw(cpe.getWellFormedTargetSw())
                    .wfTargetHw(cpe.getWellFormedTargetHw())
                    .wfOther(cpe.getWellFormedOther())
                    .build()
                    .toCpe23FS();
        } catch (CpeValidationException e) {
            LOGGER.warn("Failed to build CPE with version {} for {}; Skipping", version, cveId, e);
            return null;
        }
    }

    private static boolean isSingleUnbounded(List<Interval> intervals) {
        if (intervals.size() != 1) {
            return false;
        }
        final Interval only = intervals.getFirst();
        return only.lower() == null && only.upper() == null;
    }
}
