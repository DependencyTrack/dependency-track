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

import org.dependencytrack.vulndatasource.nvd.VersionIntervals.Bound;
import org.dependencytrack.vulndatasource.nvd.VersionIntervals.Interval;
import org.jspecify.annotations.Nullable;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/// Computes affected version intervals from CNA version statements (CVE JSON 5).
final class CnaVersionInterpreter {

    private record Segment(Interval interval, boolean affected) {}

    private record RawUpper(String value, boolean inclusive) {}

    private static final Pattern VERSION_PATTERN = Pattern.compile("v?\\d[^\\s*]*");
    private static final Pattern DIGITS_PATTERN = Pattern.compile("\\d+");

    private CnaVersionInterpreter() {}

    static List<Interval> affectedIntervals(CnaAffected.Product product) {
        final List<CnaAffected.Version> versions = product.versions();
        if (versions == null || versions.isEmpty()) {
            return "affected".equals(product.defaultStatus()) ? List.of(new Interval(null, null)) : List.of();
        }

        for (final CnaAffected.Version entry : versions) {
            if (!isInterpretable(entry)) {
                return List.of();
            }
        }

        final var segments = new ArrayList<Segment>();
        for (final CnaAffected.Version entry : versions) {
            segments.addAll(toSegments(entry));
        }

        List<Interval> affected =
                "affected".equals(product.defaultStatus()) ? List.of(new Interval(null, null)) : List.of();

        // Subtract before adding so an explicit affected range wins on overlap.
        for (final Segment segment : segments) {
            if (!segment.affected()) {
                affected = VersionIntervals.subtract(affected, segment.interval());
            }
        }
        final var combined = new ArrayList<Interval>(affected);
        for (final Segment segment : segments) {
            if (segment.affected()) {
                combined.add(segment.interval());
            }
        }

        return VersionIntervals.union(combined);
    }

    private static boolean isInterpretable(CnaAffected.Version entry) {
        if ("git".equalsIgnoreCase(entry.versionType()) || !isVersion(entry.version())) {
            return false;
        }

        final RawUpper rawUpper = rawUpperOf(entry);
        if (rawUpper == null) {
            return true;
        }

        if (!isValidUpperBound(rawUpper.value(), rawUpper.inclusive())) {
            return false;
        }

        final List<CnaAffected.Change> changes = entry.changes();
        if (changes == null) {
            return true;
        }
        for (final CnaAffected.Change change : changes) {
            if (!isVersion(change.at())) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidUpperBound(String rawUpper, boolean inclusive) {
        if ("*".equals(rawUpper)) {
            return true;
        }
        if (rawUpper.endsWith(".*")) {
            final String prefix = rawUpper.substring(0, rawUpper.length() - 2);
            return isVersion(prefix) && (!inclusive || hasNumericLastComponent(prefix));
        }
        return isVersion(rawUpper);
    }

    private static @Nullable RawUpper rawUpperOf(CnaAffected.Version entry) {
        if (entry.lessThan() != null) {
            return new RawUpper(entry.lessThan(), false);
        }
        if (entry.lessThanOrEqual() != null) {
            return new RawUpper(entry.lessThanOrEqual(), true);
        }
        return null;
    }

    private static List<Segment> toSegments(CnaAffected.Version entry) {
        final boolean entryAffected = "affected".equals(entry.status());
        final RawUpper rawUpper = rawUpperOf(entry);
        if (rawUpper == null) {
            final var exact = new Bound(entry.version(), true);
            return List.of(new Segment(new Interval(exact, exact), entryAffected));
        }

        final Bound lower = "0".equals(entry.version()) ? null : new Bound(entry.version(), true);
        final Bound upper = upperBoundOf(rawUpper.value(), rawUpper.inclusive());
        final var fullRange = new Interval(lower, upper);

        final List<CnaAffected.Change> changes = entry.changes();
        if (changes == null || changes.isEmpty()) {
            return List.of(new Segment(fullRange, entryAffected));
        }
        return splitAtChanges(fullRange, entryAffected, changes);
    }

    private static List<Segment> splitAtChanges(
            Interval fullRange, boolean initialAffected, List<CnaAffected.Change> changes) {
        final var sortedChanges = new ArrayList<CnaAffected.Change>(changes);
        sortedChanges.sort((a, b) -> VersionIntervals.compareVersions(a.at(), b.at()));

        final var segments = new ArrayList<Segment>(sortedChanges.size() + 1);
        Bound currentLower = fullRange.lower();
        boolean currentAffected = initialAffected;

        for (final CnaAffected.Change change : sortedChanges) {
            final var changeUpper = new Bound(change.at(), false);
            final Interval piece = VersionIntervals.intersect(new Interval(currentLower, changeUpper), fullRange);
            if (!VersionIntervals.isEmpty(piece)) {
                segments.add(new Segment(piece, currentAffected));
            }
            currentLower = new Bound(change.at(), true);
            currentAffected = "affected".equals(change.status());
        }

        final Interval tail = VersionIntervals.intersect(new Interval(currentLower, fullRange.upper()), fullRange);
        if (!VersionIntervals.isEmpty(tail)) {
            segments.add(new Segment(tail, currentAffected));
        }
        return segments;
    }

    private static @Nullable Bound upperBoundOf(String rawUpper, boolean inclusive) {
        if ("*".equals(rawUpper)) {
            return null;
        }
        if (rawUpper.endsWith(".*")) {
            final String prefix = rawUpper.substring(0, rawUpper.length() - 2);
            return new Bound(inclusive ? incrementLastComponent(prefix) : prefix, false);
        }
        return new Bound(rawUpper, inclusive);
    }

    private static boolean hasNumericLastComponent(String prefix) {
        return DIGITS_PATTERN.matcher(lastComponent(prefix)).matches();
    }

    private static String lastComponent(String prefix) {
        final int lastDot = prefix.lastIndexOf('.');
        return lastDot >= 0 ? prefix.substring(lastDot + 1) : prefix;
    }

    private static String incrementLastComponent(String prefix) {
        final int lastDot = prefix.lastIndexOf('.');
        final String head = lastDot >= 0 ? prefix.substring(0, lastDot + 1) : "";
        return head + new BigInteger(lastComponent(prefix)).add(BigInteger.ONE);
    }

    private static boolean isVersion(@Nullable String value) {
        return value != null && VERSION_PATTERN.matcher(value).matches();
    }
}
