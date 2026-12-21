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

import io.github.nscuro.versatile.VersionFactory;
import org.jspecify.annotations.Nullable;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static java.util.Objects.requireNonNull;

/// Computes affected version intervals from CNA version statements (CVE JSON 5).
final class CnaVersionInterpreter {

    /// Version interval, unbounded where a bound is null.
    record Interval(@Nullable Bound lower, @Nullable Bound upper) {}

    /// Interval bound; an exact version has equal, inclusive lower and upper bounds.
    record Bound(String version, boolean inclusive) {

        Bound {
            requireNonNull(version, "version must not be null");
        }
    }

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
                affected = subtract(affected, segment.interval());
            }
        }
        final var combined = new ArrayList<Interval>(affected);
        for (final Segment segment : segments) {
            if (segment.affected()) {
                combined.add(segment.interval());
            }
        }

        return union(combined);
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
        sortedChanges.sort((a, b) -> compareVersions(a.at(), b.at()));

        final var segments = new ArrayList<Segment>(sortedChanges.size() + 1);
        Bound currentLower = fullRange.lower();
        boolean currentAffected = initialAffected;

        for (final CnaAffected.Change change : sortedChanges) {
            final var changeUpper = new Bound(change.at(), false);
            final Interval piece = intersect(new Interval(currentLower, changeUpper), fullRange);
            if (!isEmpty(piece)) {
                segments.add(new Segment(piece, currentAffected));
            }
            currentLower = new Bound(change.at(), true);
            currentAffected = "affected".equals(change.status());
        }

        final Interval tail = intersect(new Interval(currentLower, fullRange.upper()), fullRange);
        if (!isEmpty(tail)) {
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

    private static List<Interval> subtract(List<Interval> intervals, Interval cut) {
        if (intervals.isEmpty() || isEmpty(cut)) {
            return intervals;
        }

        final var result = new ArrayList<Interval>(intervals.size());
        for (final Interval interval : intervals) {
            subtractFrom(interval, cut, result);
        }
        return result;
    }

    private static void subtractFrom(Interval interval, Interval cut, List<Interval> out) {
        if (areDisjoint(interval, cut)) {
            out.add(interval);
            return;
        }

        if (cut.lower() != null) {
            final var left = new Interval(
                    interval.lower(),
                    new Bound(cut.lower().version(), !cut.lower().inclusive()));
            if (!isEmpty(left)) {
                out.add(left);
            }
        }

        if (cut.upper() != null) {
            final var right =
                    new Interval(new Bound(cut.upper().version(), !cut.upper().inclusive()), interval.upper());
            if (!isEmpty(right)) {
                out.add(right);
            }
        }
    }

    private static List<Interval> union(List<Interval> intervals) {
        final var nonEmpty = new ArrayList<Interval>(intervals.size());
        for (final Interval interval : intervals) {
            if (!isEmpty(interval)) {
                nonEmpty.add(interval);
            }
        }
        if (nonEmpty.isEmpty()) {
            return List.of();
        }

        nonEmpty.sort((a, b) -> {
            final int cmp = compareLowerBounds(a.lower(), b.lower());
            return cmp != 0 ? cmp : compareUpperBounds(a.upper(), b.upper());
        });

        final var merged = new ArrayList<Interval>(nonEmpty.size());
        Interval current = nonEmpty.getFirst();
        for (int i = 1; i < nonEmpty.size(); i++) {
            final Interval next = nonEmpty.get(i);
            if (canMerge(current, next)) {
                final Bound upper =
                        compareUpperBounds(current.upper(), next.upper()) >= 0 ? current.upper() : next.upper();
                current = new Interval(current.lower(), upper);
            } else {
                merged.add(current);
                current = next;
            }
        }
        merged.add(current);
        return List.copyOf(merged);
    }

    private static Interval intersect(Interval a, Interval b) {
        final Bound lower = compareLowerBounds(a.lower(), b.lower()) >= 0 ? a.lower() : b.lower();
        final Bound upper = compareUpperBounds(a.upper(), b.upper()) <= 0 ? a.upper() : b.upper();
        return new Interval(lower, upper);
    }

    private static boolean areDisjoint(Interval a, Interval b) {
        return isStrictlyBefore(a.upper(), b.lower()) || isStrictlyBefore(b.upper(), a.lower());
    }

    private static boolean isStrictlyBefore(@Nullable Bound upper, @Nullable Bound lower) {
        if (upper == null || lower == null) {
            return false;
        }
        final int cmp = compareVersions(upper.version(), lower.version());
        if (cmp != 0) {
            return cmp < 0;
        }
        return !(upper.inclusive() && lower.inclusive());
    }

    private static boolean canMerge(Interval current, Interval next) {
        if (current.upper() == null || next.lower() == null) {
            return true;
        }
        final int cmp = compareVersions(current.upper().version(), next.lower().version());
        if (cmp != 0) {
            return cmp > 0;
        }
        return current.upper().inclusive() || next.lower().inclusive();
    }

    private static boolean isEmpty(Interval interval) {
        if (interval.lower() == null || interval.upper() == null) {
            return false;
        }
        final int cmp =
                compareVersions(interval.lower().version(), interval.upper().version());
        if (cmp != 0) {
            return cmp > 0;
        }
        return !(interval.lower().inclusive() && interval.upper().inclusive());
    }

    private static int compareLowerBounds(@Nullable Bound a, @Nullable Bound b) {
        if (a == null && b == null) {
            return 0;
        }
        if (a == null) {
            return -1;
        }
        if (b == null) {
            return 1;
        }
        final int cmp = compareVersions(a.version(), b.version());
        if (cmp != 0) {
            return cmp;
        }
        return Boolean.compare(b.inclusive(), a.inclusive());
    }

    private static int compareUpperBounds(@Nullable Bound a, @Nullable Bound b) {
        if (a == null && b == null) {
            return 0;
        }
        if (a == null) {
            return 1;
        }
        if (b == null) {
            return -1;
        }
        final int cmp = compareVersions(a.version(), b.version());
        if (cmp != 0) {
            return cmp;
        }
        return Boolean.compare(a.inclusive(), b.inclusive());
    }

    private static boolean isVersion(@Nullable String value) {
        return value != null && VERSION_PATTERN.matcher(value).matches();
    }

    private static int compareVersions(String a, String b) {
        return VersionFactory.forScheme("generic", a).compareTo(VersionFactory.forScheme("generic", b));
    }
}
