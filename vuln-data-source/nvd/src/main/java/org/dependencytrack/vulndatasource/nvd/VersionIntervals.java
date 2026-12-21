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

import java.util.ArrayList;
import java.util.List;

import static java.util.Objects.requireNonNull;

/// Version intervals and set operations on them, ordered with the generic version scheme.
final class VersionIntervals {

    /// Version interval, unbounded where a bound is null.
    record Interval(@Nullable Bound lower, @Nullable Bound upper) {}

    /// Interval bound; an exact version has equal, inclusive lower and upper bounds.
    record Bound(String version, boolean inclusive) {

        Bound {
            requireNonNull(version, "version must not be null");
        }
    }

    private VersionIntervals() {}

    static List<Interval> union(List<Interval> intervals) {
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

    static List<Interval> subtract(List<Interval> intervals, Interval cut) {
        if (intervals.isEmpty() || isEmpty(cut)) {
            return intervals;
        }

        final var result = new ArrayList<Interval>(intervals.size());
        for (final Interval interval : intervals) {
            subtractFrom(interval, cut, result);
        }
        return result;
    }

    static List<Interval> intersect(List<Interval> intervals, Interval with) {
        if (intervals.isEmpty() || isEmpty(with)) {
            return List.of();
        }

        final var intersected = new ArrayList<Interval>(intervals.size());
        for (final Interval interval : intervals) {
            final Interval piece = intersect(interval, with);
            if (!isEmpty(piece)) {
                intersected.add(piece);
            }
        }
        return union(intersected);
    }

    static Interval intersect(Interval a, Interval b) {
        final Bound lower = compareLowerBounds(a.lower(), b.lower()) >= 0 ? a.lower() : b.lower();
        final Bound upper = compareUpperBounds(a.upper(), b.upper()) <= 0 ? a.upper() : b.upper();
        return new Interval(lower, upper);
    }

    static boolean isEmpty(Interval interval) {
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

    static int compareVersions(String a, String b) {
        return VersionFactory.forScheme("generic", a).compareTo(VersionFactory.forScheme("generic", b));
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
}
