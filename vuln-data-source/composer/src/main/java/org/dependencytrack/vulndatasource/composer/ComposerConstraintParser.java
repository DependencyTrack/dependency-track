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

import io.github.nscuro.versatile.Comparator;
import io.github.nscuro.versatile.Vers;
import io.github.nscuro.versatile.VersException;
import io.github.nscuro.versatile.spi.InvalidVersionException;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.github.nscuro.versatile.version.KnownVersioningSchemes.SCHEME_COMPOSER;

/// Translates [Composer version constraints](https://getcomposer.org/doc/articles/versions.md)
/// into `vers` ranges.
///
/// A constraint is a disjunction of conjunctions, e.g. `>=1.0,<1.2 || 2.0.*`.
/// Each conjunction becomes one `vers` range. A conjunction that cannot be expressed
/// as a single interval, e.g. because it excludes a version, is reported as unparseable
/// instead of being widened, because a wider range would flag versions the advisory does not cover.
final class ComposerConstraintParser {

    private static final Pattern OR_SEPARATOR = Pattern.compile("\\s*\\|\\|?\\s*");
    // Taken from Composer's VersionParser, so that conjunctions split the same way as in Composer.
    private static final Pattern AND_SEPARATOR = Pattern.compile("(?<!^|as|[=>< ,]) *(?<!-)[, ](?!-) *(?!,|as|$)");
    private static final Pattern HYPHEN_RANGE = Pattern.compile("^(\\S+)\\s+-\\s+(\\S+)$");
    private static final Pattern OPERATOR = Pattern.compile("^(>=|<=|==|!=|<>|>|<|=)\\s*(.+)$");
    private static final Pattern MATCH_ALL = Pattern.compile("^v?[xX*](\\.[xX*])*$");
    private static final Pattern WILDCARD = Pattern.compile("^v?(\\d+(?:\\.\\d+){0,2})(?:\\.[xX*])+$");
    private static final Pattern NUMERIC = Pattern.compile("^v?(\\d+(?:\\.\\d+)*)(.*)$");
    private static final Pattern VERSION = Pattern.compile("^[0-9A-Za-z][0-9A-Za-z.+_-]*$");

    record Result(List<Vers> ranges, List<String> unparseable) {}

    private record Bound(Comparator comparator, @Nullable String version) {}

    private ComposerConstraintParser() {}

    static Result parse(String constraint) {
        final var ranges = new ArrayList<Vers>();
        final var unparseable = new ArrayList<String>();

        for (final String conjunction : OR_SEPARATOR.split(constraint.trim())) {
            if (conjunction.isBlank()) {
                continue;
            }

            final Vers range = parseConjunction(conjunction.trim());
            if (range == null) {
                unparseable.add(conjunction.trim());
                continue;
            }
            // Vers does not compare equal by value, its string form does.
            if (ranges.stream().map(Vers::toString).noneMatch(range.toString()::equals)) {
                ranges.add(range);
            }
        }

        return new Result(List.copyOf(ranges), List.copyOf(unparseable));
    }

    private static @Nullable Vers parseConjunction(String conjunction) {
        final var bounds = new ArrayList<Bound>();

        try {
            final Matcher hyphenMatcher = HYPHEN_RANGE.matcher(conjunction);
            if (hyphenMatcher.matches()) {
                return addHyphenRange(hyphenMatcher.group(1), hyphenMatcher.group(2), bounds) ? toVers(bounds) : null;
            }

            for (final String atom : AND_SEPARATOR.split(conjunction)) {
                if (!addAtom(atom.trim(), bounds)) {
                    return null;
                }
            }
            return toVers(bounds);
        } catch (NumberFormatException | VersException | InvalidVersionException e) {
            // A numeric segment too large to increment, or a version the scheme does not accept.
            return null;
        }
    }

    private static @Nullable Vers toVers(List<Bound> bounds) {
        Bound exact = null;
        Bound lower = null;
        Bound upper = null;
        boolean matchesAll = false;

        for (final Bound bound : bounds) {
            switch (bound.comparator()) {
                case WILDCARD -> matchesAll = true;
                case EQUAL -> {
                    if (exact != null) {
                        return null;
                    }
                    exact = bound;
                }
                case GREATER_THAN, GREATER_THAN_OR_EQUAL -> lower = tighter(lower, bound);
                case LESS_THAN, LESS_THAN_OR_EQUAL -> upper = tighter(upper, bound);
                default -> {
                    return null;
                }
            }
        }

        final Vers.Builder builder = Vers.builder(SCHEME_COMPOSER);
        if (exact != null) {
            if (lower != null || upper != null) {
                return null;
            }
            builder.withConstraint(exact.comparator(), exact.version());
        } else if (lower != null || upper != null) {
            if (lower != null) {
                builder.withConstraint(lower.comparator(), lower.version());
            }
            if (upper != null) {
                builder.withConstraint(upper.comparator(), upper.version());
            }
        } else if (matchesAll) {
            builder.withConstraint(Comparator.WILDCARD, null);
        } else {
            return null;
        }

        return builder.build().validate();
    }

    /// Advisories regularly repeat a bound, e.g. `<5.74.8,<6.44.3`. Composer evaluates a
    /// conjunction as intersection, so only the tighter bound has an effect.
    private static Bound tighter(@Nullable Bound current, Bound candidate) {
        if (current == null) {
            return candidate;
        }

        final Vers currentRange = Vers.builder(SCHEME_COMPOSER)
                .withConstraint(current.comparator(), current.version())
                .build();
        return currentRange.contains(candidate.version()) ? candidate : current;
    }

    private static boolean addHyphenRange(String from, String to, List<Bound> bounds) {
        final String lowerVersion = normalizeVersion(from);
        final String upperVersion = normalizeVersion(to);
        if (lowerVersion == null || upperVersion == null) {
            return false;
        }

        bounds.add(new Bound(Comparator.GREATER_THAN_OR_EQUAL, withDevStability(lowerVersion)));

        // As in Composer, a partial upper version includes everything it is a prefix of:
        // "1.0 - 2.1" covers all of 2.1.x, whereas "1.0 - 2.1.3" ends at 2.1.3.
        final Matcher numericMatcher = NUMERIC.matcher(upperVersion);
        if (numericMatcher.matches()
                && numericMatcher.group(2).isEmpty()
                && numericMatcher.group(1).split("\\.").length < 3) {
            final String[] segments = numericMatcher.group(1).split("\\.");
            bounds.add(new Bound(Comparator.LESS_THAN, increment(segments, segments.length - 1)));
            return true;
        }

        bounds.add(new Bound(Comparator.LESS_THAN_OR_EQUAL, upperVersion));
        return true;
    }

    private static boolean addAtom(String atom, List<Bound> bounds) {
        if (atom.isEmpty()) {
            return false;
        }
        if (MATCH_ALL.matcher(atom).matches()) {
            bounds.add(new Bound(Comparator.WILDCARD, null));
            return true;
        }

        final Matcher wildcardMatcher = WILDCARD.matcher(atom);
        if (wildcardMatcher.matches()) {
            final String[] segments = wildcardMatcher.group(1).split("\\.");
            bounds.add(new Bound(Comparator.GREATER_THAN_OR_EQUAL, String.join(".", segments) + "-dev"));
            bounds.add(new Bound(Comparator.LESS_THAN, increment(segments, segments.length - 1)));
            return true;
        }

        if (atom.startsWith("^") || atom.startsWith("~")) {
            return addCaretOrTilde(atom, bounds);
        }

        final Matcher operatorMatcher = OPERATOR.matcher(atom);
        final String operator = operatorMatcher.matches() ? operatorMatcher.group(1) : "=";
        final String version = normalizeVersion(operatorMatcher.matches() ? operatorMatcher.group(2) : atom);
        if (version == null) {
            return false;
        }

        final Comparator comparator =
                switch (operator) {
                    case ">=" -> Comparator.GREATER_THAN_OR_EQUAL;
                    case ">" -> Comparator.GREATER_THAN;
                    case "<=" -> Comparator.LESS_THAN_OR_EQUAL;
                    case "<" -> Comparator.LESS_THAN;
                    case "=", "==" -> Comparator.EQUAL;
                    default -> null;
                };
        if (comparator == null) {
            return false;
        }

        bounds.add(new Bound(comparator, version));
        return true;
    }

    private static boolean addCaretOrTilde(String atom, List<Bound> bounds) {
        final String version = normalizeVersion(atom.substring(1));
        if (version == null) {
            return false;
        }

        final Matcher numericMatcher = NUMERIC.matcher(version);
        if (!numericMatcher.matches()) {
            return false;
        }

        final String[] segments = numericMatcher.group(1).split("\\.");
        final int incrementIndex;
        if (atom.startsWith("~")) {
            // ~1.2.3 allows the last given segment to go up, ~1 behaves like ~1.0.
            incrementIndex = Math.max(segments.length - 2, 0);
        } else {
            // ^1.2.3 allows changes that keep the leftmost non-zero segment.
            int firstNonZero = 0;
            while (firstNonZero < segments.length - 1 && isZero(segments[firstNonZero])) {
                firstNonZero++;
            }
            incrementIndex = firstNonZero;
        }

        bounds.add(new Bound(Comparator.GREATER_THAN_OR_EQUAL, withDevStability(version)));
        bounds.add(new Bound(Comparator.LESS_THAN, increment(segments, incrementIndex)));
        return true;
    }

    private static boolean isZero(String segment) {
        return segment.chars().allMatch(c -> c == '0');
    }

    private static String increment(String[] segments, int index) {
        final var result = new StringBuilder();
        for (int i = 0; i < index; i++) {
            result.append(segments[i]).append('.');
        }
        result.append(Long.parseLong(segments[index]) + 1);

        // "-dev" is the lowest stability in Composer. Without it, pre-releases of the
        // next version, e.g. 2.0.0-alpha1 for "<2.0", would fall into the range.
        return result.append("-dev").toString();
    }

    private static String withDevStability(String version) {
        final Matcher numericMatcher = NUMERIC.matcher(version);
        return numericMatcher.matches() && numericMatcher.group(2).isEmpty() ? version + "-dev" : version;
    }

    private static @Nullable String normalizeVersion(String rawVersion) {
        String version = rawVersion.trim();

        // Stability flags like "@RC" only influence which releases Composer may install.
        final int stabilityFlagIndex = version.indexOf('@');
        if (stabilityFlagIndex > 0) {
            version = version.substring(0, stabilityFlagIndex);
        }

        if (version.length() > 1
                && (version.charAt(0) == 'v' || version.charAt(0) == 'V')
                && Character.isDigit(version.charAt(1))) {
            version = version.substring(1);
        }

        return VERSION.matcher(version).matches() ? version : null;
    }
}
