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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class CnaVersionInterpreterTest {

    @Test
    void shouldInterpretLinuxKernelProductFromCve202646054() {
        final var product = new CnaAffected.Product(
                "Linux",
                "Linux",
                null,
                "affected",
                List.of(
                        new CnaAffected.Version("4.19", null, null, "affected", null, null),
                        new CnaAffected.Version("0", "4.19", null, "unaffected", "semver", null),
                        new CnaAffected.Version("6.6.144", null, "6.6.*", "unaffected", "semver", null),
                        new CnaAffected.Version("6.12.95", null, "6.12.*", "unaffected", null, null),
                        new CnaAffected.Version("6.18.38", null, "6.18.*", "unaffected", null, null),
                        new CnaAffected.Version("7.0.4", null, "7.0.*", "unaffected", null, null),
                        new CnaAffected.Version("7.1", null, "*", "unaffected", "original_commit_for_fix", null)));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals)
                .containsExactly(
                        range("4.19", "6.6.144"),
                        range("6.7", "6.12.95"),
                        range("6.13", "6.18.38"),
                        range("6.19", "7.0.4"));
    }

    @Test
    void shouldInterpretQtProductFromCve2026103645() {
        final var product = new CnaAffected.Product(
                "Qt",
                "Qt",
                null,
                "unaffected",
                List.of(
                        new CnaAffected.Version("0", "5.0.0", null, "unknown", "python", null),
                        new CnaAffected.Version("5.0.0", "6.8.9", null, "affected", "python", null),
                        new CnaAffected.Version("6.9.0", "6.11.3", null, "affected", "python", null)));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("5.0.0", "6.8.9"), range("6.9.0", "6.11.3"));
    }

    @Test
    void shouldSplitRangeAtChanges() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(new CnaAffected.Version(
                        "1.0", "2.0", null, "affected", null, List.of(new CnaAffected.Change("1.5", "unaffected")))));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("1.0", "1.5"));
    }

    @Test
    void shouldSortChangesBeforeSplittingRange() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(new CnaAffected.Version(
                        "1.0",
                        "2.0",
                        null,
                        "affected",
                        null,
                        List.of(
                                new CnaAffected.Change("1.8", "affected"),
                                new CnaAffected.Change("1.4", "unaffected")))));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("1.0", "1.4"), range("1.8", "2.0"));
    }

    @ParameterizedTest
    @MethodSource("wildcardUpperBoundCases")
    void shouldInterpretWildcardUpperBounds(CnaAffected.Version version, Interval expected) {
        final var product = new CnaAffected.Product(null, null, null, "unaffected", List.of(version));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(expected);
    }

    private static Stream<Arguments> wildcardUpperBoundCases() {
        return Stream.of(
                Arguments.of(
                        new CnaAffected.Version("3.0", "3.19.*", null, "affected", null, null), range("3.0", "3.20")),
                Arguments.of(
                        new CnaAffected.Version("11.0", null, "11.*", "affected", null, null), range("11.0", "12")),
                Arguments.of(
                        new CnaAffected.Version("25.8.15085.0", null, "25.8.15085.*", "affected", null, null),
                        range("25.8.15085.0", "25.8.15086")),
                Arguments.of(
                        new CnaAffected.Version("1.0", "*", null, "affected", null, null),
                        new Interval(new Bound("1.0", true), null)));
    }

    @Test
    void shouldTreatWildcardInLessThanAsWholeBranch() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(
                        new CnaAffected.Version("6.0.0", "6.0.*", null, "affected", null, null),
                        new CnaAffected.Version("5.3.0", "5.3.*", null, "affected", null, null)));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("5.3.0", "5.4"), range("6.0.0", "6.1"));
    }

    @Test
    void shouldEmitExactVersionAndIgnoreItsChanges() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(new CnaAffected.Version(
                        "2.4.1",
                        null,
                        null,
                        "affected",
                        null,
                        List.of(new CnaAffected.Change("2.4.2", "unaffected")))));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(new Interval(new Bound("2.4.1", true), new Bound("2.4.1", true)));
    }

    @Test
    void shouldEmitUnboundedIntervalWhenNoVersionsAndDefaultStatusAffected() {
        final var withNullVersions = new CnaAffected.Product(null, null, null, "affected", null);
        final var withEmptyVersions = new CnaAffected.Product(null, null, null, "affected", List.of());

        assertThat(CnaVersionInterpreter.affectedIntervals(withNullVersions)).containsExactly(new Interval(null, null));
        assertThat(CnaVersionInterpreter.affectedIntervals(withEmptyVersions))
                .containsExactly(new Interval(null, null));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"unaffected", "unknown"})
    void shouldReturnEmptyWhenNoVersionsAndDefaultStatusNotAffected(String defaultStatus) {
        final var product = new CnaAffected.Product(null, null, null, defaultStatus, null);

        assertThat(CnaVersionInterpreter.affectedIntervals(product)).isEmpty();
    }

    @Test
    void shouldPreferAffectedWhenExplicitRangesOverlap() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(
                        new CnaAffected.Version("1.0", "3.0", null, "affected", null, null),
                        new CnaAffected.Version("2.0", "4.0", null, "unaffected", null, null)));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("1.0", "3.0"));
    }

    @ParameterizedTest
    @MethodSource("skippedProductCases")
    void shouldReturnEmptyWhenProductContainsGitOrInvalidBound(List<CnaAffected.Version> versions) {
        final var product = new CnaAffected.Product(null, null, null, "affected", versions);

        assertThat(CnaVersionInterpreter.affectedIntervals(product)).isEmpty();
    }

    private static Stream<Arguments> skippedProductCases() {
        return Stream.of(
                Arguments.of(List.of(
                        new CnaAffected.Version("1.0", "2.0", null, "affected", "semver", null),
                        new CnaAffected.Version("abc123", "def456", null, "affected", "git", null))),
                Arguments.of(List.of(new CnaAffected.Version("1.0", "2.0", null, "affected", "GIT", null))),
                Arguments.of(List.of(new CnaAffected.Version("1.0", "publication", null, "affected", null, null))),
                Arguments.of(List.of(new CnaAffected.Version("6.6.*", null, null, "affected", null, null))),
                Arguments.of(List.of(new CnaAffected.Version("6.0", null, "6.6-rc1.*", "affected", null, null))),
                Arguments.of(List.of(new CnaAffected.Version("6.0", "6.6-rc1.*", null, "affected", null, null))),
                Arguments.of(List.of(new CnaAffected.Version(
                        "1.0",
                        "2.0",
                        null,
                        "affected",
                        null,
                        List.of(new CnaAffected.Change("publication", "unaffected"))))));
    }

    @Test
    void shouldMergeTouchingIntervals() {
        final var product = new CnaAffected.Product(
                null,
                null,
                null,
                "unaffected",
                List.of(
                        new CnaAffected.Version("1", "2", null, "affected", null, null),
                        new CnaAffected.Version("2", "3", null, "affected", null, null)));

        final List<Interval> intervals = CnaVersionInterpreter.affectedIntervals(product);

        assertThat(intervals).containsExactly(range("1", "3"));
    }

    private static Interval range(String lowerInclusive, String upperExclusive) {
        return new Interval(new Bound(lowerInclusive, true), new Bound(upperExclusive, false));
    }
}
