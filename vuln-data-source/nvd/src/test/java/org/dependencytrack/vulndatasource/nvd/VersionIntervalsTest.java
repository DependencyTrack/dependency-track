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

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class VersionIntervalsTest {

    @Test
    void shouldIntersectOverlappingIntervals() {
        final List<Interval> result = VersionIntervals.intersect(List.of(range("1", "3")), range("2", "4"));

        assertThat(result).containsExactly(range("2", "3"));
    }

    @Test
    void shouldIntersectContainedInterval() {
        final List<Interval> result = VersionIntervals.intersect(List.of(range("1", "5")), range("2", "3"));

        assertThat(result).containsExactly(range("2", "3"));
    }

    @Test
    void shouldReturnEmptyWhenIntersectingDisjointIntervals() {
        final List<Interval> result = VersionIntervals.intersect(List.of(range("1", "2")), range("3", "4"));

        assertThat(result).isEmpty();
    }

    @Test
    void shouldReturnMergedInputWhenIntersectingWithUnboundedInterval() {
        final List<Interval> result =
                VersionIntervals.intersect(List.of(range("1", "2"), range("2", "3")), new Interval(null, null));

        assertThat(result).containsExactly(range("1", "3"));
    }

    @Test
    void shouldIntersectExactVersionIntervals() {
        final var inside = new Interval(new Bound("2", true), new Bound("2", true));
        final var atExclusiveUpper = new Interval(new Bound("3", true), new Bound("3", true));

        assertThat(VersionIntervals.intersect(List.of(inside), range("1", "3"))).containsExactly(inside);
        assertThat(VersionIntervals.intersect(List.of(atExclusiveUpper), range("1", "3")))
                .isEmpty();
    }

    @Test
    void shouldRespectBoundInclusivityWhenIntervalsTouch() {
        final var closedUpper = new Interval(new Bound("1", true), new Bound("2", true));

        assertThat(VersionIntervals.intersect(List.of(range("1", "2")), range("2", "3")))
                .isEmpty();
        assertThat(VersionIntervals.intersect(List.of(closedUpper), range("2", "3")))
                .containsExactly(new Interval(new Bound("2", true), new Bound("2", true)));
    }

    @Test
    void shouldIntersectMultipleKernelIntervalsWithNistRange() {
        final List<Interval> kernelIntervals = List.of(
                range("4.19", "6.6.144"), range("6.7", "6.12.95"), range("6.13", "6.18.38"), range("6.19", "7.0.4"));

        final List<Interval> result = VersionIntervals.intersect(kernelIntervals, range("4.19", "7.0.4"));

        assertThat(result).containsExactlyElementsOf(kernelIntervals);
    }

    private static Interval range(String lowerInclusive, String upperExclusive) {
        return new Interval(new Bound(lowerInclusive, true), new Bound(upperExclusive, false));
    }
}
