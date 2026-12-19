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
package org.dependencytrack.architecture;

import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.library.freeze.FreezingArchRule;

import java.util.Set;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.lang.SimpleConditionEvent.violated;
import static com.tngtech.archunit.lang.conditions.ArchConditions.callMethodWhere;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeTestClasses
class TestingArchitectureTest {

    private static final Set<String> NON_ASSERTJ_ASSERTIONS =
            Set.of("org.hamcrest.MatcherAssert", "org.junit.Assert", "org.junit.jupiter.api.Assertions");

    // One violation per class instead of per assertion keeps the store small and stable across edits.
    @ArchTest
    static void testsMustAssertWithAssertJ(JavaClasses classes) {
        FreezingArchRule.freeze(classes().should(assertOnlyWithAssertJ()).because("""
                            AssertJ assertions read the same everywhere, and report the actual value on failure. \
                            See docs/TESTING.md."""))
                .check(classes);
    }

    @ArchTest
    static void testsMustAssertExceptionsWithAssertThatExceptionOfType(JavaClasses classes) {
        noClasses()
                .should(callAssertThatThrownByOrCatchThrowable())
                .because("""
                    assertThatExceptionOfType names the expected exception type first, \
                    where assertThatThrownBy and catchThrowable leave it to an optional isInstanceOf. \
                    See docs/TESTING.md.""")
                .check(classes);
    }

    private static ArchCondition<JavaClass> assertOnlyWithAssertJ() {
        return new ArchCondition<>("assert only with AssertJ") {
            @Override
            public void check(JavaClass testClass, ConditionEvents events) {
                if (testClass.getDirectDependenciesFromSelf().stream()
                        .map(Dependency::getTargetClass)
                        .anyMatch(target -> NON_ASSERTJ_ASSERTIONS.contains(target.getName()))) {
                    events.add(violated(testClass, "%s asserts without AssertJ".formatted(testClass.getName())));
                }
            }
        };
    }

    private static ArchCondition<JavaClass> callAssertThatThrownByOrCatchThrowable() {
        return callMethodWhere(describe(
                        "is AssertJ's assertThatThrownBy or catchThrowable",
                        call -> call.getTargetOwner().getPackageName().startsWith("org.assertj")
                                && (call.getName().equals("assertThatThrownBy")
                                        || call.getName().equals("catchThrowable"))))
                .as("call assertThatThrownBy or catchThrowable");
    }
}
