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

import com.tngtech.archunit.core.domain.AccessTarget.CodeUnitAccessTarget;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;

import java.util.List;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.lang.conditions.ArchConditions.accessTargetWhere;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeMainClasses
class CodeStyleArchitectureTest {

    @ArchTest
    static void stringsMustBeFormattedWithFormatted(JavaClasses classes) {
        noClasses().should(callStringFormat()).because("""
                    The code base formats strings one way. Use "...".formatted(...) instead. \
                    See docs/CODE_STYLE.md.""").check(classes);
    }

    // String.format(Locale, ...) has no formatted(...) equivalent, so it stays allowed.
    private static ArchCondition<JavaClass> callStringFormat() {
        return accessTargetWhere(describe(
                        "is String#format(String, Object...)",
                        access -> access.getTarget() instanceof final CodeUnitAccessTarget target
                                && target.getOwner().isEquivalentTo(String.class)
                                && target.getName().equals("format")
                                && target.getRawParameterTypes().stream()
                                        .map(JavaClass::getName)
                                        .toList()
                                        .equals(List.of(String.class.getName(), Object[].class.getName()))))
                .as("call or reference String#format(String, Object...)");
    }
}
