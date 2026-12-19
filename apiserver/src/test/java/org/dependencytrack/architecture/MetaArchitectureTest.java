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

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.junit.ArchTest;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.containAnyMembersThat;
import static com.tngtech.archunit.core.domain.properties.CanBeAnnotated.Predicates.annotatedWith;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.members;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noFields;

@AnalyzeTestClasses
class MetaArchitectureTest {

    @ArchTest
    static void architectureTestsMustResideInArchitecturePackage(JavaClasses classes) {
        members()
                .that()
                .areAnnotatedWith(ArchTest.class)
                .should()
                .beDeclaredInClassesThat()
                .resideInAPackage("org.dependencytrack.architecture")
                .because("Architecture tests are kept in one package, so they can be found in one place.")
                .check(classes);
    }

    @ArchTest
    static void architectureTestsMustUseSharedImports(JavaClasses classes) {
        classes()
                .that(containAnyMembersThat(annotatedWith(ArchTest.class)))
                .should()
                .beAnnotatedWith(AnalyzeMainClasses.class)
                .orShould()
                .beAnnotatedWith(AnalyzeTestClasses.class)
                .because("""
                        ArchUnit skips a class without an import annotation, and only logs a warning. \
                        A separate @AnalyzeClasses imports every class a second time. \
                        Narrow rules with .that() instead.""")
                .check(classes);
    }

    @ArchTest
    static void architectureTestsMustBeNamedArchitectureTest(JavaClasses classes) {
        classes()
                .that(containAnyMembersThat(annotatedWith(ArchTest.class)))
                .should()
                .haveSimpleNameEndingWith("ArchitectureTest")
                .because("make test-architecture only runs classes named *ArchitectureTest.")
                .check(classes);
    }

    @ArchTest
    static void architectureTestsMustBeMethods(JavaClasses classes) {
        noFields()
                .should()
                .beAnnotatedWith(ArchTest.class)
                .because("Rules are written as @ArchTest methods, so that all architecture tests look the same.")
                .check(classes);
    }
}
