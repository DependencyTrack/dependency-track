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

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
import org.dependencytrack.Application;
import org.dependencytrack.plugin.api.Plugin;
import org.glassfish.hk2.utilities.binding.AbstractBinder;
import org.glassfish.jersey.server.ResourceConfig;

import jakarta.servlet.ServletContextListener;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.base.DescribedPredicate.not;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.assertj.core.api.Assertions.assertThat;

@AnalyzeMainClasses
class LayeringArchitectureTest {

    @ArchTest
    static void shouldImportClassesOfSiblingModules(JavaClasses classes) {
        assertThat(classes.contain(Plugin.class)).as("""
                        Classes of sibling modules must be imported. Maven resolves them as jars \
                        in the verify phase, so DoNotIncludeJars would hide them.""").isTrue();
    }

    @ArchTest
    static void apiV2MustNotDependOnApiV1(JavaClasses classes) {
        noClasses()
                .that()
                .resideInAPackage("org.dependencytrack.resources.v2..")
                .should()
                .dependOnClassesThat()
                .resideInAPackage("org.dependencytrack.resources.v1..")
                .because("""
                        API v1 is legacy and must not shape API v2. Use the request and response \
                        classes generated from the OpenAPI spec instead of v1 classes.""")
                .check(classes);
    }

    @ArchTest
    static void onlyWiringMayDependOnWiring(JavaClasses classes) {
        noClasses()
                .that(areNotWiringClasses())
                .should()
                .dependOnClassesThat(areWiringClasses())
                .because("""
                        Binders, servlet context listeners, and the application entry point depend on \
                        every feature they wire. Depending on them from a feature creates cycles. \
                        Inject the wired service instead.""")
                .check(classes);
    }

    @ArchTest
    static void onlyResourcesMayDependOnResources(JavaClasses classes) {
        FreezingArchRule.freeze(noClasses()
                        .that()
                        .resideOutsideOfPackage("org.dependencytrack.resources..")
                        .and()
                        .areNotAssignableTo(Application.class)
                        .should()
                        .dependOnClassesThat()
                        .resideInAPackage("org.dependencytrack.resources..")
                        .because("""
                    REST resources and their request and response classes are the outermost layer. \
                    Code below them must not depend on them, so that the API contract can change \
                    without touching persistence or business logic."""))
                .check(classes);
    }

    private static DescribedPredicate<JavaClass> areWiringClasses() {
        return describe("are wiring classes", javaClass -> {
            final JavaClass topLevelClass = topLevelClass(javaClass);
            return resideInAPackage("org.dependencytrack..").test(topLevelClass)
                    && (topLevelClass.isEquivalentTo(Application.class)
                            || topLevelClass.isAssignableTo(AbstractBinder.class)
                            || topLevelClass.isAssignableTo(ResourceConfig.class)
                            || topLevelClass.isAssignableTo(ServletContextListener.class));
        });
    }

    private static DescribedPredicate<JavaClass> areNotWiringClasses() {
        return not(areWiringClasses()).as("are not wiring classes");
    }

    private static JavaClass topLevelClass(JavaClass javaClass) {
        JavaClass current = javaClass;
        while (current.getEnclosingClass().isPresent()) {
            current = current.getEnclosingClass().get();
        }
        return current;
    }
}
