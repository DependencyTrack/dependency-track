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

import com.fasterxml.uuid.Generators;
import com.tngtech.archunit.core.domain.AccessTarget;
import com.tngtech.archunit.core.domain.AccessTarget.ConstructorCallTarget;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import org.dependencytrack.common.HttpClient;
import org.dependencytrack.dex.api.Activity;
import org.dependencytrack.dex.api.Workflow;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.jdbi.JdbiFactory;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.util.Date;
import java.util.UUID;
import java.util.random.RandomGenerator;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.assignableTo;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.equivalentTo;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAnyPackage;
import static com.tngtech.archunit.lang.conditions.ArchConditions.accessTargetWhere;
import static com.tngtech.archunit.lang.conditions.ArchConditions.dependOnClassesThat;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.fields;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeMainClasses
class WorkflowArchitectureTest {

    @ArchTest
    static void workflowsMustNotCallNonDeterministicApis(JavaClasses classes) {
        noClasses()
                .that()
                .implement(Workflow.class)
                .should(callNonDeterministicApis())
                .because("""
                    The engine replays workflows from their event history, and a replay that takes \
                    a different path fails with WorkflowRunDeterminismError. Use WorkflowContext#currentTime \
                    and WorkflowContext#createTimer, or move the call into an activity.""")
                .check(classes);
    }

    @ArchTest
    static void workflowsMustNotPerformIo(JavaClasses classes) {
        noClasses()
                .that()
                .implement(Workflow.class)
                .should(performIoOrLogThroughSlf4j())
                .because("""
                    Workflow code runs again on every replay, so side effects would repeat. \
                    Perform I/O in activities, and log through WorkflowContext#logger, \
                    which suppresses logs during replay.""")
                .check(classes);
    }

    @ArchTest
    static void workflowsMustBeStateless(JavaClasses classes) {
        fields().that()
                .areDeclaredInClassesThat()
                .implement(Workflow.class)
                .should()
                .beStatic()
                .andShould()
                .beFinal()
                .because("""
                    The engine calls Workflow#execute concurrently on one instance, so instance fields \
                    and non-final static fields would be shared between runs. Keep run state in local variables.""")
                .check(classes);
    }

    @ArchTest
    static void activitiesMustBeStateless(JavaClasses classes) {
        fields().that()
                .areDeclaredInClassesThat()
                .implement(Activity.class)
                .should()
                .beFinal()
                .because("""
                    The engine reuses one instance across executions and calls Activity#execute concurrently, \
                    so non-final fields would be shared between executions. Pass collaborators to the constructor, \
                    and keep execution state in local variables.""")
                .check(classes);
    }

    private static ArchCondition<JavaClass> callNonDeterministicApis() {
        return accessTargetWhere(describe("read the clock, generate a random value, or sleep", access -> {
                    final String owner = access.getTargetOwner().getName();
                    final String name = access.getTarget().getName();
                    return (owner.startsWith("java.time.") && name.equals("now"))
                            || (owner.equals(Clock.class.getName()) && name.startsWith("system"))
                            || (owner.equals(Date.class.getName()) && isNoArgConstructor(access.getTarget()))
                            || (owner.equals(System.class.getName()) && name.matches("currentTimeMillis|nanoTime"))
                            || (owner.matches("java\\.lang\\.(Strict)?Math") && name.equals("random"))
                            || (owner.equals(UUID.class.getName()) && name.equals("randomUUID"))
                            || (owner.equals(Thread.class.getName()) && name.equals("sleep"));
                }))
                .or(dependOnClassesThat(assignableTo(RandomGenerator.class).or(equivalentTo(Generators.class))))
                .as("read the clock, generate random values, or sleep");
    }

    private static ArchCondition<JavaClass> performIoOrLogThroughSlf4j() {
        return dependOnClassesThat(resideInAnyPackage(
                                "java.net.http..",
                                "java.nio.file..",
                                "java.sql..",
                                "javax.jdo..",
                                "javax.sql..",
                                "org.jdbi..")
                        .or(equivalentTo(JdbiFactory.class))
                        .or(equivalentTo(QueryManager.class))
                        .or(equivalentTo(HttpClient.class))
                        .or(equivalentTo(LoggerFactory.class)))
                .as("perform I/O or log through SLF4J");
    }

    private static boolean isNoArgConstructor(AccessTarget target) {
        return target instanceof final ConstructorCallTarget constructor
                && constructor.getRawParameterTypes().isEmpty();
    }
}
