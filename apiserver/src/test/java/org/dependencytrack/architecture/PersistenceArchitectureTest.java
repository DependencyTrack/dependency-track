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

import alpine.persistence.AbstractAlpineQueryManager;
import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaAnnotation;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaField;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.domain.JavaParameterizedType;
import com.tngtech.archunit.core.domain.JavaType;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
import org.jdbi.v3.core.mapper.RowMapper;
import org.jdbi.v3.sqlobject.statement.SqlBatch;
import org.jdbi.v3.sqlobject.statement.SqlUpdate;

import javax.jdo.annotations.PersistenceCapable;
import java.util.HashSet;
import java.util.Set;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.dependencytrack.architecture.JavaTypes.isJdoModelClass;
import static org.dependencytrack.architecture.JavaTypes.leafTypes;

@AnalyzeMainClasses
class PersistenceArchitectureTest {

    private static final String JDO_BECAUSE = """
            JDO is being replaced with JDBI and raw SQL. Write new persistence code with JDBI, \
            and port JDO code when you change it. See docs/PERSISTENCE.md.""";

    private static final String DAO_BECAUSE = """
            JDO model classes are being removed. JDBI code that reads into them keeps them alive \
            and ties new code to JDO. Map query results to records instead. See docs/PERSISTENCE.md.""";

    @ArchTest
    static void jdoModelClassesMustNotBeAdded(JavaClasses classes) {
        FreezingArchRule.freeze(noClasses()
                        .should()
                        .beAnnotatedWith(PersistenceCapable.class)
                        .because(JDO_BECAUSE))
                .check(classes);
    }

    // One violation per class instead of per access keeps the store small and stable across edits.
    @ArchTest
    static void jdoUsersMustNotBeAdded(JavaClasses classes) {
        FreezingArchRule.freeze(classes()
                        .that()
                        .areNotAnnotatedWith(PersistenceCapable.class)
                        .should(notUseJdo())
                        .because(JDO_BECAUSE))
                .check(classes);
    }

    @ArchTest
    static void daoQueryMethodsMustNotReturnJdoModelClasses(JavaClasses classes) {
        FreezingArchRule.freeze(methods()
                        .that()
                        .areDeclaredInClassesThat()
                        .haveSimpleNameEndingWith("Dao")
                        .and()
                        .areDeclaredInClassesThat()
                        .resideInAPackage("org.dependencytrack..")
                        .and()
                        .areNotAnnotatedWith(SqlUpdate.class)
                        .and()
                        .areNotAnnotatedWith(SqlBatch.class)
                        .should(notReturnJdoModelClasses())
                        .because(DAO_BECAUSE))
                .check(classes);
    }

    @ArchTest
    static void daosMustNotUseBeanMapperWithJdoClasses(JavaClasses classes) {
        FreezingArchRule.freeze(classes()
                        .that()
                        .haveSimpleNameEndingWith("Dao")
                        .and()
                        .resideInAPackage("org.dependencytrack..")
                        .should(notRegisterBeanMappersForJdoModelClasses())
                        .because(DAO_BECAUSE))
                .check(classes);
    }

    @ArchTest
    static void rowMappersMustNotTargetJdoModelClasses(JavaClasses classes) {
        FreezingArchRule.freeze(classes()
                        .that()
                        .resideInAPackage("org.dependencytrack..")
                        .and()
                        .implement(RowMapper.class)
                        .should(notMapToJdoModelClasses())
                        .because(DAO_BECAUSE))
                .check(classes);
    }

    private static ArchCondition<JavaClass> notUseJdo() {
        return new ArchCondition<>("not use JDO") {
            @Override
            public void check(JavaClass javaClass, ConditionEvents events) {
                if (javaClass.getDirectDependenciesFromSelf().stream().anyMatch(PersistenceArchitectureTest::isJdo)) {
                    events.add(SimpleConditionEvent.violated(javaClass, "%s uses JDO".formatted(javaClass.getName())));
                }
            }
        };
    }

    private static ArchCondition<JavaMethod> notReturnJdoModelClasses() {
        return new ArchCondition<>("not return JDO model classes") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                for (JavaClass leafType : leafTypes(method.getReturnType())) {
                    if (isJdoModelClass(leafType)) {
                        events.add(SimpleConditionEvent.violated(
                                method,
                                "%s returns model class %s".formatted(method.getFullName(), leafType.getName())));
                    } else {
                        checkFieldsForModelClasses(method, leafType, new HashSet<>(), events);
                    }
                }
            }
        };
    }

    private static ArchCondition<JavaClass> notRegisterBeanMappersForJdoModelClasses() {
        return new ArchCondition<>("not register bean mappers for JDO model classes") {
            @Override
            public void check(JavaClass daoClass, ConditionEvents events) {
                for (JavaAnnotation<?> annotation : daoClass.getAnnotations()) {
                    checkBeanMapperAnnotation(daoClass, "<class>", annotation, events);
                }
                daoClass.getMethods().forEach(method -> {
                    for (JavaAnnotation<?> annotation : method.getAnnotations()) {
                        checkBeanMapperAnnotation(daoClass, method.getName(), annotation, events);
                    }
                });
            }
        };
    }

    private static ArchCondition<JavaClass> notMapToJdoModelClasses() {
        return new ArchCondition<>("not map to JDO model classes") {
            @Override
            public void check(JavaClass mapperClass, ConditionEvents events) {
                for (JavaType iface : mapperClass.getInterfaces()) {
                    if (iface instanceof final JavaParameterizedType paramType
                            && paramType.toErasure().isAssignableTo(RowMapper.class)) {
                        for (JavaType arg : paramType.getActualTypeArguments()) {
                            if (arg instanceof final JavaClass targetClass && isJdoModelClass(targetClass)) {
                                events.add(SimpleConditionEvent.violated(
                                        mapperClass,
                                        "%s maps to model class %s"
                                                .formatted(mapperClass.getName(), targetClass.getName())));
                            }
                        }
                    }
                }
            }
        };
    }

    private static boolean isJdo(Dependency dependency) {
        final JavaClass target = dependency.getTargetClass();
        return target.getPackageName().startsWith("javax.jdo")
                || target.getPackageName().startsWith("org.datanucleus")
                || target.isAssignableTo(AbstractAlpineQueryManager.class);
    }

    private static void checkFieldsForModelClasses(
            JavaMethod method, JavaClass javaClass, Set<JavaClass> visited, ConditionEvents events) {
        if (!javaClass.getPackageName().startsWith("org.dependencytrack") || !visited.add(javaClass)) {
            return;
        }

        for (JavaField field : javaClass.getFields()) {
            if (field.getModifiers().contains(JavaModifier.STATIC)) {
                continue;
            }

            for (JavaClass leafType : leafTypes(field.getType())) {
                if (isJdoModelClass(leafType)) {
                    events.add(SimpleConditionEvent.violated(
                            method,
                            "%s returns model class %s via %s"
                                    .formatted(method.getFullName(), leafType.getName(), field.getFullName())));
                } else {
                    checkFieldsForModelClasses(method, leafType, visited, events);
                }
            }
        }
    }

    private static void checkBeanMapperAnnotation(
            JavaClass owner, String location, JavaAnnotation<?> annotation, ConditionEvents events) {
        final String annotationType = annotation.getRawType().getName();
        if ("org.jdbi.v3.sqlobject.config.RegisterBeanMapper".equals(annotationType)) {
            annotation.get("value").ifPresent(value -> {
                if (value instanceof final JavaClass targetClass && isJdoModelClass(targetClass)) {
                    events.add(SimpleConditionEvent.violated(
                            owner,
                            "%s#%s uses @RegisterBeanMapper with model class %s"
                                    .formatted(owner.getName(), location, targetClass.getName())));
                }
            });
        } else if ("org.jdbi.v3.sqlobject.config.RegisterBeanMappers".equals(annotationType)) {
            annotation.get("value").ifPresent(value -> {
                if (value instanceof final JavaAnnotation<?>[] nested) {
                    for (JavaAnnotation<?> inner : nested) {
                        checkBeanMapperAnnotation(owner, location, inner, events);
                    }
                }
            });
        }
    }
}
