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

import alpine.server.auth.AuthenticationNotRequired;
import alpine.server.auth.PermissionRequired;
import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaAnnotation;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaParameter;
import com.tngtech.archunit.core.domain.properties.HasAnnotations;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import org.dependencytrack.resources.AbstractApiResource;

import jakarta.ws.rs.BeanParam;
import jakarta.ws.rs.CookieParam;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.MatrixParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;

import java.util.Set;
import java.util.function.Consumer;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.lang.SimpleConditionEvent.violated;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static org.dependencytrack.architecture.JavaTypes.isJdoModelClass;
import static org.dependencytrack.architecture.JavaTypes.leafTypes;

@AnalyzeMainClasses
class RestApiArchitectureTest {

    // Methods that intentionally require authentication but not a specific permission.
    private static final Set<String> PERMISSION_ANNOTATION_ALLOWLIST = Set.of(
            "org.dependencytrack.resources.v1.CalculatorResource.getCvssScores(java.lang.String)",
            "org.dependencytrack.resources.v1.CalculatorResource.getOwaspRRScores(java.lang.String)",
            "org.dependencytrack.resources.v1.ConfigPropertyResource.getInternalConfigProperty(java.lang.String,"
                    + " java.lang.String)",
            "org.dependencytrack.resources.v1.CweResource.getCwe(int)",
            "org.dependencytrack.resources.v1.CweResource.getCwes()",
            "org.dependencytrack.resources.v1.EventResource.isTokenBeingProcessed(java.lang.String)",
            "org.dependencytrack.resources.v1.LicenseResource.getLicense(java.lang.String)",
            "org.dependencytrack.resources.v1.LicenseResource.getLicenseListing()",
            "org.dependencytrack.resources.v1.LicenseResource.getLicenses()",
            "org.dependencytrack.resources.v1.RepositoryResource.getRepositoryMetaComponent(java.lang.String)",
            "org.dependencytrack.resources.v1.TeamResource.availableTeams()",
            "org.dependencytrack.resources.v1.TeamResource.getSelf()",
            "org.dependencytrack.resources.v1.UserResource.getSelf()",
            "org.dependencytrack.resources.v1.UserResource.getSelfPermissions()",
            "org.dependencytrack.resources.v1.UserResource.logout(java.lang.String)",
            "org.dependencytrack.resources.v1.UserResource.updateSelf(alpine.model.ManagedUser, java.lang.String)",
            "org.dependencytrack.resources.v2.SystemCapabilitiesResource.getSystemCapabilities()");

    private static final Set<String> NON_BODY_PARAMETER_ANNOTATIONS = Set.of(
            PathParam.class.getName(),
            QueryParam.class.getName(),
            HeaderParam.class.getName(),
            FormParam.class.getName(),
            CookieParam.class.getName(),
            MatrixParam.class.getName(),
            BeanParam.class.getName(),
            Context.class.getName());

    private static final String API_V1_JDO_BECAUSE = """
        Persistence models used as request or response bodies tie the API contract to the database schema. \
        Use dedicated request and response classes.\
        """;

    @ArchTest
    static void resourceMethodsMustDeclarePermissions(JavaClasses classes) {
        methods()
                .that(areResourceMethods())
                .and()
                .areDeclaredInClassesThat()
                .resideInAnyPackage("alpine.server.resources..", "org.dependencytrack.resources..")
                .should(beAnnotatedWithPermissionRequiredOrAuthenticationNotRequired())
                .because("""
                    Without @PermissionRequired, any authenticated caller can invoke the endpoint. \
                    Declaring the permission, or @AuthenticationNotRequired for public endpoints, \
                    makes that choice explicit. Endpoints that intentionally require only \
                    authentication belong in PERMISSION_ANNOTATION_ALLOWLIST.\
                    """)
                .check(classes);
    }

    @ArchTest
    static void resourceClassesMustExtendAbstractApiResource(JavaClasses classes) {
        classes()
                .that(areResourceClasses())
                .and()
                .resideInAPackage("org.dependencytrack.resources..")
                // v1 OpenApiResource extends BaseOpenApiResource from Swagger library.
                .and()
                .doNotHaveSimpleName("OpenApiResource")
                .should()
                .beAssignableTo(AbstractApiResource.class)
                .because("""
                    Resource classes must extend AbstractApiResource to have access \
                    to helper methods for project access control enforcement.\
                    """)
                .check(classes);
    }

    @ArchTest
    static void v1EndpointsMustNotBeAdded(JavaClasses classes) {
        FreezingArchRule.freeze(methods()
                        .that(areResourceMethods())
                        .and()
                        .areDeclaredInClassesThat()
                        .resideInAnyPackage("alpine.server.resources..", "org.dependencytrack.resources.v1..")
                        .should(notAddEndpoints())
                        .because("""
                            API v1 is in maintenance mode. Add new endpoints to API v2, starting with the OpenAPI spec. \
                            Extending or fixing existing v1 endpoints is fine. See api/README.md.\
                            """))
                .check(classes);
    }

    @ArchTest
    static void v1ResourceHandlerMethodsMustNotAcceptJdoModelsAsRequestBody(JavaClasses classes) {
        FreezingArchRule.freeze(methods()
                        .that(areResourceMethods())
                        .and()
                        .areDeclaredInClassesThat()
                        .resideInAPackage("org.dependencytrack.resources.v1..")
                        .should(notAcceptJdoModelClassesAsRequestBody())
                        .because(API_V1_JDO_BECAUSE))
                .check(classes);
    }

    @ArchTest
    static void v1ResourceSwaggerResponseSchemasMustNotReferenceJdoModels(JavaClasses classes) {
        FreezingArchRule.freeze(methods()
                        .that(areResourceMethods())
                        .and()
                        .areDeclaredInClassesThat()
                        .resideInAPackage("org.dependencytrack.resources.v1..")
                        .should(notDeclareJdoModelClassesInSwaggerResponseSchemas())
                        .because(API_V1_JDO_BECAUSE))
                .check(classes);
    }

    // API v2 resources inherit their JAX-RS annotations from interfaces generated from the OpenAPI spec.
    private static DescribedPredicate<JavaMethod> areResourceMethods() {
        return describe(
                "are JAX-RS resource methods",
                method -> method.isMetaAnnotatedWith(HttpMethod.class) || implementsResourceMethod(method));
    }

    private static DescribedPredicate<JavaClass> areResourceClasses() {
        return describe(
                "are annotated with @Path or implement a @Path-annotated interface",
                javaClass -> javaClass.isAnnotatedWith(Path.class)
                        || javaClass.getRawInterfaces().stream().anyMatch(iface -> iface.isAnnotatedWith(Path.class)));
    }

    private static ArchCondition<JavaMethod> beAnnotatedWithPermissionRequiredOrAuthenticationNotRequired() {
        return new ArchCondition<>("be annotated with @PermissionRequired or @AuthenticationNotRequired") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                if (PERMISSION_ANNOTATION_ALLOWLIST.contains(method.getFullName())) {
                    return;
                }

                if (!method.isAnnotatedWith(PermissionRequired.class)
                        && !method.isAnnotatedWith(AuthenticationNotRequired.class)) {
                    events.add(violated(
                            method,
                            "%s is missing @PermissionRequired or @AuthenticationNotRequired"
                                    .formatted(method.getFullName())));
                }
            }
        };
    }

    // Identifies endpoints by HTTP method and URL, so that parameters can still be added and renamed.
    private static ArchCondition<JavaMethod> notAddEndpoints() {
        return new ArchCondition<>("not add endpoints") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                final String path = "/%s/%s"
                        .formatted(pathOf(method.getOwner()), pathOf(method))
                        .replaceAll("\\{\\w+", "{")
                        .replaceAll("/+", "/")
                        .replaceAll("/$", "");
                for (JavaAnnotation<?> annotation : method.getAnnotations()) {
                    if (annotation.getRawType().isAnnotatedWith(HttpMethod.class)) {
                        events.add(violated(
                                method,
                                "%s %s is an API v1 endpoint"
                                        .formatted(annotation.getRawType().getSimpleName(), path)));
                    }
                }
            }
        };
    }

    private static ArchCondition<JavaMethod> notAcceptJdoModelClassesAsRequestBody() {
        return new ArchCondition<>("not accept JDO model classes as request body") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                for (JavaParameter parameter : method.getParameters()) {
                    if (!isRequestBodyParameter(parameter)) {
                        continue;
                    }

                    for (JavaClass leafType : leafTypes(parameter.getType())) {
                        if (isJdoModelClass(leafType)) {
                            events.add(violated(
                                    method,
                                    "%s accepts JDO model class %s as request body"
                                            .formatted(method.getFullName(), leafType.getName())));
                        }
                    }
                }
            }
        };
    }

    private static ArchCondition<JavaMethod> notDeclareJdoModelClassesInSwaggerResponseSchemas() {
        return new ArchCondition<>("not declare JDO model classes in Swagger response schemas") {
            @Override
            public void check(JavaMethod method, ConditionEvents events) {
                for (JavaAnnotation<?> annotation : method.getAnnotations()) {
                    collectSwaggerSchemaImplementations(annotation, method, events);
                }
            }
        };
    }

    private static boolean implementsResourceMethod(JavaMethod method) {
        return method.getOwner().getAllRawInterfaces().stream()
                .flatMap(iface -> iface.getMethods().stream())
                .anyMatch(ifaceMethod -> ifaceMethod.getName().equals(method.getName())
                        && ifaceMethod.getRawParameterTypes().equals(method.getRawParameterTypes())
                        && ifaceMethod.isMetaAnnotatedWith(HttpMethod.class));
    }

    private static String pathOf(HasAnnotations<?> element) {
        return element.isAnnotatedWith(Path.class)
                ? element.getAnnotationOfType(Path.class).value()
                : "";
    }

    private static boolean isRequestBodyParameter(JavaParameter parameter) {
        for (JavaAnnotation<?> annotation : parameter.getAnnotations()) {
            if (NON_BODY_PARAMETER_ANNOTATIONS.contains(annotation.getRawType().getName())) {
                return false;
            }
        }

        return true;
    }

    private static void collectSwaggerSchemaImplementations(
            JavaAnnotation<?> annotation, JavaMethod method, ConditionEvents events) {
        final String annotationType = annotation.getRawType().getName();
        if (annotationType.equals(ApiResponses.class.getName())) {
            forEachNestedAnnotation(
                    annotation, "value", inner -> collectSwaggerSchemaImplementations(inner, method, events));
        } else if (annotationType.equals(ApiResponse.class.getName())) {
            forEachNestedAnnotation(
                    annotation, "content", inner -> collectSwaggerSchemaImplementations(inner, method, events));
        } else if (annotationType.equals(Content.class.getName())) {
            annotation.get("schema").ifPresent(value -> {
                if (value instanceof final JavaAnnotation<?> schema) {
                    checkSwaggerSchemaImplementation(schema, method, events);
                }
            });
            annotation.get("array").ifPresent(value -> {
                if (value instanceof final JavaAnnotation<?> arraySchema) {
                    arraySchema.get("schema").ifPresent(inner -> {
                        if (inner instanceof final JavaAnnotation<?> schema) {
                            checkSwaggerSchemaImplementation(schema, method, events);
                        }
                    });
                }
            });
        }
    }

    private static void checkSwaggerSchemaImplementation(
            JavaAnnotation<?> schema, JavaMethod method, ConditionEvents events) {
        schema.get("implementation").ifPresent(value -> {
            if (value instanceof final JavaClass target
                    && !target.isEquivalentTo(Void.class)
                    && isJdoModelClass(target)) {
                events.add(violated(
                        method,
                        "%s declares JDO model class %s as Swagger response schema"
                                .formatted(method.getFullName(), target.getName())));
            }
        });
    }

    private static void forEachNestedAnnotation(
            JavaAnnotation<?> annotation, String property, Consumer<JavaAnnotation<?>> consumer) {
        annotation.get(property).ifPresent(value -> {
            if (value instanceof final JavaAnnotation<?>[] nested) {
                for (JavaAnnotation<?> inner : nested) {
                    consumer.accept(inner);
                }
            } else if (value instanceof final JavaAnnotation<?> single) {
                consumer.accept(single);
            }
        });
    }
}
