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

import alpine.resources.AlpineRequest;
import com.tngtech.archunit.core.domain.AccessTarget.CodeUnitAccessTarget;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaConstructor;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
import org.dependencytrack.auth.ProjectAccess;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.jdbi.JdbiFactory;

import java.util.Set;

import static com.tngtech.archunit.base.DescribedPredicate.describe;
import static com.tngtech.archunit.lang.conditions.ArchConditions.accessTargetWhere;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeMainClasses
class PortfolioAccessControlArchitectureTest {

    private static final Set<String> JDBI_HANDLE_METHODS =
            Set.of("inJdbiTransaction", "openJdbiHandle", "useJdbiHandle", "useJdbiTransaction", "withJdbiHandle");

    // Methods that look up projects the principal may not access, then check access themselves.
    private static final Set<String> UNRESTRICTED_ACCESS_ALLOWLIST = Set.of(
            "org.dependencytrack.resources.v1.BomResource.uploadBom(java.lang.String, boolean, java.lang.String, java.lang.String, java.lang.String, java.lang.String, java.lang.String, java.lang.String, java.lang.String, boolean, java.lang.Boolean, java.util.List)",
            "org.dependencytrack.resources.v1.BomResource.uploadBom(org.dependencytrack.resources.v1.vo.BomSubmitRequest)",
            "org.dependencytrack.resources.v1.ProjectResource.cloneProject(org.dependencytrack.resources.v1.vo.CloneProjectRequest)",
            "org.dependencytrack.resources.v1.ProjectResource.createProject(org.dependencytrack.model.Project)",
            "org.dependencytrack.resources.v1.ProjectResource.getLatestProjectByName(java.lang.String)",
            "org.dependencytrack.resources.v1.ProjectResource.getProject(java.lang.String, java.lang.String)",
            "org.dependencytrack.resources.v1.ProjectResource.patchProject(java.lang.String, org.dependencytrack.resources.v1.vo.PatchProjectRequest)",
            "org.dependencytrack.resources.v1.ProjectResource.updateProject(org.dependencytrack.model.Project)",
            "org.dependencytrack.resources.v1.VexResource.uploadVex(java.lang.String, java.lang.String, java.lang.String, java.util.List)",
            "org.dependencytrack.resources.v1.VexResource.uploadVex(org.dependencytrack.resources.v1.vo.VexSubmitRequest)");

    @ArchTest
    static void resourcesMustScopePersistenceToRequest(JavaClasses classes) {
        FreezingArchRule.freeze(noClasses()
                        .that()
                        .resideInAPackage("org.dependencytrack.resources..")
                        .should(openPersistenceWithoutRequest())
                        .because("""
                    Without an AlpineRequest, ${apiProjectAclCondition} resolves to TRUE, \
                    which silently disables portfolio access control. Pass getAlpineRequest() to JdbiFactory, \
                    or, in existing JDO code, create the QueryManager with it. \
                    See docs/PORTFOLIO_ACCESS_CONTROL.md."""))
                .check(classes);
    }

    @ArchTest
    static void projectAccessBypassMustBeAllowlisted(JavaClasses classes) {
        noClasses().should(bypassAccessControlOutsideOfAllowlist()).because("""
                    ProjectAccess.unrestricted disables portfolio access control for the current thread. \
                    Each use must check access explicitly afterwards, and is reviewed by adding it \
                    to UNRESTRICTED_ACCESS_ALLOWLIST. See docs/PORTFOLIO_ACCESS_CONTROL.md.""").check(classes);
    }

    private static ArchCondition<JavaClass> openPersistenceWithoutRequest() {
        return accessTargetWhere(describe("is a JDBI handle or QueryManager without an AlpineRequest", access -> {
                    if (!(access.getTarget() instanceof final CodeUnitAccessTarget target)) {
                        return false;
                    }

                    final boolean isJdbiHandleMethod = target.getOwner().isEquivalentTo(JdbiFactory.class)
                            && JDBI_HANDLE_METHODS.contains(target.getName());
                    final boolean isQueryManagerConstructor = target.getOwner().isEquivalentTo(QueryManager.class)
                            && target.getName().equals(JavaConstructor.CONSTRUCTOR_NAME);
                    if (!isJdbiHandleMethod && !isQueryManagerConstructor) {
                        return false;
                    }

                    return target.getRawParameterTypes().stream()
                            .noneMatch(PortfolioAccessControlArchitectureTest::carriesRequest);
                }))
                .as("open a JDBI handle or QueryManager without an AlpineRequest");
    }

    private static ArchCondition<JavaClass> bypassAccessControlOutsideOfAllowlist() {
        return accessTargetWhere(describe(
                        "is ProjectAccess#unrestricted, called outside of UNRESTRICTED_ACCESS_ALLOWLIST",
                        access -> access.getTargetOwner().isEquivalentTo(ProjectAccess.class)
                                && access.getTarget().getName().equals("unrestricted")
                                && !UNRESTRICTED_ACCESS_ALLOWLIST.contains(
                                        access.getOrigin().getFullName())))
                .as("bypass portfolio access control outside of UNRESTRICTED_ACCESS_ALLOWLIST");
    }

    private static boolean carriesRequest(JavaClass parameterType) {
        return parameterType.isAssignableTo(AlpineRequest.class) || parameterType.isAssignableTo(QueryManager.class);
    }
}
