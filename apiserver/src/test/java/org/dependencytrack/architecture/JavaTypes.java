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

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaParameterizedType;
import com.tngtech.archunit.core.domain.JavaType;
import org.dependencytrack.common.pagination.Page;

import javax.jdo.annotations.PersistenceCapable;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class JavaTypes {

    private static final Set<String> WRAPPER_TYPES = Set.of(
            Collection.class.getName(),
            List.class.getName(),
            Map.class.getName(),
            Optional.class.getName(),
            Page.class.getName(),
            Set.class.getName());

    private JavaTypes() {}

    static boolean isJdoModelClass(JavaClass javaClass) {
        return !javaClass.isRecord() && javaClass.isAnnotatedWith(PersistenceCapable.class);
    }

    static Set<JavaClass> leafTypes(JavaType type) {
        final var result = new HashSet<JavaClass>();
        collectLeafTypes(type, result);
        return result;
    }

    private static void collectLeafTypes(JavaType type, Set<JavaClass> result) {
        if (type instanceof final JavaParameterizedType paramType) {
            if (!WRAPPER_TYPES.contains(paramType.toErasure().getName())) {
                result.add(paramType.toErasure());
                return;
            }

            for (JavaType arg : paramType.getActualTypeArguments()) {
                collectLeafTypes(arg, result);
            }
        } else if (type instanceof final JavaClass javaClass) {
            result.add(javaClass);
        }
    }
}
