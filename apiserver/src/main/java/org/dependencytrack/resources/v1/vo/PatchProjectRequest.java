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
package org.dependencytrack.resources.v1.vo;

import alpine.common.validation.RegexSequence;
import alpine.server.json.TrimmedStringDeserializer;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.github.packageurl.validator.PackageURL;
import io.swagger.v3.oas.annotations.media.Schema;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.ExternalReference;
import org.dependencytrack.model.OrganizationalContact;
import org.dependencytrack.model.OrganizationalEntity;
import org.dependencytrack.model.ProjectCollectionLogic;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

/// Request body of `PATCH /api/v1/project/{uuid}`.
///
/// All fields are optional. A field that is absent or `null` leaves the corresponding
/// property of the project unchanged. The booleans are boxed for that reason: with
/// primitives, an omitted `isLatest` or `active` could not be told apart from `false`.
///
/// @since 5.3.0
@NullMarked
@JsonIgnoreProperties(ignoreUnknown = true)
public record PatchProjectRequest(
        @Nullable List<OrganizationalContact> authors,

        @Size(max = 255)
        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The publisher may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String publisher,

        @Nullable OrganizationalEntity manufacturer,

        @Nullable OrganizationalEntity supplier,

        @Size(max = 255)
        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The group may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String group,

        @Size(min = 1, max = 255)
        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The name may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String name,

        @Size(max = 255)
        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The description may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String description,

        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The version may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String version,

        @Nullable Classifier classifier,

        @Size(max = 255)
        // Patterns obtained from https://csrc.nist.gov/schema/cpe/2.3/cpe-naming_2.3.xsd
        @Pattern(
                regexp =
                        "(cpe:2\\.3:[aho\\*\\-](:(((\\?*|\\*?)([a-zA-Z0-9\\-\\._]|(\\\\[\\\\\\*\\?!\"#$$%&'\\(\\)\\+,/:;<=>@\\[\\]\\^`\\{\\|}~]))+(\\?*|\\*?))|[\\*\\-])){5}(:(([a-zA-Z]{2,3}(-([a-zA-Z]{2}|[0-9]{3}))?)|[\\*\\-]))(:(((\\?*|\\*?)([a-zA-Z0-9\\-\\._]|(\\\\[\\\\\\*\\?!\"#$$%&'\\(\\)\\+,/:;<=>@\\[\\]\\^`\\{\\|}~]))+(\\?*|\\*?))|[\\*\\-])){4})|([c][pP][eE]:/[AHOaho]?(:[A-Za-z0-9\\._\\-~%]*){0,6})",
                message = "The CPE must conform to the CPE v2.2 or v2.3 specification defined by NIST")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String cpe,

        @Size(max = 1024)
        @PackageURL
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Schema(type = "string")
        @Nullable
        String purl,

        @Size(max = 255)
        @Pattern(
                regexp = RegexSequence.Definition.PRINTABLE_CHARS,
                message = "The SWID tagId may only contain printable characters")
        @JsonDeserialize(using = TrimmedStringDeserializer.class)
        @Nullable
        String swidTagId,

        @Schema(description = "Parent project. Only its UUID is used.") @Nullable
        ProjectReference parent,

        @Nullable List<TagReference> tags,

        @Nullable List<ExternalReference> externalReferences,

        @Nullable ProjectCollectionLogic collectionLogic,

        @Nullable TagReference collectionTag,

        @JsonProperty("isLatest") @Nullable Boolean isLatest,

        @Nullable Boolean active) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ProjectReference(@Nullable UUID uuid) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TagReference(
            @JsonDeserialize(using = TrimmedStringDeserializer.class) @Nullable
            String name) {}
}
