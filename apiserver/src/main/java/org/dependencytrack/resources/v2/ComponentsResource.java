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
package org.dependencytrack.resources.v2;

import alpine.server.auth.PermissionRequired;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.apache.commons.lang3.StringUtils;
import org.dependencytrack.api.v2.ComponentsApi;
import org.dependencytrack.api.v2.model.CreateComponentRequest;
import org.dependencytrack.api.v2.model.ListComponentsResponse;
import org.dependencytrack.api.v2.model.ListComponentsResponseItem;
import org.dependencytrack.api.v2.model.ProjectState;
import org.dependencytrack.api.v2.model.SortDirection;
import org.dependencytrack.api.v2.model.UpdateComponentLicenseRequest;
import org.dependencytrack.api.v2.model.UpdateComponentRequest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.exception.InvalidSortFieldException;
import org.dependencytrack.exception.ProjectAccessDeniedException;
import org.dependencytrack.metrics.DependencyMetrics;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.License;
import org.dependencytrack.model.Project;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.jdbi.ComponentDao;
import org.dependencytrack.persistence.jdbi.ComponentLicenseDao;
import org.dependencytrack.persistence.jdbi.query.ListComponentsQuery;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadata;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadataDao;
import org.dependencytrack.pkgmetadata.PackageMetadata;
import org.dependencytrack.pkgmetadata.PackageMetadataDao;
import org.dependencytrack.resources.AbstractApiResource;
import org.dependencytrack.util.InternalComponentIdentifier;
import org.dependencytrack.util.PurlUtil;
import org.owasp.security.logging.SecurityMarkers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import us.springett.parsers.cpe.CpeParser;
import us.springett.parsers.cpe.exceptions.CpeParsingException;

import jakarta.inject.Inject;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.Provider;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.map;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapDependencyMetrics;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapHashes;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapLicense;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapOrganizationalContacts;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapProject;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapScope;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapSortDirection;
import static org.dependencytrack.util.PersistenceUtil.isUniqueConstraintViolation;

@Provider
public class ComponentsResource extends AbstractApiResource implements ComponentsApi {

    private static final Logger LOGGER = LoggerFactory.getLogger(ComponentsResource.class);

    @Context
    private UriInfo uriInfo;

    private final ObjectMapper objectMapper;

    @Inject
    ComponentsResource(final ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    @PermissionRequired({Permissions.Constants.PORTFOLIO_MANAGEMENT, Permissions.Constants.PORTFOLIO_MANAGEMENT_UPDATE})
    public Response createComponent(final CreateComponentRequest request) {
        final UUID projectUuid = request.getProjectUuid();
        try (QueryManager qm = new QueryManager(getAlpineRequest())) {
            final Component component = qm.callInTransaction(() -> {
                final Project project = qm.getObjectByUuid(Project.class, projectUuid);
                if (project == null) {
                    throw new NotFoundException();
                }
                try {
                    requireAccess(qm, project);
                } catch (ProjectAccessDeniedException ex) {
                    throw new NotAuthorizedException(ex, Response.Status.UNAUTHORIZED);
                }
                return mapRequestToComponent(request, qm, project);
            });

            LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Component created: {}", request.getName());
            return Response.created(uriInfo.getBaseUriBuilder()
                            .path("/components")
                            .path(component.getUuid().toString())
                            .build())
                    .build();
        } catch (RuntimeException e) {
            if (isUniqueConstraintViolation(e)) {
                throw new ClientErrorException(Response.Status.CONFLICT);
            }
            throw e;
        }
    }

    @Override
    @PermissionRequired({Permissions.Constants.PORTFOLIO_MANAGEMENT, Permissions.Constants.PORTFOLIO_MANAGEMENT_UPDATE})
    public Response updateComponent(final UUID uuid, final UpdateComponentRequest request) {
        return inJdbiTransaction(getAlpineRequest(), handle -> {
            requireComponentAccess(handle, uuid);
            ComponentDao componentDao = handle.attach(ComponentDao.class);
            ComponentLicenseDao componentLicenseDao = handle.attach(ComponentLicenseDao.class);

            final long componentId = componentDao.getComponentId(uuid);
            final List<String> licenseIdentifiers = request.getLicenses().stream()
                    .map(licenseRequest -> StringUtils.trimToNull(licenseRequest.getLicense()))
                    .filter(identifier -> identifier != null)
                    .collect(Collectors.toList());
            final Map<String, Long> licenseIdsByIdentifier =
                    componentLicenseDao.getLicenseIdsByIdOrName(handle, licenseIdentifiers);
            final List<ComponentLicenseDao.ComponentLicenseRow> licenseRows =
                    buildComponentLicenseRows(componentId, request.getLicenses(), licenseIdsByIdentifier);

            final ComponentLicenseDao.ComponentLicenseRow legacyLicense =
                    licenseRows.isEmpty() ? null : licenseRows.getFirst();
            componentDao.updateComponent(toComponentUpdate(uuid, request, legacyLicense));
            componentLicenseDao.replaceComponentLicenses(List.of(componentId), licenseRows);

            LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Component updated: {}", request.getName());
            return Response.ok().build();
        });
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response listComponents(
            String groupContains,
            String nameContains,
            String versionContains,
            String purlPrefix,
            String cpe,
            String swidTagIdContains,
            String hashType,
            String hash,
            Long packageArtifactPublishedSince,
            Long packageArtifactPublishedBefore,
            ProjectState projectState,
            Boolean projectLatestVersion,
            List<String> expand,
            Integer limit,
            String pageToken,
            SortDirection sortDirection,
            String sortBy) {
        final boolean hasExpand = expand != null && !expand.isEmpty();
        final boolean expandMetrics = hasExpand && expand.contains("metrics");
        final boolean expandPkgMeta = hasExpand && expand.contains("package_metadata");
        final boolean expandPkgArtifactMeta = hasExpand && expand.contains("package_artifact_metadata");

        return withJdbiHandle(getAlpineRequest(), handle -> {
            PackageURL packageURL = null;
            if (purlPrefix != null) {
                try {
                    packageURL = new PackageURL(StringUtils.trimToNull(purlPrefix));
                } catch (MalformedPackageURLException e) {
                    throw new BadRequestException("Invalid package URL: %s".formatted(purlPrefix), e);
                }
            }
            if (cpe != null) {
                try {
                    CpeParser.parse(StringUtils.trimToNull(cpe));
                } catch (CpeParsingException e) {
                    throw new BadRequestException("Invalid CPE: %s".formatted(cpe), e);
                }
            }
            ListComponentsQuery.HashType hashTypeEnum = null;
            if (hashType != null) {
                try {
                    hashTypeEnum = ListComponentsQuery.HashType.valueOf(
                            StringUtils.trimToNull(hashType).toUpperCase(Locale.ROOT));
                } catch (IllegalArgumentException e) {
                    throw new BadRequestException("Invalid Hash type: %s".formatted(hashType), e);
                }
            }

            final ListComponentsQuery.SortBy sortByEnum =
                    switch (sortBy) {
                        case null -> null;
                        case "name" -> ListComponentsQuery.SortBy.NAME;
                        case "group" -> ListComponentsQuery.SortBy.GROUP;
                        case "last_inherited_risk_score" -> ListComponentsQuery.SortBy.LAST_RISKSCORE;
                        default ->
                            throw new InvalidSortFieldException(
                                    sortBy, List.of("name", "group", "last_inherited_risk_score"));
                    };

            final Page<Component> componentsPage = handle.attach(ComponentDao.class)
                    .listComponents(new ListComponentsQuery(
                            /* projectId */ null,
                            packageURL != null ? packageURL.canonicalize().toLowerCase(Locale.ROOT) : null,
                            StringUtils.trimToNull(cpe),
                            StringUtils.trimToNull(swidTagIdContains),
                            StringUtils.trimToNull(groupContains),
                            StringUtils.trimToNull(nameContains),
                            StringUtils.trimToNull(versionContains),
                            hashTypeEnum,
                            StringUtils.trimToNull(hash),
                            packageArtifactPublishedSince != null
                                    ? Instant.ofEpochMilli(packageArtifactPublishedSince)
                                    : null,
                            packageArtifactPublishedBefore != null
                                    ? Instant.ofEpochMilli(packageArtifactPublishedBefore)
                                    : null,
                            switch (projectState) {
                                case ACTIVE -> Boolean.TRUE;
                                case INACTIVE -> Boolean.FALSE;
                                case null -> null;
                            },
                            projectLatestVersion,
                            limit,
                            pageToken,
                            sortByEnum,
                            mapSortDirection(sortDirection)));

            var metricsByComponentId = Map.<Long, DependencyMetrics>of();
            var pkgMetaByPackagePurl = Map.<String, PackageMetadata>of();
            var pkgArtifactMetaByPurl = Map.<String, PackageArtifactMetadata>of();
            if (!componentsPage.items().isEmpty()) {
                if (expandMetrics) {
                    final Set<Long> componentIds = componentsPage.items().stream()
                            .map(Component::getId)
                            .collect(Collectors.toSet());
                    metricsByComponentId =
                            handle.attach(MetricsDao.class).getMostRecentDependencyMetrics(componentIds).stream()
                                    .collect(Collectors.toMap(DependencyMetrics::getComponentId, Function.identity()));
                }
                if (expandPkgMeta) {
                    final Set<String> packagePurls = componentsPage.items().stream()
                            .filter(component -> component.getPurl() != null)
                            .map(component -> PurlUtil.purlPackageOnly(component.getPurl()))
                            .collect(Collectors.toSet());
                    pkgMetaByPackagePurl = new PackageMetadataDao(handle)
                            .getAll(packagePurls).stream()
                                    .collect(Collectors.toMap(pm -> pm.purl().canonicalize(), Function.identity()));
                }
                if (expandPkgArtifactMeta) {
                    final Set<String> versionedPurls = componentsPage.items().stream()
                            .filter(component -> component.getPurl() != null)
                            .map(component -> component.getPurl().canonicalize())
                            .collect(Collectors.toSet());
                    pkgArtifactMetaByPurl = new PackageArtifactMetadataDao(handle)
                            .getAll(versionedPurls).stream()
                                    .collect(Collectors.toMap(pam -> pam.purl().canonicalize(), Function.identity()));
                }
            }

            final var responseItems = new ArrayList<ListComponentsResponseItem>(
                    componentsPage.items().size());
            for (final Component componentRow : componentsPage.items()) {
                final PackageURL purl = componentRow.getPurl();
                final String purlStr = purl != null ? purl.canonicalize() : null;
                final String packagePurlStr = purl != null ? PurlUtil.purlPackageOnly(purl) : null;
                final PackageArtifactMetadata pkgArtifactMeta =
                        purlStr != null ? pkgArtifactMetaByPurl.get(purlStr) : null;
                final var item = ListComponentsResponseItem.builder()
                        .name(componentRow.getName())
                        .hashes(mapHashes(componentRow))
                        .classifier(
                                componentRow.getClassifier() != null
                                        ? componentRow.getClassifier().name()
                                        : null)
                        .scope(mapScope(componentRow.getScope()))
                        .copyright(componentRow.getCopyright())
                        .cpe(componentRow.getCpe())
                        .group(componentRow.getGroup())
                        .internal(componentRow.isInternal())
                        .lastInheritedRiskScore(componentRow.getLastInheritedRiskScore())
                        .license(componentRow.getLicense())
                        .licenseExpression(componentRow.getLicenseExpression())
                        .licenseUrl(componentRow.getLicenseUrl())
                        .resolvedLicense(mapLicense(componentRow.getResolvedLicense()))
                        .purl(purlStr != null ? purlStr : componentRow.getPurlAsString())
                        .swidTagId(componentRow.getSwidTagId())
                        .uuid(componentRow.getUuid())
                        .version(componentRow.getVersion())
                        .project(mapProject(componentRow.getProject()))
                        .metrics(
                                expandMetrics
                                        ? mapDependencyMetrics(metricsByComponentId.get(componentRow.getId()))
                                        : null)
                        .packageMetadata(
                                expandPkgMeta && packagePurlStr != null
                                        ? map(pkgMetaByPackagePurl.get(packagePurlStr))
                                        : null)
                        .packageArtifactMetadata(expandPkgArtifactMeta ? map(pkgArtifactMeta) : null)
                        .build();
                responseItems.add(item);
            }

            final var response = ListComponentsResponse.builder()
                    .items(responseItems)
                    .nextPageToken(componentsPage.nextPageToken())
                    .total(convertTotalCount(componentsPage.totalCount()))
                    .build();
            return Response.ok(response).build();
        });
    }

    private Component mapRequestToComponent(CreateComponentRequest request, QueryManager qm, Project project) {
        final License resolvedLicense = qm.getLicense(request.getLicense());
        final Component component = new Component();
        component.setProject(project);
        if (request.getAuthors() != null) {
            component.setAuthors(mapOrganizationalContacts(request.getAuthors()));
        }
        component.setPublisher(StringUtils.trimToNull(request.getPublisher()));
        component.setName(StringUtils.trimToNull(request.getName()));
        component.setVersion(StringUtils.trimToNull(request.getVersion()));
        component.setGroup(StringUtils.trimToNull(request.getGroup()));
        component.setDescription(StringUtils.trimToNull(request.getDescription()));
        component.setFilename(StringUtils.trimToNull(request.getFilename()));
        if (request.getClassifier() != null) {
            component.setClassifier(Classifier.valueOf(request.getClassifier().name()));
        }
        component.setPurl(request.getPurl());
        component.setPurlCoordinates(PurlUtil.silentPurlCoordinatesOnly(component.getPurl()));
        component.setInternal(new InternalComponentIdentifier().isInternal(component));
        component.setCpe(StringUtils.trimToNull(request.getCpe()));
        component.setSwidTagId(StringUtils.trimToNull(request.getSwidTagId()));
        component.setCopyright(StringUtils.trimToNull(request.getCopyright()));
        if (request.getHashes() != null) {
            component.setMd5(StringUtils.trimToNull(request.getHashes().getMd5()));
            component.setSha1(StringUtils.trimToNull(request.getHashes().getSha1()));
            component.setSha256(StringUtils.trimToNull(request.getHashes().getSha256()));
            component.setSha384(StringUtils.trimToNull(request.getHashes().getSha384()));
            component.setSha512(StringUtils.trimToNull(request.getHashes().getSha512()));
            component.setSha3_256(StringUtils.trimToNull(request.getHashes().getSha3256()));
            component.setSha3_384(StringUtils.trimToNull(request.getHashes().getSha3384()));
            component.setSha3_512(StringUtils.trimToNull(request.getHashes().getSha3512()));
            component.setBlake2b_256(StringUtils.trimToNull(request.getHashes().getBlake2b256()));
            component.setBlake2b_384(StringUtils.trimToNull(request.getHashes().getBlake2b384()));
            component.setBlake2b_512(StringUtils.trimToNull(request.getHashes().getBlake2b512()));
            component.setBlake3(StringUtils.trimToNull(request.getHashes().getBlake3()));
            component.setStreebog_256(StringUtils.trimToNull(request.getHashes().getStreebog256()));
            component.setStreebog_512(StringUtils.trimToNull(request.getHashes().getStreebog512()));
        }
        if (resolvedLicense != null) {
            component.setLicense(null);
            component.setLicenseExpression(null);
            component.setLicenseUrl(StringUtils.trimToNull(request.getLicenseUrl()));
            component.setResolvedLicense(resolvedLicense);
        } else if (StringUtils.isNotBlank(request.getLicense())) {
            component.setLicense(StringUtils.trim(request.getLicense()));
            component.setLicenseExpression(null);
            component.setLicenseUrl(StringUtils.trimToNull(request.getLicenseUrl()));
            component.setResolvedLicense(null);
        } else if (StringUtils.isNotBlank(request.getLicenseExpression())) {
            component.setLicense(null);
            component.setLicenseExpression(StringUtils.trim(request.getLicenseExpression()));
            component.setLicenseUrl(null);
            component.setResolvedLicense(null);
        }
        component.setNotes(StringUtils.trimToNull(request.getNotes()));

        qm.createComponent(component, true);

        final List<ComponentLicenseDao.ComponentLicenseRow> licenseRows;
        if (component.getResolvedLicense() == null
                && component.getLicense() == null
                && component.getLicenseExpression() == null
                && component.getLicenseUrl() == null) {
            licenseRows = List.of();
        } else {
            licenseRows = List.of(new ComponentLicenseDao.ComponentLicenseRow(
                    null,
                    component.getId(),
                    component.getResolvedLicense() != null
                            ? component.getResolvedLicense().getId()
                            : null,
                    component.getLicense(),
                    component.getLicenseExpression(),
                    component.getLicenseUrl(),
                    1,
                    "DECLARED"));
        }

        useJdbiHandle(
                qm,
                handle -> handle.attach(ComponentLicenseDao.class)
                        .replaceComponentLicenses(List.of(component.getId()), licenseRows));

        return component;
    }

    private ComponentDao.ComponentUpdate toComponentUpdate(
            UUID uuid, UpdateComponentRequest request, ComponentLicenseDao.ComponentLicenseRow legacyLicense) {

        ComponentDao.ComponentHashes hashes = request.getHashes() != null
                ? new ComponentDao.ComponentHashes(
                        StringUtils.trimToNull(request.getHashes().getMd5()),
                        StringUtils.trimToNull(request.getHashes().getSha1()),
                        StringUtils.trimToNull(request.getHashes().getSha256()),
                        StringUtils.trimToNull(request.getHashes().getSha384()),
                        StringUtils.trimToNull(request.getHashes().getSha512()),
                        StringUtils.trimToNull(request.getHashes().getSha3256()),
                        StringUtils.trimToNull(request.getHashes().getSha3384()),
                        StringUtils.trimToNull(request.getHashes().getSha3512()),
                        StringUtils.trimToNull(request.getHashes().getBlake2b256()),
                        StringUtils.trimToNull(request.getHashes().getBlake2b384()),
                        StringUtils.trimToNull(request.getHashes().getBlake2b512()),
                        StringUtils.trimToNull(request.getHashes().getBlake3()),
                        StringUtils.trimToNull(request.getHashes().getStreebog256()),
                        StringUtils.trimToNull(request.getHashes().getStreebog512()))
                : new ComponentDao.ComponentHashes(
                        null, null, null, null, null, null, null, null, null, null, null, null, null, null);

        PackageURL purl = null;
        try {
            purl = request.getPurl() != null ? new PackageURL(request.getPurl()) : null;
        } catch (MalformedPackageURLException e) {
            throw new BadRequestException("Invalid package URL: %s".formatted(request.getPurl()), e);
        }
        final PackageURL purlCoordinates = PurlUtil.silentPurlCoordinatesOnly(purl);

        final var component = new Component();
        component.setGroup(StringUtils.trimToNull(request.getGroup()));
        component.setName(StringUtils.trimToNull(request.getName()));
        boolean isInternal = new InternalComponentIdentifier().isInternal(component);

        return new ComponentDao.ComponentUpdate(
                uuid,
                StringUtils.trimToNull(request.getName()),
                StringUtils.trimToNull(request.getDescription()),
                StringUtils.trimToNull(request.getGroup()),
                StringUtils.trimToNull(request.getVersion()),
                request.getClassifier() != null ? request.getClassifier().name() : null,
                StringUtils.trimToNull(request.getFilename()),
                StringUtils.trimToNull(request.getExtension()),
                hashes,
                StringUtils.trimToNull(request.getCpe()),
                StringUtils.trimToNull(request.getPublisher()),
                serializeJson(request.getSupplier()),
                serializeJson(request.getAuthors()),
                purl != null ? purl.canonicalize() : null,
                purlCoordinates != null ? purlCoordinates.canonicalize() : null,
                StringUtils.trimToNull(request.getSwidTagId()),
                isInternal,
                StringUtils.trimToNull(request.getCopyright()),
                StringUtils.trimToNull(request.getNotes()),
                legacyLicense != null ? legacyLicense.licenseId() : null,
                legacyLicense != null ? legacyLicense.license() : null,
                legacyLicense != null ? legacyLicense.licenseExpression() : null,
                legacyLicense != null ? legacyLicense.licenseUrl() : null);
    }

    private String serializeJson(final Object value) {
        if (value == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Failed to serialize component metadata", e);
        }
    }

    private List<ComponentLicenseDao.ComponentLicenseRow> buildComponentLicenseRows(
            final long componentId,
            final List<UpdateComponentLicenseRequest> licenseRequests,
            final Map<String, Long> licenseIdsByIdentifier) {
        if (licenseRequests == null || licenseRequests.isEmpty()) {
            return List.of();
        }

        final Map<String, ComponentLicenseDao.ComponentLicenseRow> rowsByKey = new LinkedHashMap<>();

        for (final UpdateComponentLicenseRequest request : licenseRequests) {
            final String license = StringUtils.trimToNull(request.getLicense());
            final String expression = StringUtils.trimToNull(request.getLicenseExpression());
            Long licenseId = license != null && expression == null ? licenseIdsByIdentifier.get(license) : null;

            final String key;
            if (expression != null) {
                key = "expression:" + expression;
            } else if (licenseId != null) {
                key = "resolved:" + licenseId;
            } else if (license != null) {
                key = "license:" + license;
            } else {
                continue;
            }

            rowsByKey.putIfAbsent(
                    key,
                    new ComponentLicenseDao.ComponentLicenseRow(
                            null,
                            componentId,
                            licenseId,
                            licenseId == null ? license : null,
                            expression,
                            StringUtils.trimToNull(request.getLicenseUrl()),
                            0,
                            request.getAcknowledgement().name()));
        }

        final List<ComponentLicenseDao.ComponentLicenseRow> licenseRows = new ArrayList<>(rowsByKey.size());

        int ordinality = 1;
        for (final ComponentLicenseDao.ComponentLicenseRow row : rowsByKey.values()) {
            licenseRows.add(new ComponentLicenseDao.ComponentLicenseRow(
                    row.id(),
                    row.componentId(),
                    row.licenseId(),
                    row.license(),
                    row.licenseExpression(),
                    row.licenseUrl(),
                    ordinality++,
                    row.acknowledgement()));
        }

        return licenseRows;
    }
}
