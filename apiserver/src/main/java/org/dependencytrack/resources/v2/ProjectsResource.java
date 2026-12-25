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
import com.google.protobuf.InvalidProtocolBufferException;
import org.apache.commons.lang3.StringUtils;
import org.dependencytrack.api.v2.ProjectsApi;
import org.dependencytrack.api.v2.model.Classifier;
import org.dependencytrack.api.v2.model.CloneProjectInclude;
import org.dependencytrack.api.v2.model.CloneProjectRequest;
import org.dependencytrack.api.v2.model.CloneProjectResponse;
import org.dependencytrack.api.v2.model.GetProjectDependencyGraphResponse;
import org.dependencytrack.api.v2.model.GetProjectDependencyGraphResponseNode;
import org.dependencytrack.api.v2.model.ListProjectComponentsResponse;
import org.dependencytrack.api.v2.model.ListProjectComponentsResponseItem;
import org.dependencytrack.api.v2.model.ListProjectsResponse;
import org.dependencytrack.api.v2.model.ProjectState;
import org.dependencytrack.api.v2.model.SortDirection;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.exception.InvalidSortFieldException;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.metrics.DependencyMetrics;
import org.dependencytrack.metrics.MetricsDao;
import org.dependencytrack.model.Component;
import org.dependencytrack.persistence.jdbi.BomDao;
import org.dependencytrack.persistence.jdbi.ComponentDao;
import org.dependencytrack.persistence.jdbi.ComponentDao.ListedComponent;
import org.dependencytrack.persistence.jdbi.DependencyGraphDao;
import org.dependencytrack.persistence.jdbi.DependencyGraphDao.ProjectGraphNode;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.persistence.jdbi.command.CloneProjectCommand;
import org.dependencytrack.persistence.jdbi.query.ListAllProjectsQuery;
import org.dependencytrack.persistence.jdbi.query.ListProjectComponentsQuery;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadata;
import org.dependencytrack.pkgmetadata.PackageArtifactMetadataDao;
import org.dependencytrack.pkgmetadata.PackageMetadata;
import org.dependencytrack.pkgmetadata.PackageMetadataDao;
import org.dependencytrack.resources.AbstractApiResource;
import org.dependencytrack.util.PurlUtil;
import org.owasp.security.logging.SecurityMarkers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.inject.Inject;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.Provider;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.NoSuchFileException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static jakarta.ws.rs.core.HttpHeaders.CONTENT_DISPOSITION;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.map;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapDependencyMetrics;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapHashes;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapLicense;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapListProjectsResponseItem;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapScope;
import static org.dependencytrack.resources.v2.mapping.ModelMapper.mapSortDirection;

@Provider
public class ProjectsResource extends AbstractApiResource implements ProjectsApi {

    private static final Logger LOGGER = LoggerFactory.getLogger(ProjectsResource.class);

    @Context
    private UriInfo uriInfo;

    @Inject
    private FileStorage fileStorage;

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response getProjectOriginalBom(final UUID projectUuid) {
        final byte[] serializedFileMetadata = inJdbiTransaction(getAlpineRequest(), handle -> {
            requireProjectAccess(handle, projectUuid);

            final byte[] metadata = handle.attach(BomDao.class).getLatestOriginalFileMetadata(projectUuid);
            if (metadata == null) {
                throw new NotFoundException();
            }

            return metadata;
        });

        final FileMetadata fileMetadata;
        try {
            fileMetadata = FileMetadata.parseFrom(serializedFileMetadata);
        } catch (InvalidProtocolBufferException e) {
            throw new IllegalStateException(
                    "Failed to parse original BOM file metadata for project %s".formatted(projectUuid), e);
        }

        final InputStream inputStream;
        try {
            inputStream = fileStorage.get(fileMetadata);
        } catch (NoSuchFileException e) {
            throw new NotFoundException(e);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to retrieve original BOM for project %s".formatted(projectUuid), e);
        }

        final String fileName =
                switch (fileMetadata.getMediaType()) {
                    case "application/vnd.cyclonedx+json" -> "bom.json";
                    case "application/vnd.cyclonedx+xml" -> "bom.xml";
                    default -> "bom";
                };

        return Response.ok(inputStream, fileMetadata.getMediaType())
                .header(CONTENT_DISPOSITION, "attachment; filename=\"%s\"".formatted(fileName))
                .build();
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response listProjects(
            final String nameContains,
            final String versionContains,
            final List<String> tagsAll,
            final List<String> teamsAny,
            final UUID parentUuid,
            final UUID ancestorUuid,
            final Boolean onlyRoot,
            final ProjectState state,
            final Boolean isLatest,
            final Long lastBomImportSince,
            final Long lastBomImportBefore,
            final List<Classifier> classifier,
            final List<String> expand,
            final Integer limit,
            final String pageToken,
            final SortDirection sortDirection,
            final String sortBy) {

        final boolean hasExpand = expand != null && !expand.isEmpty();
        final boolean expandMetrics = hasExpand && expand.contains("metrics");
        final boolean expandParent = hasExpand && expand.contains("parent");
        final boolean expandTeams = hasExpand && expand.contains("teams");
        final List<String> classifiers = normalizeClassifierFilter(classifier);

        return withJdbiHandle(getAlpineRequest(), handle -> {
            final ListAllProjectsQuery.SortBy sortByEnum =
                    switch (sortBy) {
                        case null -> null;
                        case "name" -> ListAllProjectsQuery.SortBy.NAME;
                        case "group" -> ListAllProjectsQuery.SortBy.GROUP;
                        case "last_bom_import" -> ListAllProjectsQuery.SortBy.LAST_BOM_IMPORTED;
                        case "last_inherited_risk_score" -> ListAllProjectsQuery.SortBy.LAST_RISKSCORE;
                        default ->
                            throw new InvalidSortFieldException(
                                    sortBy,
                                    List.of(
                                            "name",
                                            "group",
                                            "version",
                                            "classifier",
                                            "last_bom_import",
                                            "last_inherited_risk_score"));
                    };

            final Page<ProjectDao.ListProjectsRowV2> projectsPage = handle.attach(ProjectDao.class)
                    .listAllProjects(new ListAllProjectsQuery(
                            StringUtils.trimToNull(nameContains),
                            StringUtils.trimToNull(versionContains),
                            tagsAll,
                            teamsAny,
                            parentUuid,
                            ancestorUuid,
                            onlyRoot,
                            switch (state) {
                                case ACTIVE -> Boolean.TRUE;
                                case INACTIVE -> Boolean.FALSE;
                                case null -> null;
                            },
                            isLatest,
                            lastBomImportSince != null ? Instant.ofEpochMilli(lastBomImportSince) : null,
                            lastBomImportBefore != null ? Instant.ofEpochMilli(lastBomImportBefore) : null,
                            classifiers,
                            expandMetrics,
                            expandParent,
                            expandTeams,
                            limit,
                            pageToken,
                            sortByEnum,
                            mapSortDirection(sortDirection)));

            final var responseItems = projectsPage.items().stream()
                    .map(row -> mapListProjectsResponseItem(row, expandMetrics, expandParent, expandTeams))
                    .toList();

            return Response.ok(ListProjectsResponse.builder()
                            .items(responseItems)
                            .nextPageToken(projectsPage.nextPageToken())
                            .total(convertTotalCount(projectsPage.totalCount()))
                            .build())
                    .build();
        });
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response listProjectComponents(
            UUID uuid,
            Boolean onlyOutdated,
            Boolean onlyDirect,
            String q,
            List<String> expand,
            Integer limit,
            String pageToken,
            SortDirection sortDirection,
            String sortBy) {
        final boolean hasExpand = expand != null && !expand.isEmpty();
        final boolean expandMetrics = hasExpand && expand.contains("metrics");
        final boolean expandPkgMeta = hasExpand && expand.contains("package_metadata");
        final boolean expandPkgArtifactMeta = hasExpand && expand.contains("package_artifact_metadata");
        final boolean expandOccurrenceCount = hasExpand && expand.contains("occurrence_count");

        return inJdbiTransaction(getAlpineRequest(), handle -> {
            final Long projectId = handle.attach(ProjectDao.class).getProjectId(uuid);
            if (projectId == null) {
                throw new NotFoundException();
            }
            requireProjectAccess(handle, uuid);

            final ListProjectComponentsQuery.SortBy sortByEnum =
                    switch (sortBy) {
                        case null -> null;
                        case "name" -> ListProjectComponentsQuery.SortBy.NAME;
                        case "group" -> ListProjectComponentsQuery.SortBy.GROUP;
                        case "last_inherited_risk_score" -> ListProjectComponentsQuery.SortBy.LAST_RISKSCORE;
                        case "scorecard_score" -> ListProjectComponentsQuery.SortBy.SCORECARD_SCORE;
                        case "package_artifact_metadata.published_at" -> ListProjectComponentsQuery.SortBy.PUBLISHED_AT;
                        default ->
                            throw new InvalidSortFieldException(
                                    sortBy,
                                    List.of(
                                            "name",
                                            "group",
                                            "last_inherited_risk_score",
                                            "scorecard_score",
                                            "package_artifact_metadata.published_at"));
                    };

            final Page<ListedComponent> componentsPage = handle.attach(ComponentDao.class)
                    .listProjectComponents(new ListProjectComponentsQuery(
                            projectId,
                            onlyOutdated,
                            onlyDirect,
                            /* searchText */ q,
                            expandOccurrenceCount,
                            limit,
                            pageToken,
                            sortByEnum,
                            mapSortDirection(sortDirection)));

            final List<ListedComponent> components = componentsPage.items();

            var metricsByComponentId = Map.<Long, DependencyMetrics>of();
            var pkgMetaByPackagePurl = Map.<String, PackageMetadata>of();
            var pkgArtifactMetaByPurl = Map.<String, PackageArtifactMetadata>of();

            if (!components.isEmpty()) {
                if (expandMetrics) {
                    final Set<Long> componentIds = components.stream()
                            .map(row -> row.component().getId())
                            .collect(Collectors.toSet());
                    metricsByComponentId =
                            handle.attach(MetricsDao.class).getMostRecentDependencyMetrics(componentIds).stream()
                                    .collect(Collectors.toMap(DependencyMetrics::getComponentId, Function.identity()));
                }
                if (expandPkgMeta) {
                    final Set<String> packagePurls = components.stream()
                            .map(ListedComponent::component)
                            .filter(component -> component.getPurl() != null)
                            .map(component -> PurlUtil.purlPackageOnly(component.getPurl()))
                            .collect(Collectors.toSet());
                    pkgMetaByPackagePurl = new PackageMetadataDao(handle)
                            .getAll(packagePurls).stream()
                                    .collect(Collectors.toMap(pm -> pm.purl().canonicalize(), Function.identity()));
                }
                if (expandPkgArtifactMeta) {
                    final Set<String> versionedPurls = components.stream()
                            .map(ListedComponent::component)
                            .filter(component -> component.getPurl() != null)
                            .map(component -> component.getPurl().canonicalize())
                            .collect(Collectors.toSet());
                    pkgArtifactMetaByPurl = new PackageArtifactMetadataDao(handle)
                            .getAll(versionedPurls).stream()
                                    .collect(Collectors.toMap(pam -> pam.purl().canonicalize(), Function.identity()));
                }
            }

            final var responseItems = new ArrayList<ListProjectComponentsResponseItem>(components.size());
            for (final ListedComponent listedComponent : components) {
                final Component componentRow = listedComponent.component();
                final String purlStr =
                        componentRow.getPurl() != null ? componentRow.getPurl().canonicalize() : null;
                final String packagePurlStr =
                        componentRow.getPurl() != null ? PurlUtil.purlPackageOnly(componentRow.getPurl()) : null;
                final PackageArtifactMetadata pkgArtifactMeta =
                        purlStr != null ? pkgArtifactMetaByPurl.get(purlStr) : null;
                final var responseItem = ListProjectComponentsResponseItem.builder()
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
                        .scorecardScore(listedComponent.scorecardScore())
                        .license(componentRow.getLicense())
                        .licenseExpression(componentRow.getLicenseExpression())
                        .licenseUrl(componentRow.getLicenseUrl())
                        .resolvedLicense(mapLicense(componentRow.getResolvedLicense()))
                        .occurrenceCount(expandOccurrenceCount ? componentRow.getOccurrenceCount() : null)
                        .purl(purlStr)
                        .swidTagId(componentRow.getSwidTagId())
                        .uuid(componentRow.getUuid())
                        .version(componentRow.getVersion())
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
                responseItems.add(responseItem);
            }

            final var response = ListProjectComponentsResponse.builder()
                    .items(responseItems)
                    .nextPageToken(componentsPage.nextPageToken())
                    .total(convertTotalCount(componentsPage.totalCount()))
                    .build();
            return Response.ok(response).build();
        });
    }

    @Override
    @PermissionRequired(Permissions.Constants.VIEW_PORTFOLIO)
    public Response getProjectDependencyGraph(UUID uuid) {
        // NB: Project graph retrieval customizes the query's fetch size.
        // Without a transaction, the PG driver ignores that customization.
        final List<ProjectGraphNode> graphNodes = inJdbiTransaction(getAlpineRequest(), handle -> {
            requireProjectAccess(handle, uuid);
            return handle.attach(DependencyGraphDao.class).getProjectGraphNodes(uuid);
        });
        if (graphNodes.isEmpty()) {
            throw new NotFoundException();
        }

        final Set<UUID> nodeUuids =
                graphNodes.stream().map(ProjectGraphNode::uuid).collect(Collectors.toSet());

        final var nodes = graphNodes.stream()
                .<GetProjectDependencyGraphResponseNode>map(node -> GetProjectDependencyGraphResponseNode.builder()
                        .uuid(node.uuid())
                        .type(
                                switch (node.type()) {
                                    case PROJECT -> GetProjectDependencyGraphResponseNode.TypeEnum.PROJECT;
                                    case COMPONENT -> GetProjectDependencyGraphResponseNode.TypeEnum.COMPONENT;
                                    case SERVICE -> GetProjectDependencyGraphResponseNode.TypeEnum.SERVICE;
                                })
                        .group(node.group())
                        .name(node.name())
                        .version(node.version())
                        .directDependencies(node.directDependencies().stream()
                                .filter(nodeUuids::contains)
                                .toList())
                        .build())
                .toList();

        return Response.ok(
                        GetProjectDependencyGraphResponse.builder().nodes(nodes).build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.PORTFOLIO_MANAGEMENT, Permissions.Constants.PORTFOLIO_MANAGEMENT_CREATE})
    public Response cloneProject(final UUID projectUuid, final CloneProjectRequest request) {
        final UUID clonedProjectUuid = inJdbiTransaction(getAlpineRequest(), handle -> {
            requireProjectAccess(handle, projectUuid);

            LOGGER.info(
                    SecurityMarkers.SECURITY_AUDIT,
                    "Cloning project {} to version {}",
                    projectUuid,
                    request.getVersion());

            final UUID uuid = handle.attach(ProjectDao.class)
                    .cloneProject(new CloneProjectCommand(
                            projectUuid,
                            request.getVersion(),
                            request.getVersionIsLatest(),
                            request.getIncludes().contains(CloneProjectInclude.ACL),
                            request.getIncludes().contains(CloneProjectInclude.COMPONENTS),
                            request.getIncludes().contains(CloneProjectInclude.FINDINGS),
                            request.getIncludes().contains(CloneProjectInclude.FINDINGS_AUDIT_HISTORY),
                            request.getIncludes().contains(CloneProjectInclude.POLICY_VIOLATIONS),
                            request.getIncludes().contains(CloneProjectInclude.POLICY_VIOLATIONS_AUDIT_HISTORY),
                            request.getIncludes().contains(CloneProjectInclude.PROPERTIES),
                            request.getIncludes().contains(CloneProjectInclude.SERVICES),
                            request.getIncludes().contains(CloneProjectInclude.TAGS)));

            requireProjectAccess(handle, uuid);
            handle.attach(MetricsDao.class).updateProjectMetrics(uuid);
            return uuid;
        });

        return Response.created(uriInfo.getBaseUriBuilder()
                        .path("/projects")
                        .path(clonedProjectUuid.toString())
                        .build())
                .entity(CloneProjectResponse.builder().uuid(clonedProjectUuid).build())
                .build();
    }

    private static List<String> normalizeClassifierFilter(final List<Classifier> classifier) {
        if (classifier == null || classifier.isEmpty()) {
            return null;
        }

        return classifier.stream().map(Classifier::name).distinct().toList();
    }
}
