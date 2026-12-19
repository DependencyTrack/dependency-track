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

import alpine.model.ApiKey;
import alpine.model.ServiceAccount;
import alpine.server.auth.PermissionRequired;
import alpine.server.auth.SessionTokenService;
import com.fasterxml.uuid.Generators;
import org.dependencytrack.api.v2.ServiceAccountsApi;
import org.dependencytrack.api.v2.model.CreateServiceAccountApiKeyRequest;
import org.dependencytrack.api.v2.model.CreateServiceAccountApiKeyResponse;
import org.dependencytrack.api.v2.model.CreateServiceAccountRequest;
import org.dependencytrack.api.v2.model.CreateWorkloadIdentityBindingRequest;
import org.dependencytrack.api.v2.model.CreateWorkloadIdentityBindingResponse;
import org.dependencytrack.api.v2.model.GetServiceAccountResponse;
import org.dependencytrack.api.v2.model.ListServiceAccountApiKeysResponse;
import org.dependencytrack.api.v2.model.ListServiceAccountsResponse;
import org.dependencytrack.api.v2.model.ListWorkloadIdentityBindingsResponse;
import org.dependencytrack.api.v2.model.ServiceAccountApiKey;
import org.dependencytrack.api.v2.model.ServiceAccountTeam;
import org.dependencytrack.api.v2.model.UpdateServiceAccountRequest;
import org.dependencytrack.api.v2.model.WorkloadIdentityBinding;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.auth.workloadidentity.SpiffeTrustDomain;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityBindingDao;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityBindingDao.WorkloadIdentityBindingRow;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityConditionEnv;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityProvider;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityProviderDao;
import org.dependencytrack.auth.workloadidentity.WorkloadIdentityProviderDao.WorkloadIdentityProviderRow;
import org.dependencytrack.common.ConfigKeys;
import org.dependencytrack.common.pagination.Page;
import org.dependencytrack.exception.AlreadyExistsException;
import org.dependencytrack.persistence.QueryManager;
import org.dependencytrack.persistence.jdbi.ServiceAccountDao;
import org.dependencytrack.persistence.jdbi.ServiceAccountDao.ServiceAccountDetailsRow;
import org.dependencytrack.persistence.jdbi.ServiceAccountDao.ServiceAccountRow;
import org.dependencytrack.persistence.jdbi.ServiceAccountDao.UpdatedServiceAccountRow;
import org.dependencytrack.resources.AbstractApiResource;
import org.eclipse.microprofile.config.ConfigProvider;
import org.owasp.security.logging.SecurityMarkers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import static org.apache.commons.lang3.StringUtils.trimToNull;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;
import static org.dependencytrack.util.PersistenceUtil.isUniqueConstraintViolation;

/// @since 5.2.0
@Provider
public final class ServiceAccountsResource extends AbstractApiResource implements ServiceAccountsApi {

    private static final Logger LOGGER = LoggerFactory.getLogger(ServiceAccountsResource.class);
    private static final Duration API_KEY_MAX_LIFETIME =
            Duration.ofDays(ConfigProvider.getConfig().getValue(ConfigKeys.API_KEY_MAX_LIFETIME_DAYS, int.class));
    private static final Duration API_KEY_DEFAULT_LIFETIME = Duration.ofDays(30);

    private final SessionTokenService sessionTokenService = new SessionTokenService();

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_CREATE})
    public Response createServiceAccount(CreateServiceAccountRequest request) {
        final String username = ServiceAccount.usernameOf(request.getName());

        try {
            useJdbiTransaction(
                    getAlpineRequest(),
                    handle -> handle.attach(ServiceAccountDao.class).create(username, request.getEmail()));
        } catch (RuntimeException e) {
            if (isUniqueConstraintViolation(e)) {
                throw new AlreadyExistsException("A user with username %s already exists".formatted(username), e);
            }

            throw e;
        }

        LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Created service account: {}", username);
        return Response.created(getUriInfo()
                        .getBaseUriBuilder()
                        .path("/service-accounts")
                        .path(request.getName())
                        .build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_READ})
    public Response getServiceAccount(String name) {
        final String username = ServiceAccount.usernameOf(name);

        final ServiceAccountDetailsRow row = withJdbiHandle(
                getAlpineRequest(),
                handle -> handle.attach(ServiceAccountDao.class).getByUsername(username));
        if (row == null) {
            throw new NotFoundException();
        }

        return Response.ok(GetServiceAccountResponse.builder()
                        .name(ServiceAccount.nameOf(row.username()))
                        .username(row.username())
                        .email(row.email())
                        .suspended(row.suspended())
                        .teams(row.teams().stream()
                                .<ServiceAccountTeam>map(team -> ServiceAccountTeam.builder()
                                        .uuid(team.uuid())
                                        .name(team.name())
                                        .build())
                                .toList())
                        .permissions(row.permissions())
                        .build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_READ})
    public Response listServiceAccounts(String q, String pageToken, Integer limit) {
        final Page<ServiceAccountRow> page = withJdbiHandle(
                getAlpineRequest(),
                handle -> handle.attach(ServiceAccountDao.class).listServiceAccounts(limit, pageToken, q));

        return Response.ok(ListServiceAccountsResponse.builder()
                        .items(page.items().stream()
                                .map(ServiceAccountsResource::convert)
                                .toList())
                        .nextPageToken(page.nextPageToken())
                        .total(convertTotalCount(page.totalCount()))
                        .build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_UPDATE})
    public Response updateServiceAccount(String name, UpdateServiceAccountRequest request) {
        final String username = ServiceAccount.usernameOf(name);

        final UpdatedServiceAccountRow updated = inJdbiTransaction(getAlpineRequest(), handle -> {
            final UpdatedServiceAccountRow row =
                    handle.attach(ServiceAccountDao.class).update(username, request.getEmail(), request.getSuspended());
            if (row != null && Boolean.TRUE.equals(request.getSuspended())) {
                sessionTokenService.deleteSessionsOfUser(handle.getConnection(), row.id(), null);
            }
            return row;
        });
        if (updated == null) {
            throw new NotFoundException();
        }

        if (updated.suspendedChanged()) {
            LOGGER.info(
                    SecurityMarkers.SECURITY_AUDIT,
                    request.getSuspended() ? "Suspended service account: {}" : "Unsuspended service account: {}",
                    username);
        }
        if (updated.emailChanged()) {
            LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Updated email of service account: {}", username);
        }

        return Response.noContent().build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_DELETE})
    public Response deleteServiceAccount(String name) {
        final String username = ServiceAccount.usernameOf(name);

        final int deleted = inJdbiTransaction(
                getAlpineRequest(),
                handle -> handle.attach(ServiceAccountDao.class).delete(username));
        if (deleted == 0) {
            throw new NotFoundException();
        }

        LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Deleted service account: {}", username);
        return Response.noContent().build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_CREATE})
    public Response createServiceAccountApiKey(String name, CreateServiceAccountApiKeyRequest request) {
        final String username = ServiceAccount.usernameOf(name);

        final Duration lifetime = request.getExpiresInDays() != null
                ? Duration.ofDays(request.getExpiresInDays())
                : API_KEY_DEFAULT_LIFETIME.compareTo(API_KEY_MAX_LIFETIME) < 0
                        ? API_KEY_DEFAULT_LIFETIME
                        : API_KEY_MAX_LIFETIME;
        if (lifetime.toDays() < 1 || lifetime.compareTo(API_KEY_MAX_LIFETIME) > 0) {
            throw new BadRequestException(
                    "The expiry must be between 1 and %d days".formatted(API_KEY_MAX_LIFETIME.toDays()));
        }
        final Instant expiresAt = Instant.now().plus(lifetime);

        try (final var qm = new QueryManager(getAlpineRequest())) {
            final ServiceAccount serviceAccount = qm.getServiceAccount(username);
            if (serviceAccount == null) {
                throw new NotFoundException();
            }
            if (serviceAccount.isSuspended()) {
                throw new ClientErrorException("The service account is suspended", Response.Status.CONFLICT);
            }

            final ApiKey apiKey = qm.createApiKey(serviceAccount, request.getComment(), Date.from(expiresAt));
            LOGGER.info(
                    SecurityMarkers.SECURITY_AUDIT,
                    "Created API key {} for service account {}, expiring at {}",
                    apiKey.getPublicId(),
                    username,
                    expiresAt);

            return Response.created(getUriInfo()
                            .getBaseUriBuilder()
                            .path("/service-accounts")
                            .path(name)
                            .path("api-keys")
                            .path(apiKey.getPublicId())
                            .build())
                    .entity(CreateServiceAccountApiKeyResponse.builder()
                            .publicId(apiKey.getPublicId())
                            .key(apiKey.getKey())
                            .expiresAt(expiresAt.toEpochMilli())
                            .build())
                    .build();
        }
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_READ})
    public Response listServiceAccountApiKeys(String name, String pageToken, Integer limit) {
        try (final var qm = new QueryManager(getAlpineRequest())) {
            final ServiceAccount serviceAccount = qm.getServiceAccount(ServiceAccount.usernameOf(name));
            if (serviceAccount == null) {
                throw new NotFoundException();
            }

            final Page<ApiKey> apiKeysPage = qm.getApiKeys(serviceAccount, pageToken, limit);

            return Response.ok(ListServiceAccountApiKeysResponse.builder()
                            .items(apiKeysPage.items().stream()
                                    .<ServiceAccountApiKey>map(apiKey -> ServiceAccountApiKey.builder()
                                            .publicId(apiKey.getPublicId())
                                            .comment(apiKey.getComment())
                                            .createdAt(
                                                    apiKey.getCreated() != null
                                                            ? apiKey.getCreated()
                                                                    .getTime()
                                                            : null)
                                            .expiresAt(
                                                    apiKey.getExpiresAt() != null
                                                            ? apiKey.getExpiresAt()
                                                                    .getTime()
                                                            : null)
                                            .lastUsedAt(
                                                    apiKey.getLastUsed() != null
                                                            ? apiKey.getLastUsed()
                                                                    .getTime()
                                                            : null)
                                            .build())
                                    .toList())
                            .nextPageToken(apiKeysPage.nextPageToken())
                            .total(convertTotalCount(apiKeysPage.totalCount()))
                            .build())
                    .build();
        }
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_DELETE})
    public Response deleteServiceAccountApiKey(String name, String publicId) {
        final String username = ServiceAccount.usernameOf(name);

        try (final var qm = new QueryManager(getAlpineRequest())) {
            qm.runInTransaction(() -> {
                final ApiKey apiKey = qm.getApiKeyByPublicId(publicId);
                if (apiKey == null
                        || apiKey.getUser() == null
                        || !username.equals(apiKey.getUser().getUsername())) {
                    throw new NotFoundException();
                }

                qm.delete(apiKey);
            });
        }

        LOGGER.info(SecurityMarkers.SECURITY_AUDIT, "Deleted API key {} of service account: {}", publicId, username);
        return Response.noContent().build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_CREATE})
    public Response createServiceAccountWorkloadIdentityBinding(
            String name, CreateWorkloadIdentityBindingRequest request) {
        final String condition = trimToNull(request.getCondition());
        if (condition != null) {
            // NB: throws when condition is invalid.
            WorkloadIdentityConditionEnv.getInstance().compile(condition);
        }

        final String username = ServiceAccount.usernameOf(name);
        final UUID bindingId = Generators.timeBasedEpochRandomGenerator().generate();

        final boolean created = inJdbiTransaction(getAlpineRequest(), handle -> {
            final WorkloadIdentityProviderRow provider =
                    handle.attach(WorkloadIdentityProviderDao.class).getByName(request.getProviderName());
            if (provider == null) {
                throw new BadRequestException(
                        "No workload identity provider named %s exists".formatted(request.getProviderName()));
            }

            if (provider.type() == WorkloadIdentityProvider.Type.SPIFFE
                    && !SpiffeTrustDomain.isValidBindingSubject(provider.issuer(), request.getSubject())) {
                throw new BadRequestException(
                        "A SPIFFE subject must be a SPIFFE ID starting with %s, or a prefix of one ending with /*"
                                .formatted(SpiffeTrustDomain.idPrefix(provider.issuer())));
            }

            return handle.attach(WorkloadIdentityBindingDao.class)
                    .create(bindingId, request.getProviderName(), username, request.getSubject(), condition);
        });
        if (!created) {
            throw new NotFoundException();
        }

        LOGGER.info(
                SecurityMarkers.SECURITY_AUDIT,
                "Bound subject {} of workload identity provider {} to service account {}",
                request.getSubject(),
                request.getProviderName(),
                username);
        return Response.created(getUriInfo()
                        .getBaseUriBuilder()
                        .path("/service-accounts")
                        .path(name)
                        .path("/workload-identity-bindings")
                        .path(bindingId.toString())
                        .build())
                .entity(CreateWorkloadIdentityBindingResponse.builder()
                        .uuid(bindingId)
                        .build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_READ})
    public Response listServiceAccountWorkloadIdentityBindings(
            String serviceAccountName, String pageToken, Integer limit) {
        final String username = ServiceAccount.usernameOf(serviceAccountName);

        final Page<WorkloadIdentityBindingRow> page = withJdbiHandle(getAlpineRequest(), handle -> {
            final var dao = handle.attach(WorkloadIdentityBindingDao.class);
            if (!dao.existsServiceAccount(username)) {
                throw new NotFoundException();
            }

            return dao.listBindings(username, limit, pageToken);
        });

        return Response.ok(ListWorkloadIdentityBindingsResponse.builder()
                        .items(page.items().stream()
                                .<WorkloadIdentityBinding>map(row -> WorkloadIdentityBinding.builder()
                                        .uuid(row.id())
                                        .providerName(row.providerName())
                                        .subject(row.subject())
                                        .condition(row.condition())
                                        .createdAt(row.createdAt().toEpochMilli())
                                        .lastUsedAt(
                                                row.lastUsedAt() != null
                                                        ? row.lastUsedAt().toEpochMilli()
                                                        : null)
                                        .build())
                                .toList())
                        .nextPageToken(page.nextPageToken())
                        .total(convertTotalCount(page.totalCount()))
                        .build())
                .build();
    }

    @Override
    @PermissionRequired({Permissions.Constants.ACCESS_MANAGEMENT, Permissions.Constants.ACCESS_MANAGEMENT_DELETE})
    public Response deleteServiceAccountWorkloadIdentityBinding(String serviceAccountName, UUID bindingId) {
        final String username = ServiceAccount.usernameOf(serviceAccountName);

        final boolean deleted = inJdbiTransaction(
                getAlpineRequest(),
                handle -> handle.attach(WorkloadIdentityBindingDao.class).delete(username, bindingId));
        if (!deleted) {
            throw new NotFoundException();
        }

        LOGGER.info(
                SecurityMarkers.SECURITY_AUDIT,
                "Deleted workload identity binding {} of service account {}",
                bindingId,
                username);
        return Response.noContent().build();
    }

    private static org.dependencytrack.api.v2.model.ServiceAccount convert(ServiceAccountRow row) {
        return org.dependencytrack.api.v2.model.ServiceAccount.builder()
                .name(ServiceAccount.nameOf(row.username()))
                .username(row.username())
                .email(row.email())
                .suspended(row.suspended())
                .build();
    }
}
