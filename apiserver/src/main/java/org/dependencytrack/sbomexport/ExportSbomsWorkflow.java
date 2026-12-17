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
package org.dependencytrack.sbomexport;

import org.dependencytrack.dex.api.ActivityCallOptions;
import org.dependencytrack.dex.api.ContinueAsNewOptions;
import org.dependencytrack.dex.api.RetryPolicy;
import org.dependencytrack.dex.api.Workflow;
import org.dependencytrack.dex.api.WorkflowContext;
import org.dependencytrack.dex.api.WorkflowSpec;
import org.dependencytrack.dex.api.failure.ActivityFailureException;
import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchArg;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomBatchRes;
import org.dependencytrack.proto.internal.workflow.v1.ExportSbomsArg;
import org.dependencytrack.proto.internal.workflow.v1.FinishSbomExportArg;
import org.jspecify.annotations.Nullable;

import java.time.Duration;

/// Exports the SBOMs of all projects of an SBOM export, one batch at a time.
///
/// The run continues as new after a number of batches, so that its history stays small
/// even for exports of very large portfolios.
///
/// @since 5.3.0
@WorkflowSpec(name = "export-sboms")
public final class ExportSbomsWorkflow implements Workflow<ExportSbomsArg, Void> {

    /// Shared by all runs, so that only one export runs at a time in the cluster.
    public static final String CONCURRENCY_KEY = "export-sboms";

    private static final int DEFAULT_MAX_BATCHES_PER_RUN = 50;

    private static final RetryPolicy BATCH_RETRY_POLICY = new RetryPolicy(
            /* initialDelay */ Duration.ofSeconds(5),
            /* delayMultiplier */ 2.0,
            /* randomizationFactor */ 0.3,
            /* maxDelay */ Duration.ofMinutes(1),
            /* maxAttempts */ 5);

    // Finishing must not give up quickly: an export that is never finished stays active,
    // and blocks its owner from creating another one.
    private static final RetryPolicy FINISH_RETRY_POLICY = new RetryPolicy(
            /* initialDelay */ Duration.ofSeconds(5),
            /* delayMultiplier */ 2.0,
            /* randomizationFactor */ 0.3,
            /* maxDelay */ Duration.ofMinutes(5),
            /* maxAttempts */ 20);

    private final int maxBatchesPerRun;

    public ExportSbomsWorkflow() {
        this(DEFAULT_MAX_BATCHES_PER_RUN);
    }

    ExportSbomsWorkflow(int maxBatchesPerRun) {
        this.maxBatchesPerRun = maxBatchesPerRun;
    }

    public static String workflowInstanceId(String exportId) {
        return "export-sboms:" + exportId;
    }

    @Override
    public @Nullable Void execute(WorkflowContext<@Nullable ExportSbomsArg> ctx, @Nullable ExportSbomsArg arg)
            throws Exception {
        if (arg == null) {
            throw new TerminalApplicationFailureException("No argument provided");
        }

        long afterProjectId = arg.getAfterProjectId();
        for (int i = 0; i < maxBatchesPerRun; i++) {
            final ExportSbomBatchRes batchResult;
            try {
                batchResult = ctx.activity(ExportSbomBatchActivity.class)
                        .call(new ActivityCallOptions<ExportSbomBatchArg>()
                                .withRetryPolicy(BATCH_RETRY_POLICY)
                                .withArgument(ExportSbomBatchArg.newBuilder()
                                        .setExportId(arg.getExportId())
                                        .setAfterProjectId(afterProjectId)
                                        .build()))
                        .await();
            } catch (ActivityFailureException e) {
                ctx.logger().warn("Exporting a batch of SBOMs failed", e);
                finish(ctx, arg.getExportId(), "An unexpected error occurred. See the server logs for details.");
                return null;
            }

            if (batchResult == null || !batchResult.getHasMore()) {
                finish(ctx, arg.getExportId(), null);
                return null;
            }
            afterProjectId = batchResult.getLastProjectId();
        }

        ctx.continueAsNew(new ContinueAsNewOptions<ExportSbomsArg>()
                .withArgument(arg.toBuilder().setAfterProjectId(afterProjectId).build()));
        return null;
    }

    private static void finish(
            WorkflowContext<@Nullable ExportSbomsArg> ctx, String exportId, @Nullable String failureReason) {
        final FinishSbomExportArg.Builder finishArg =
                FinishSbomExportArg.newBuilder().setExportId(exportId);
        if (failureReason != null) {
            finishArg.setFailureReason(failureReason);
        }

        ctx.activity(FinishSbomExportActivity.class)
                .call(new ActivityCallOptions<FinishSbomExportArg>()
                        .withRetryPolicy(FINISH_RETRY_POLICY)
                        .withArgument(finishArg.build()))
                .await();
    }
}
