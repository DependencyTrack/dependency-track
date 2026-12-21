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
package org.dependencytrack.vulndatasource.nvd;

import io.github.jeremylong.openvulnerability.client.nvd.CpeMatch;
import org.dependencytrack.vulndatasource.nvd.VersionIntervals.Bound;
import org.dependencytrack.vulndatasource.nvd.VersionIntervals.Interval;
import org.jspecify.annotations.Nullable;
import us.springett.parsers.cpe.Cpe;
import us.springett.parsers.cpe.CpeParser;
import us.springett.parsers.cpe.exceptions.CpeParsingException;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/// Narrows NIST CPE matches to the versions that the CNA also marks as affected.
final class CnaCpeMatchNarrower {

    private CnaCpeMatchNarrower() {}

    static List<CpeMatch> narrow(NvdCveItem cve, List<CpeMatch> nistMatches) {
        if (nistMatches.isEmpty()) {
            return List.of();
        }

        final List<CnaAffected.Product> cnaProducts = cve.cnaProducts();
        if (cnaProducts.isEmpty()) {
            return List.copyOf(nistMatches);
        }

        final Map<String, Set<String>> nistProductsByVendor = nistProductsByVendor(nistMatches);
        final var result = new ArrayList<CpeMatch>(nistMatches.size());
        for (final CpeMatch nistMatch : nistMatches) {
            result.addAll(narrowMatch(cve.getId(), nistMatch, cnaProducts, nistProductsByVendor));
        }
        return List.copyOf(result);
    }

    private static List<CpeMatch> narrowMatch(
            String cveId,
            CpeMatch nistMatch,
            List<CnaAffected.Product> cnaProducts,
            Map<String, Set<String>> nistProductsByVendor) {
        final Cpe cpe = parseCpe(nistMatch.getCriteria());
        if (cpe == null || "-".equals(cpe.getVersion())) {
            return List.of(nistMatch);
        }

        final CnaAffected.Product cnaProduct = findCnaProduct(cpe, cnaProducts, nistProductsByVendor);
        if (cnaProduct == null) {
            return List.of(nistMatch);
        }

        final List<Interval> cnaIntervals = CnaVersionInterpreter.affectedIntervals(cnaProduct);
        if (cnaIntervals.isEmpty()) {
            return List.of(nistMatch);
        }

        final Interval nistInterval = toInterval(cpe, nistMatch);
        final List<Interval> narrowed = VersionIntervals.intersect(cnaIntervals, nistInterval);
        if (narrowed.isEmpty()) {
            return List.of(nistMatch);
        }

        final var replacements = new ArrayList<CpeMatch>(narrowed.size());
        for (final Interval interval : narrowed) {
            final CpeMatch replacement = CnaCpeMatchExtractor.toCpeMatch(cveId, cpe, interval);
            if (replacement != null) {
                replacements.add(replacement);
            }
        }
        return replacements.isEmpty() ? List.of(nistMatch) : replacements;
    }

    private static CnaAffected.@Nullable Product findCnaProduct(
            Cpe nistCpe, List<CnaAffected.Product> cnaProducts, Map<String, Set<String>> nistProductsByVendor) {
        final List<CnaAffected.Product> direct = findDirectProducts(nistCpe, cnaProducts);
        if (direct.size() == 1) {
            return direct.getFirst();
        }
        if (direct.size() > 1) {
            return null;
        }
        return findBorrowedProduct(nistCpe.getVendor().toLowerCase(Locale.ROOT), cnaProducts, nistProductsByVendor);
    }

    private static List<CnaAffected.Product> findDirectProducts(Cpe nistCpe, List<CnaAffected.Product> cnaProducts) {
        final var matches = new ArrayList<CnaAffected.Product>();
        for (final CnaAffected.Product product : cnaProducts) {
            if (hasMatchingWildcardCpe(product, nistCpe)) {
                matches.add(product);
            }
        }
        return matches;
    }

    private static boolean hasMatchingWildcardCpe(CnaAffected.Product product, Cpe nistCpe) {
        final List<String> cpes = product.cpes();
        if (cpes == null || cpes.isEmpty()) {
            return false;
        }
        for (final String rawCpe : cpes) {
            final Cpe cnaCpe = parseCpe(rawCpe);
            if (cnaCpe != null
                    && "*".equals(cnaCpe.getVersion())
                    && cnaCpe.getVendor().equalsIgnoreCase(nistCpe.getVendor())
                    && cnaCpe.getProduct().equalsIgnoreCase(nistCpe.getProduct())) {
                return true;
            }
        }
        return false;
    }

    private static CnaAffected.@Nullable Product findBorrowedProduct(
            String nistVendor, List<CnaAffected.Product> cnaProducts, Map<String, Set<String>> nistProductsByVendor) {
        if (nistProductsByVendor.getOrDefault(nistVendor, Set.of()).size() != 1) {
            return null;
        }

        CnaAffected.Product candidate = null;
        for (final CnaAffected.Product product : cnaProducts) {
            if (!isUsableWithoutCpesForVendor(product, nistVendor)) {
                continue;
            }
            if (candidate != null) {
                return null;
            }
            candidate = product;
        }
        return candidate;
    }

    private static boolean isUsableWithoutCpesForVendor(CnaAffected.Product product, String nistVendor) {
        final List<String> cpes = product.cpes();
        if (cpes != null && !cpes.isEmpty()) {
            return false;
        }
        final String vendor = product.vendor();
        if (vendor == null || !nistVendor.equals(normalizeVendor(vendor))) {
            return false;
        }
        return !CnaVersionInterpreter.affectedIntervals(product).isEmpty();
    }

    private static Map<String, Set<String>> nistProductsByVendor(List<CpeMatch> nistMatches) {
        final var byVendor = new HashMap<String, Set<String>>();
        for (final CpeMatch match : nistMatches) {
            final Cpe cpe = parseCpe(match.getCriteria());
            if (cpe == null) {
                continue;
            }
            final String vendor = cpe.getVendor().toLowerCase(Locale.ROOT);
            final String product = cpe.getProduct().toLowerCase(Locale.ROOT);
            byVendor.computeIfAbsent(vendor, _ -> new HashSet<>()).add(product);
        }
        return byVendor;
    }

    private static Interval toInterval(Cpe cpe, CpeMatch match) {
        final Bound lower;
        if (match.getVersionStartIncluding() != null) {
            lower = new Bound(match.getVersionStartIncluding(), true);
        } else if (match.getVersionStartExcluding() != null) {
            lower = new Bound(match.getVersionStartExcluding(), false);
        } else {
            lower = null;
        }

        final Bound upper;
        if (match.getVersionEndIncluding() != null) {
            upper = new Bound(match.getVersionEndIncluding(), true);
        } else if (match.getVersionEndExcluding() != null) {
            upper = new Bound(match.getVersionEndExcluding(), false);
        } else {
            upper = null;
        }

        if (lower == null && upper == null && !"*".equals(cpe.getVersion())) {
            final var exact = new Bound(cpe.getVersion(), true);
            return new Interval(exact, exact);
        }
        return new Interval(lower, upper);
    }

    private static String normalizeVendor(String vendor) {
        return vendor.toLowerCase(Locale.ROOT).replace(' ', '_');
    }

    private static @Nullable Cpe parseCpe(String rawCpe) {
        try {
            return CpeParser.parse(rawCpe);
        } catch (CpeParsingException e) {
            return null;
        }
    }
}
