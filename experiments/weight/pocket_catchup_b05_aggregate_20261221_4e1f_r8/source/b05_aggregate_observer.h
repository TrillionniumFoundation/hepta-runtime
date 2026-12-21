// Copyright 2026 Muvon Un Limited
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Const observation at the already-selected B05 return. No file or network I/O.
#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <ostream>
#include <stdexcept>
#include <vector>

inline constexpr const char* HEPTA_B05_EXECUTION_CLASSES[] = {
    "SERVICE_EPOCH", "CONNECTION_EPOCH", "SESSION", "ACCOUNT", "STRATEGY",
    "EXECUTION_DOMAIN", "INSTRUMENT", "EMPTY_EXECUTION_ID", "NONFINITE_QUANTITY",
    "NONPOSITIVE_QUANTITY", "QUANTITY_ABOVE_REQUEST", "NONFINITE_PRICE",
    "NONPOSITIVE_PRICE", "PASSED_INITIAL_FILTER"};
inline constexpr const char* HEPTA_B05_STATUS_CLASSES[] = {
    "PendingSubmit", "ApiPending", "PreSubmitted", "Submitted", "PendingCancel",
    "Cancelled", "ApiCancelled", "Filled", "Inactive", "OTHER"};

struct HeptaB05Aggregate {
    bool observed = false;
    bool partition_checks_passed = false;
    std::uint64_t submitted = 0, accepted = 0, completed_set = 0;
    std::uint64_t zero_fill_set = 0, economic_set = 0, unfinished = 0;
    // These four accepted-order categories are mutually exclusive.
    std::array<std::uint64_t, 4> closure_partition{};
    std::uint64_t unfinished_with_economic_evidence = 0;
    std::uint64_t execution_callbacks = 0, execution_callbacks_outside_unfinished = 0;
    std::uint64_t status_callbacks = 0, status_callbacks_outside_unfinished = 0;
    std::array<std::uint64_t, 14> execution_first_failure{};
    std::array<std::uint64_t, 10> status_event_partition{};
    // Per-order presence can overlap across categories; these are not a partition.
    std::array<std::uint64_t, 10> status_order_presence{};
    std::uint64_t orders_with_execution = 0, orders_with_initial_filter_pass = 0;
    std::uint64_t orders_with_partial_quantity_after_initial_filter = 0;
    std::uint64_t orders_with_full_quantity_after_initial_filter = 0;
    std::uint64_t orders_with_status = 0;
    std::uint64_t partial_quantity_execution_events = 0;
    std::uint64_t full_quantity_execution_events = 0;
};
inline thread_local HeptaB05Aggregate hepta_b05_aggregate;

// Fixed 64-bit radix trie: at most 64 edge operations per inserted or queried
// order. Unlike hash tables, its bound does not assume a collision distribution.
class HeptaB05OrderIndex {
    static constexpr std::uint32_t missing = std::numeric_limits<std::uint32_t>::max();
    struct Node { std::array<std::uint32_t, 2> next{missing, missing}; std::uint32_t slot = missing; };
    std::vector<Node> nodes{Node{}};
public:
    void insert(long order, std::uint32_t slot) {
        static_assert(sizeof(long) == sizeof(std::uint64_t), "pinned Linux 64-bit order ABI");
        if (order < 0 || slot >= 65536) throw std::runtime_error("B05_INDEX_SCOPE");
        const auto word = static_cast<std::uint64_t>(order);
        std::uint32_t at = 0;
        for (int shift = 63; shift >= 0; --shift) {
            const unsigned bit = static_cast<unsigned>((word >> shift) & 1U);
            std::uint32_t next = nodes[at].next[bit];
            if (next == missing) {
                if (nodes.size() >= 1U + 64U * 65536U) throw std::runtime_error("B05_INDEX_BOUND");
                next = static_cast<std::uint32_t>(nodes.size());
                nodes[at].next[bit] = next;
                nodes.push_back(Node{});
            }
            at = next;
        }
        if (nodes[at].slot != missing) throw std::runtime_error("B05_INDEX_DUPLICATE");
        nodes[at].slot = slot;
    }
    std::uint32_t find(long order) const {
        if (order < 0) return missing;
        const auto word = static_cast<std::uint64_t>(order);
        std::uint32_t at = 0;
        for (int shift = 63; shift >= 0; --shift) {
            at = nodes[at].next[static_cast<unsigned>((word >> shift) & 1U)];
            if (at == missing) return missing;
        }
        return nodes[at].slot;
    }
    static constexpr std::uint32_t absent() { return missing; }
};

template<class Identity>
unsigned HeptaB05ExecutionFirstFailure(const OmsJournalEvent& event,
                                      const Identity& identity,
                                      const IbPaperFxCashRestartCatchUpContext& context) {
    // Exact left-to-right atomic predicates of the original execution filter.
    if (event.brokerServiceEpoch != identity.serviceEpoch) return 0;
    if (event.brokerConnectionEpoch != identity.connectionEpoch) return 1;
    if (event.traceId != identity.sessionId) return 2;
    if (event.account != context.account) return 3;
    if (event.strategy != "agent-native") return 4;
    if (event.executionDomain != identity.executionDomain) return 5;
    if (event.instrument != identity.instrument) return 6;
    if (event.brokerExecutionId.empty()) return 7;
    if (!std::isfinite(event.qty)) return 8;
    if (event.qty <= 0.0) return 9;
    if (event.qty > identity.quantity) return 10;
    if (!std::isfinite(event.price)) return 11;
    if (event.price <= 0.0) return 12;
    return 13;
}

template<class Identity>
void HeptaObserveB05(const std::map<long, Identity>& submitted,
                    const std::set<long>& completed,
                    const std::set<long>& economic,
                    const std::set<long>& zeroFill,
                    const std::vector<const OmsJournalEvent*>& executions,
                    const std::vector<const OmsJournalEvent*>& statuses,
                    const IbPaperFxCashRestartCatchUpContext& context) {
    if (hepta_b05_aggregate.observed || submitted.size() > 65536 ||
        executions.size() > 65536 || statuses.size() > 65536)
        throw std::runtime_error("B05_OBSERVER_SCOPE");
    HeptaB05Aggregate result;
    struct Presence {
        const Identity* identity;
        bool execution = false, passed = false, partial = false, full = false;
        std::uint16_t status_mask = 0;
    };
    std::vector<Presence> records;
    records.reserve(submitted.size());
    HeptaB05OrderIndex index;
    result.submitted = submitted.size();
    result.completed_set = completed.size();
    result.zero_fill_set = zeroFill.size();
    result.economic_set = economic.size();
    // Sorted set iterators avoid repeated logarithmic membership searches.
    auto c = completed.begin(), z = zeroFill.begin(), e = economic.begin();
    for (const auto& item : submitted) {
        while (c != completed.end() && *c < item.first) ++c;
        while (z != zeroFill.end() && *z < item.first) ++z;
        while (e != economic.end() && *e < item.first) ++e;
        if (!item.second.accepted) continue;
        ++result.accepted;
        const bool done = c != completed.end() && *c == item.first;
        const bool cancelled = z != zeroFill.end() && *z == item.first;
        const unsigned closure = done ? (cancelled ? 2U : 0U) : (cancelled ? 1U : 3U);
        ++result.closure_partition[closure];
        if (done || cancelled) continue;
        index.insert(item.first, static_cast<std::uint32_t>(records.size()));
        records.push_back(Presence{&item.second});
        if (e != economic.end() && *e == item.first) ++result.unfinished_with_economic_evidence;
    }
    result.unfinished = records.size();
    for (const OmsJournalEvent* pointer : executions) {
        ++result.execution_callbacks;
        if (!pointer) throw std::runtime_error("B05_NULL_EVENT");
        const auto slot = index.find(pointer->orderId);
        if (slot == HeptaB05OrderIndex::absent()) { ++result.execution_callbacks_outside_unfinished; continue; }
        auto& record = records[slot];
        record.execution = true;
        const unsigned category = HeptaB05ExecutionFirstFailure(*pointer, *record.identity, context);
        ++result.execution_first_failure[category];
        if (category == 13) {
            record.passed = true;
            if (pointer->qty < record.identity->quantity) {
                record.partial = true; ++result.partial_quantity_execution_events;
            } else {
                record.full = true; ++result.full_quantity_execution_events;
            }
        }
    }
    for (const OmsJournalEvent* pointer : statuses) {
        ++result.status_callbacks;
        if (!pointer) throw std::runtime_error("B05_NULL_EVENT");
        const auto slot = index.find(pointer->orderId);
        if (slot == HeptaB05OrderIndex::absent()) { ++result.status_callbacks_outside_unfinished; continue; }
        unsigned category = 9;
        for (unsigned i = 0; i < 9; ++i)
            if (pointer->status == HEPTA_B05_STATUS_CLASSES[i]) { category = i; break; }
        ++result.status_event_partition[category];
        records[slot].status_mask |= static_cast<std::uint16_t>(1U << category);
    }
    for (const auto& record : records) {
        result.orders_with_execution += record.execution;
        result.orders_with_initial_filter_pass += record.passed;
        result.orders_with_partial_quantity_after_initial_filter += record.partial;
        result.orders_with_full_quantity_after_initial_filter += record.full;
        result.orders_with_status += record.status_mask != 0;
        for (unsigned i = 0; i < 10; ++i)
            result.status_order_presence[i] += (record.status_mask & (1U << i)) != 0;
    }
    std::uint64_t closureSum = 0, executionSum = 0, statusSum = 0;
    for (auto n : result.closure_partition) closureSum += n;
    for (auto n : result.execution_first_failure) executionSum += n;
    for (auto n : result.status_event_partition) statusSum += n;
    if (result.unfinished == 0 || closureSum != result.accepted ||
        result.closure_partition[3] != result.unfinished ||
        executionSum + result.execution_callbacks_outside_unfinished != result.execution_callbacks ||
        statusSum + result.status_callbacks_outside_unfinished != result.status_callbacks ||
        result.partial_quantity_execution_events + result.full_quantity_execution_events != result.execution_first_failure[13] ||
        result.unfinished_with_economic_evidence > result.unfinished)
        throw std::runtime_error("B05_PARTITION_MISMATCH");
    result.observed = true;
    result.partition_checks_passed = true;
    hepta_b05_aggregate = result;
}

template<std::size_t N>
void HeptaB05CountObject(std::ostream& out, const char* const (&names)[N],
                        const std::array<std::uint64_t, N>& counts) {
    out << '{';
    for (std::size_t i = 0; i < N; ++i) { if (i) out << ','; out << '"' << names[i] << "\":" << counts[i]; }
    out << '}';
}

inline void HeptaOutputB05Aggregate(std::ostream& out) {
    const auto& r = hepta_b05_aggregate;
    if (!r.observed || !r.partition_checks_passed) throw std::runtime_error("B05_NOT_OBSERVED");
    out << "{\"schema\":\"hepta.catchup.b05-aggregate.v1\",\"observed\":true,\"partition_checks_passed\":true"
        << ",\"submitted\":" << r.submitted << ",\"accepted\":" << r.accepted
        << ",\"completed_set\":" << r.completed_set << ",\"zero_fill_set\":" << r.zero_fill_set
        << ",\"economic_set\":" << r.economic_set << ",\"unfinished_accepted\":" << r.unfinished
        << ",\"accepted_closure_partition\":{\"completed_only\":" << r.closure_partition[0]
        << ",\"zero_fill_only\":" << r.closure_partition[1] << ",\"both\":" << r.closure_partition[2]
        << ",\"unfinished\":" << r.closure_partition[3] << '}'
        << ",\"unfinished_economic_partition\":{\"present\":" << r.unfinished_with_economic_evidence
        << ",\"absent\":" << (r.unfinished-r.unfinished_with_economic_evidence) << '}'
        << ",\"execution_callbacks\":" << r.execution_callbacks
        << ",\"execution_callbacks_outside_unfinished\":" << r.execution_callbacks_outside_unfinished
        << ",\"execution_first_failure_partition\":";
    HeptaB05CountObject(out, HEPTA_B05_EXECUTION_CLASSES, r.execution_first_failure);
    out << ",\"status_callbacks\":" << r.status_callbacks
        << ",\"status_callbacks_outside_unfinished\":" << r.status_callbacks_outside_unfinished
        << ",\"status_event_partition\":";
    HeptaB05CountObject(out, HEPTA_B05_STATUS_CLASSES, r.status_event_partition);
    out << ",\"overlapping_status_order_presence\":";
    HeptaB05CountObject(out, HEPTA_B05_STATUS_CLASSES, r.status_order_presence);
    out << ",\"overlapping_unfinished_order_presence\":{\"execution_callback\":" << r.orders_with_execution
        << ",\"initial_filter_pass\":" << r.orders_with_initial_filter_pass
        << ",\"partial_quantity_after_initial_filter\":" << r.orders_with_partial_quantity_after_initial_filter
        << ",\"full_quantity_after_initial_filter\":" << r.orders_with_full_quantity_after_initial_filter
        << ",\"status_callback\":" << r.orders_with_status << '}'
        << ",\"initial_filter_pass_quantity_partition\":{\"partial\":" << r.partial_quantity_execution_events
        << ",\"full\":" << r.full_quantity_execution_events << '}'
        << ",\"live_financial_reads\":0,\"broker_calls\":0,\"production_writes\":0}\n";
}
