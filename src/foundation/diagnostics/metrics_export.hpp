#pragma once

// Export MetricsRegistry snapshots in standard wire formats.
//
// Prometheus: text exposition format 0.0.4 (TYPE + sample line, sanitized
// metric names, optional prefix). OpenTelemetry: OTLP/HTTP JSON with
// resourceMetrics -> scopeMetrics -> metrics, int64 values encoded as strings
// per protobuf JSON mapping. Both exporters sort by metric name so output is
// deterministic for tests and diffing.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/diagnostics/metrics.hpp"

namespace apparch::foundation {

std::string export_prometheus(
    const std::vector<MetricsRegistry::Snapshot>& snapshots,
    std::string_view prefix = {});

std::string export_prometheus(MetricsRegistry& registry,
                              std::string_view prefix = {});

std::string export_otlp_json(
    const std::vector<MetricsRegistry::Snapshot>& snapshots,
    std::string_view service_name = "apparch",
    std::string_view scope_name = "apparch",
    std::int64_t time_unix_nano = 0);

std::string export_otlp_json(MetricsRegistry& registry,
                             std::string_view service_name = "apparch",
                             std::string_view scope_name = "apparch",
                             std::int64_t time_unix_nano = 0);

}  // namespace apparch::foundation
