#include "foundation/diagnostics/metrics_export.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "foundation/text/json.hpp"

namespace apparch::foundation {

namespace {

std::string sanitize_metric_name(std::string_view name) {
  std::string out;
  out.reserve(name.size() + 1U);
  for (const char ch : name) {
    const unsigned char byte = static_cast<unsigned char>(ch);
    if (std::isalnum(byte) != 0 || ch == '_' || ch == ':') {
      out.push_back(ch);
    } else {
      out.push_back('_');
    }
  }
  if (out.empty()) out = "unnamed";
  const unsigned char first = static_cast<unsigned char>(out.front());
  if (std::isdigit(first) != 0) out.insert(out.begin(), '_');
  return out;
}

std::vector<MetricsRegistry::Snapshot> sorted_snapshots(
    const std::vector<MetricsRegistry::Snapshot>& snapshots) {
  std::vector<MetricsRegistry::Snapshot> sorted = snapshots;
  std::sort(sorted.begin(), sorted.end(),
            [](const MetricsRegistry::Snapshot& left,
               const MetricsRegistry::Snapshot& right) {
              if (left.name != right.name) return left.name < right.name;
              if (left.labels.size() != right.labels.size()) {
                return left.labels.size() < right.labels.size();
              }
              for (std::size_t i = 0; i < left.labels.size(); ++i) {
                if (left.labels[i].key != right.labels[i].key) {
                  return left.labels[i].key < right.labels[i].key;
                }
                if (left.labels[i].value != right.labels[i].value) {
                  return left.labels[i].value < right.labels[i].value;
                }
              }
              return false;
            });
  return sorted;
}

// Escapes a label value for the Prometheus text format: backslash, double
// quote and newline must be escaped so the sample stays parseable.
std::string escape_label_value(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const char ch : value) {
    if (ch == '\\' || ch == '"') {
      out.push_back('\\');
      out.push_back(ch);
    } else if (ch == '\n') {
      out += "\\n";
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

std::string labels_suffix(const MetricLabels& labels) {
  std::string out = "{";
  bool first = true;
  for (const MetricLabel& label : labels) {
    if (!first) out += ',';
    first = false;
    out += sanitize_metric_name(label.key);
    out += "=\"";
    out += escape_label_value(label.value);
    out += '"';
  }
  out.push_back('}');
  return out;
}

std::string prefixed_name(const MetricsRegistry::Snapshot& snapshot,
                          std::string_view prefix) {
  std::string name = sanitize_metric_name(snapshot.name);
  if (!prefix.empty()) {
    return sanitize_metric_name(prefix) + "_" + name;
  }
  return name;
}

std::int64_t current_unix_nano() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

std::string export_prometheus(
    const std::vector<MetricsRegistry::Snapshot>& snapshots,
    std::string_view prefix) {
  std::string output;
  std::string last_name;
  bool have_last = false;
  for (const MetricsRegistry::Snapshot& snapshot : sorted_snapshots(snapshots)) {
    const std::string name = prefixed_name(snapshot, prefix);
    if (!have_last || name != last_name) {
      // HELP/TYPE describe the metric family; emit them once per name even
      // when several label combinations share it.
      output += "# HELP ";
      output += name;
      output += " Metrics exported by apparch.\n";
      output += "# TYPE ";
      output += name;
      output += snapshot.kind == MetricKind::kCounter ? " counter\n" : " gauge\n";
      last_name = name;
      have_last = true;
    }
    output += name;
    if (!snapshot.labels.empty()) output += labels_suffix(snapshot.labels);
    output += ' ';
    output += std::to_string(snapshot.value);
    output += '\n';
  }
  return output;
}

std::string export_prometheus(MetricsRegistry& registry, std::string_view prefix) {
  return export_prometheus(registry.snapshot(), prefix);
}

std::string export_otlp_json(
    const std::vector<MetricsRegistry::Snapshot>& snapshots,
    std::string_view service_name, std::string_view scope_name,
    std::int64_t time_unix_nano) {
  const std::int64_t timestamp =
      time_unix_nano > 0 ? time_unix_nano : current_unix_nano();
  const std::string time_text = std::to_string(timestamp);

  JsonValue resource = JsonValue::object();
  JsonValue resource_attributes = JsonValue::array();
  if (!service_name.empty()) {
    JsonValue attribute = JsonValue::object();
    attribute.set("key", JsonValue("service.name"));
    JsonValue value = JsonValue::object();
    value.set("stringValue", JsonValue(std::string(service_name)));
    attribute.set("value", std::move(value));
    resource_attributes.push_back(std::move(attribute));
  }
  resource.set("attributes", std::move(resource_attributes));

  JsonValue scope = JsonValue::object();
  scope.set("name", JsonValue(std::string(scope_name)));

  JsonValue metrics = JsonValue::array();
  for (const MetricsRegistry::Snapshot& snapshot : sorted_snapshots(snapshots)) {
    JsonValue metric = JsonValue::object();
    metric.set("name", JsonValue(snapshot.name));

    JsonValue point = JsonValue::object();
    point.set("timeUnixNano", JsonValue(time_text));
    point.set("asInt", JsonValue(std::to_string(snapshot.value)));
    JsonValue attributes = JsonValue::array();
    for (const MetricLabel& label : snapshot.labels) {
      JsonValue attribute = JsonValue::object();
      attribute.set("key", JsonValue(label.key));
      JsonValue value = JsonValue::object();
      value.set("stringValue", JsonValue(label.value));
      attribute.set("value", std::move(value));
      attributes.push_back(std::move(attribute));
    }
    point.set("attributes", std::move(attributes));
    JsonValue points = JsonValue::array();
    points.push_back(std::move(point));

    if (snapshot.kind == MetricKind::kCounter) {
      JsonValue sum = JsonValue::object();
      sum.set("dataPoints", std::move(points));
      sum.set("aggregationTemporality", JsonValue(2));  // cumulative
      sum.set("isMonotonic", JsonValue(true));
      metric.set("sum", std::move(sum));
    } else {
      JsonValue gauge = JsonValue::object();
      gauge.set("dataPoints", std::move(points));
      metric.set("gauge", std::move(gauge));
    }
    metrics.push_back(std::move(metric));
  }

  JsonValue scope_metric = JsonValue::object();
  scope_metric.set("scope", std::move(scope));
  scope_metric.set("metrics", std::move(metrics));
  JsonValue scope_metrics = JsonValue::array();
  scope_metrics.push_back(std::move(scope_metric));

  JsonValue resource_metric = JsonValue::object();
  resource_metric.set("resource", std::move(resource));
  resource_metric.set("scopeMetrics", std::move(scope_metrics));
  JsonValue resource_metrics = JsonValue::array();
  resource_metrics.push_back(std::move(resource_metric));

  JsonValue root = JsonValue::object();
  root.set("resourceMetrics", std::move(resource_metrics));
  return root.dump();
}

std::string export_otlp_json(MetricsRegistry& registry,
                             std::string_view service_name,
                             std::string_view scope_name,
                             std::int64_t time_unix_nano) {
  return export_otlp_json(registry.snapshot(), service_name, scope_name,
                          time_unix_nano);
}

}  // namespace apparch::foundation
