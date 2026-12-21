// Prometheus and OpenTelemetry metrics export tests. Separate translation unit
// to keep the main diagnostics suite small.
#include "foundation/diagnostics/metrics_export.hpp"

#include <algorithm>
#include <cstdint>
#include <string>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/json.hpp"

namespace {

using apparch::foundation::JsonValue;
using apparch::foundation::MetricLabels;
using apparch::foundation::MetricsRegistry;

}  // namespace

APPARCH_TEST_CASE("Prometheus export emits sanitized typed samples") {
  MetricsRegistry registry;
  registry.increment("http_requests", 5);
  registry.set("queue-depth", 10);
  registry.set("9lives", -2);
  const std::string text =
      apparch::foundation::export_prometheus(registry, "apparch");
  APPARCH_CHECK(text.find("# TYPE apparch_http_requests counter\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("apparch_http_requests 5\n") != std::string::npos);
  APPARCH_CHECK(text.find("# TYPE apparch_queue_depth gauge\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("apparch_queue_depth 10\n") != std::string::npos);
  APPARCH_CHECK(text.find("# TYPE apparch__9lives gauge\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("apparch__9lives -2\n") != std::string::npos);

  MetricsRegistry empty;
  APPARCH_CHECK(apparch::foundation::export_prometheus(empty).empty());
}

APPARCH_TEST_CASE("OTLP JSON export carries resource, scope and typed points") {
  MetricsRegistry registry;
  registry.increment("http_requests", 5);
  registry.set("queue-depth", 10);
  const std::string json = apparch::foundation::export_otlp_json(
      registry, "svc", "scope", 123456789);
  auto parsed = JsonValue::parse(json);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  const JsonValue& root = parsed.value();
  const JsonValue& resource_metric = root["resourceMetrics"][0];
  APPARCH_CHECK_EQ(resource_metric["resource"]["attributes"][0]["key"].as_string(),
                   std::string("service.name"));
  APPARCH_CHECK_EQ(
      resource_metric["resource"]["attributes"][0]["value"]["stringValue"]
          .as_string(),
      std::string("svc"));
  const JsonValue& scope_metric = resource_metric["scopeMetrics"][0];
  APPARCH_CHECK_EQ(scope_metric["scope"]["name"].as_string(),
                   std::string("scope"));
  const JsonValue& metrics = scope_metric["metrics"];
  APPARCH_CHECK_EQ(metrics.size(), std::size_t{2});

  bool saw_counter = false;
  bool saw_gauge = false;
  for (std::size_t i = 0; i < metrics.size(); ++i) {
    const JsonValue& metric = metrics[i];
    const std::string name = metric["name"].as_string();
    if (name == "http_requests") {
      saw_counter = true;
      APPARCH_CHECK(metric.contains("sum"));
      APPARCH_CHECK_EQ(metric["sum"]["isMonotonic"].as_bool(), true);
      APPARCH_CHECK_EQ(metric["sum"]["aggregationTemporality"].as_int(), 2);
      const JsonValue& point = metric["sum"]["dataPoints"][0];
      APPARCH_CHECK_EQ(point["timeUnixNano"].as_string(),
                       std::string("123456789"));
      APPARCH_CHECK_EQ(point["asInt"].as_string(), std::string("5"));
    } else if (name == "queue-depth") {
      saw_gauge = true;
      APPARCH_CHECK(metric.contains("gauge"));
      const JsonValue& point = metric["gauge"]["dataPoints"][0];
      APPARCH_CHECK_EQ(point["asInt"].as_string(), std::string("10"));
    }
  }
  APPARCH_CHECK(saw_counter);
  APPARCH_CHECK(saw_gauge);
}

APPARCH_TEST_CASE("labelled metrics export dimensions and deterministic order") {
  using apparch::foundation::MetricLabel;
  MetricsRegistry registry;
  registry.increment("http_requests_total",
                     {{"method", "GET"}, {"status", "200"}}, 3);
  registry.increment("http_requests_total",
                     {{"status", "500"}, {"method", "GET"}}, 1);
  registry.increment("http_requests_total",
                     {{"method", "POST"}, {"status", "200"}}, 2);

  const auto snapshot = registry.snapshot();
  APPARCH_CHECK_EQ(snapshot.size(), std::size_t{3});
  APPARCH_CHECK_EQ(registry.get("http_requests_total",
                                {{"method", "GET"}, {"status", "200"}}),
                   3);

  const std::string text = apparch::foundation::export_prometheus(registry);
  APPARCH_CHECK(text.find("# HELP http_requests_total") != std::string::npos);
  APPARCH_CHECK_EQ(std::count(text.begin(), text.end(), '#'),
                   2);  // one HELP + one TYPE, not one pair per label set
  APPARCH_CHECK(text.find("http_requests_total{method=\"GET\",status=\"200\"} 3\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("http_requests_total{method=\"GET\",status=\"500\"} 1\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("http_requests_total{method=\"POST\",status=\"200\"} 2\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("http_requests_total{status=\"200\",method=\"GET\"}") ==
                std::string::npos);  // sorted by key

  const std::string json =
      apparch::foundation::export_otlp_json(registry, "svc", "scope", 1);
  auto parsed = JsonValue::parse(json);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  const JsonValue& metrics =
      parsed.value()["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
  APPARCH_CHECK_EQ(metrics.size(), std::size_t{3});
  const JsonValue& point = metrics[0]["sum"]["dataPoints"][0];
  APPARCH_CHECK_EQ(point["attributes"][0]["key"].as_string(),
                   std::string("method"));
  APPARCH_CHECK_EQ(point["attributes"][0]["value"]["stringValue"].as_string(),
                   std::string("GET"));
  APPARCH_CHECK_EQ(point["attributes"][1]["key"].as_string(),
                   std::string("status"));

  // get() on an unseen label set returns 0 but creates a distinct series.
  APPARCH_CHECK_EQ(registry.get("http_requests_total",
                                {{"status", "404"}, {"method", "GET"}}),
                   0);
  APPARCH_CHECK_EQ(registry.snapshot().size(), std::size_t{4});
}

APPARCH_TEST_CASE("label values are escaped in Prometheus output") {
  MetricsRegistry registry;
  registry.increment("events", {{"path", "a\"b\\c\n"}}, 1);
  const std::string text = apparch::foundation::export_prometheus(registry);
  APPARCH_CHECK(text.find("path=\"a\\\"b\\\\c\\n\"") != std::string::npos);
}

APPARCH_TEST_CASE("OTLP export handles an empty registry") {
  MetricsRegistry registry;
  const std::string json =
      apparch::foundation::export_otlp_json(registry, "svc", "scope", 1);
  auto parsed = JsonValue::parse(json);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  const JsonValue& metrics =
      parsed.value()["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
  APPARCH_CHECK(metrics.is_array());
  APPARCH_CHECK_EQ(metrics.size(), std::size_t{0});
}

APPARCH_TEST_CASE("Prometheus export emits histogram buckets sum and count") {
  MetricsRegistry registry;
  registry.define_buckets("request_duration", {}, {0.1, 0.5, 1.0});
  registry.observe("request_duration", 0.05);
  registry.observe("request_duration", 0.3);
  registry.observe("request_duration", 2.0);
  const std::string text = apparch::foundation::export_prometheus(registry);
  APPARCH_CHECK(text.find("# TYPE request_duration histogram\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("request_duration_bucket{le=\"0.1\"} 1\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("request_duration_bucket{le=\"0.5\"} 2\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("request_duration_bucket{le=\"1\"} 2\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("request_duration_bucket{le=\"+Inf\"} 3\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("request_duration_count 3\n") != std::string::npos);
  APPARCH_CHECK(text.find("request_duration_sum 2.35\n") !=
                std::string::npos);
}

APPARCH_TEST_CASE("Prometheus export emits summary quantiles") {
  MetricsRegistry registry;
  registry.define_buckets("payload_bytes", {}, {100.0, 1000.0, 10000.0});
  registry.observe("payload_bytes", 50.0, true);
  registry.observe("payload_bytes", 500.0, true);
  const std::string text = apparch::foundation::export_prometheus(registry);
  APPARCH_CHECK(text.find("# TYPE payload_bytes summary\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("payload_bytes{quantile=\"0.5\"}") !=
                std::string::npos);
  APPARCH_CHECK(text.find("payload_bytes{quantile=\"0.9\"}") !=
                std::string::npos);
  APPARCH_CHECK(text.find("payload_bytes_count 2\n") != std::string::npos);
  APPARCH_CHECK(text.find("payload_bytes_sum 550\n") != std::string::npos);
}

APPARCH_TEST_CASE("Histogram observations respect labels and are snapshot-safe") {
  MetricsRegistry registry;
  const MetricLabels get = {{"method", "GET"}};
  const MetricLabels post = {{"method", "POST"}};
  registry.define_buckets("latency", get, {1.0, 2.0});
  registry.define_buckets("latency", post, {1.0, 2.0});
  registry.observe("latency", get, 1.5);
  registry.observe("latency", post, 0.5);
  auto snapshots = registry.snapshot();
  std::size_t histograms = 0U;
  for (const auto& snapshot : snapshots) {
    if (snapshot.histogram.has_value()) {
      ++histograms;
      APPARCH_CHECK(snapshot.histogram->count == 1U);
      APPARCH_CHECK(snapshot.histogram->bounds.size() == 2U);
    }
  }
  APPARCH_CHECK_EQ(histograms, std::size_t{2});

  const std::string text = apparch::foundation::export_prometheus(registry);
  APPARCH_CHECK(text.find("latency_bucket{method=\"GET\",le=\"1\"} 0\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("latency_bucket{method=\"GET\",le=\"2\"} 1\n") !=
                std::string::npos);
  APPARCH_CHECK(text.find("latency_bucket{method=\"POST\",le=\"1\"} 1\n") !=
                std::string::npos);
}

APPARCH_TEST_CASE("OTLP JSON export carries histogram and summary points") {
  MetricsRegistry registry;
  registry.define_buckets("duration", {}, {1.0, 5.0});
  registry.observe("duration", 2.0);
  registry.define_buckets("size", {}, {10.0, 100.0});
  registry.observe("size", 20.0, true);
  const std::string json = apparch::foundation::export_otlp_json(
      registry, "svc", "scope", 123456789);
  auto parsed = JsonValue::parse(json);
  APPARCH_CHECK(parsed.ok());
  if (!parsed.ok()) return;
  const JsonValue& metrics =
      parsed.value()["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
  bool saw_histogram = false;
  bool saw_summary = false;
  for (std::size_t index = 0U; index < metrics.size(); ++index) {
    const JsonValue& metric = metrics[index];
    if (!metric["histogram"].is_null()) {
      saw_histogram = true;
      const JsonValue& point = metric["histogram"]["dataPoints"][0];
      APPARCH_CHECK(!point["explicitBounds"].is_null());
      APPARCH_CHECK_EQ(point["bucketCounts"].size(), std::size_t{2});
      APPARCH_CHECK_EQ(point["count"].as_string(), std::string("1"));
    }
    if (!metric["summary"].is_null()) {
      saw_summary = true;
      const JsonValue& point = metric["summary"]["dataPoints"][0];
      APPARCH_CHECK_EQ(point["quantileValues"].size(), std::size_t{3});
    }
  }
  APPARCH_CHECK(saw_histogram);
  APPARCH_CHECK(saw_summary);
}
