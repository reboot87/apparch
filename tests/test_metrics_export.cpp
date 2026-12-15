// Prometheus and OpenTelemetry metrics export tests. Separate translation unit
// to keep the main diagnostics suite small.
#include "foundation/diagnostics/metrics_export.hpp"

#include <cstdint>
#include <string>

#include "foundation/diagnostics/test.hpp"
#include "foundation/text/json.hpp"

namespace {

using apparch::foundation::JsonValue;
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
