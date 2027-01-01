#include "platform/http3_tls.hpp"

#include <map>
#include <utility>

namespace apparch::platform {

namespace {

using foundation::Error;
using foundation::ErrorCode;
using foundation::Result;

// Shared bridge between QuicTlsSession 1-RTT streams and Http3StreamTransport.
// Heap-allocated inside a unique_ptr so raw `this` captured by stream callbacks
// remains at a stable address even when the wrapper class is moved.
struct Http3TlsStreamBridge {
  QuicTlsSession tls;
  std::vector<std::string> out_packets;
  std::int64_t current_now_ms = -1;
  bool in_early_phase = false;
  bool http3_shutdown_closed = false;
  std::vector<std::string> inbound_datagrams;

  explicit Http3TlsStreamBridge(QuicTlsSession t) : tls(std::move(t)) {}

  Http3StreamTransport make_transport() {
    Http3StreamTransport transport;
    transport.write_stream =
        [this](std::uint64_t stream_id, std::string_view data,
               bool fin) -> Result<void> {
      auto sent =
          in_early_phase
              ? tls.send_early_stream(stream_id, data, fin, current_now_ms)
              : tls.send_stream(stream_id, data, fin, current_now_ms);
      if (!sent) return sent.error();
      for (auto& packet : sent.value()) {
        out_packets.push_back(std::move(packet));
      }
      return {};
    };
    transport.read_stream = [this](std::uint64_t stream_id) {
      return tls.read_stream(stream_id);
    };
    transport.inbound_streams = [this]() { return tls.inbound_streams(); };
    transport.is_closed = [this]() { return tls.closed(); };
    transport.write_datagram = [this](std::string_view data)
        -> Result<std::vector<std::string>> {
      auto sent = tls.send_datagram(data);
      if (!sent) return sent.error();
      for (auto& packet : sent.value()) {
        out_packets.push_back(std::move(packet));
      }
      return std::vector<std::string>{};
    };
    transport.take_datagrams = [this]() {
      std::vector<std::string> out;
      out.swap(inbound_datagrams);
      return out;
    };
    return transport;
  }

  Result<void> absorb_datagrams() {
    auto datagrams = tls.take_datagrams();
    if (!datagrams) return datagrams.error();
    inbound_datagrams.insert(inbound_datagrams.end(),
                             datagrams.value().begin(),
                             datagrams.value().end());
    return {};
  }

  void append_out(std::vector<std::string>* dst) {
    for (auto& packet : out_packets) dst->push_back(std::move(packet));
    out_packets.clear();
    if (tls.coalesce_packets_enabled() && dst->size() > 1U) {
      auto merged = quic_coalesce_datagrams(*dst, tls.max_datagram_size());
      if (merged.ok()) *dst = std::move(merged).take();
    }
  }

  void absorb_drained(
      foundation::Result<std::vector<std::string>>& drained) {
    for (auto& packet : drained.value()) out_packets.push_back(std::move(packet));
  }

  static Result<void> require_http3(const void* http3_ptr) {
    if (http3_ptr == nullptr) {
      return Error(ErrorCode::kInvalidState,
                   "HTTP/3 over TLS: TLS 1.3 handshake is not complete");
    }
    return {};
  }
};

}  // namespace

struct Http3TlsClient::Impl : Http3TlsStreamBridge {
  Http3SessionOptions http3_options;
  std::unique_ptr<Http3Session> http3;
  std::map<std::uint64_t, Http3Request> early_requests;
  std::map<std::uint64_t, std::uint64_t> early_response_streams;

  Impl(QuicTlsSession t, Http3SessionOptions o)
      : Http3TlsStreamBridge(std::move(t)), http3_options(std::move(o)) {}

  Result<void> sync(std::int64_t now_ms) {
    current_now_ms = now_ms;
    if (!http3 && tls.connected()) {
      auto created =
          Http3Session::create_with_transport(make_transport(), http3_options);
      if (!created) return created.error();
      http3 = std::make_unique<Http3Session>(std::move(created).take());
    }
    if (http3 && tls.connected() && !early_requests.empty()) {
      const bool accepted = tls.early_data_accepted();
      if (!accepted) {
        // RFC 9001 section 4.6.2: when 0-RTT is rejected, the client MUST
        // reset the state of all streams and application state bound to them.
        // A fresh Http3Session re-emits control/QPACK streams in 1-RTT and
        // resends the early requests on 1-RTT streams.
        http3.reset();
        auto recreated = Http3Session::create_with_transport(make_transport(),
                                                             http3_options);
        if (!recreated) return recreated.error();
        http3 = std::make_unique<Http3Session>(std::move(recreated).take());
        // Skip stream IDs used by the discarded 0-RTT requests (RFC 9001
        // section 4.6.2: reset all stream state on 0-RTT rejection).
        http3->set_next_bidi_stream_id(
            (early_requests.size() + 1U) * 4U);
        for (const auto& entry : early_requests) {
          const std::uint64_t retry_id = http3->next_stream_id();
          auto retried = http3->submit(entry.second);
          if (!retried) return retried.error();
          for (auto& packet : retried.value()) {
            out_packets.push_back(std::move(packet));
          }
          early_response_streams[entry.first] = retry_id;
        }
      } else {
        for (const auto& entry : early_requests) {
          early_response_streams[entry.first] = entry.first;
        }
      }
      early_requests.clear();
    }
    if (http3) {
      auto polled = http3->poll_streams();
      if (!polled) return polled.error();
      auto drained = http3->drain(now_ms);
      if (!drained) return drained.error();
      absorb_drained(drained);
      if (http3->shutdown_complete() && !http3_shutdown_closed) {
        http3_shutdown_closed = true;
        auto closed = tls.close(http3->shutdown_close_error_code(),
                                http3->shutdown_timed_out()
                                    ? "graceful shutdown timeout"
                                    : "graceful shutdown",
                                true);
        if (!closed) return closed.error();
        for (auto& packet : closed.value()) {
          out_packets.push_back(std::move(packet));
        }
      }
    }
    // poll_streams() reads from TLS streams, which queues consumption-based
    // MAX_DATA / MAX_STREAM_DATA frames inside the TLS 1-RTT connection. Drain
    // them immediately so a flow-control-blocked peer never waits for new input.
    auto aux = tls.take_aux_datagrams();
    if (!aux) return aux.error();
    for (auto& packet : aux.value()) out_packets.push_back(std::move(packet));
    return {};
  }
};

struct Http3TlsServer::Impl : Http3TlsStreamBridge {
  Http3SessionOptions http3_options;
  std::unique_ptr<Http3ServerSession> http3;

  Impl(QuicTlsSession t, Http3SessionOptions o)
      : Http3TlsStreamBridge(std::move(t)), http3_options(std::move(o)) {}

  Result<void> sync(std::int64_t now_ms) {
    current_now_ms = now_ms;
    if (!http3 && tls.connected()) {
      auto created = Http3ServerSession::create_with_transport(make_transport(),
                                                               http3_options);
      if (!created) return created.error();
      http3 =
          std::make_unique<Http3ServerSession>(std::move(created).take());
    }
    if (http3) {
      auto polled = http3->poll_streams();
      if (!polled) return polled.error();
      auto drained = http3->drain(now_ms);
      if (!drained) return drained.error();
      absorb_drained(drained);
      if (http3->shutdown_complete() && !http3_shutdown_closed) {
        http3_shutdown_closed = true;
        auto closed = tls.close(http3->shutdown_close_error_code(),
                                http3->shutdown_timed_out()
                                    ? "graceful shutdown timeout"
                                    : "graceful shutdown",
                                true);
        if (!closed) return closed.error();
        for (auto& packet : closed.value()) {
          out_packets.push_back(std::move(packet));
        }
      }
    }
    // poll_streams() reads from TLS streams, which queues consumption-based
    // MAX_DATA / MAX_STREAM_DATA frames inside the TLS 1-RTT connection. Drain
    // them immediately so a flow-control-blocked peer never waits for new input.
    auto aux = tls.take_aux_datagrams();
    if (!aux) return aux.error();
    for (auto& packet : aux.value()) out_packets.push_back(std::move(packet));
    return {};
  }
};

// ------------------------------ Client -------------------------------------

Http3TlsClient::Http3TlsClient() = default;
Http3TlsClient::~Http3TlsClient() = default;
Http3TlsClient::Http3TlsClient(Http3TlsClient&&) noexcept = default;
Http3TlsClient& Http3TlsClient::operator=(Http3TlsClient&&) noexcept = default;

Result<Http3TlsClient> Http3TlsClient::create(
    QuicTlsSession tls, Http3SessionOptions http3_options) {
  Http3TlsClient client;
  client.impl_ = std::make_unique<Impl>(std::move(tls), std::move(http3_options));
  return client;
}

Result<std::vector<std::string>> Http3TlsClient::start(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.start(now_ms);
}

Result<std::vector<std::string>> Http3TlsClient::receive(
    std::string_view datagram, std::int64_t now_ms, QuicEcnCodepoint ecn) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto out = impl_->tls.receive(datagram, now_ms, ecn);
  if (!out) return out.error();
  auto absorbed = impl_->absorb_datagrams();
  if (!absorbed) return absorbed.error();
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::vector<std::string>> Http3TlsClient::retransmit(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto out = impl_->tls.retransmit(now_ms);
  if (!out) return out.error();
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::vector<std::string>> Http3TlsClient::submit(
    const Http3Request& request, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->submit(request);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

bool Http3TlsClient::datagram_enabled() const noexcept {
  return impl_ && impl_->http3 && impl_->http3->datagram_enabled();
}

Result<std::vector<std::string>> Http3TlsClient::send_datagram(
    std::uint64_t stream_id, std::string_view payload, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->send_datagram(stream_id, payload);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Result<std::vector<Http3Datagram>> Http3TlsClient::take_datagrams() {
  if (!impl_ || !impl_->http3) {
    return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  }
  return impl_->http3->take_datagrams();
}

Result<std::vector<std::string>> Http3TlsClient::set_priority(
    std::uint64_t stream_id, std::string_view priority_field_value,
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->set_priority(stream_id, priority_field_value);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Result<std::vector<std::string>> Http3TlsClient::set_push_priority(
    std::uint64_t push_id, std::string_view priority_field_value,
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->set_push_priority(push_id, priority_field_value);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Http3Priority Http3TlsClient::priority_for_stream(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->priority_for_stream(stream_id)
                               : Http3Priority{};
}

Http3Priority Http3TlsClient::priority_for_push(
    std::uint64_t push_id) const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->priority_for_push(push_id)
                               : Http3Priority{};
}

Result<std::uint64_t> Http3TlsClient::submit_connect(
    std::string_view authority, std::string_view protocol,
    const std::vector<HpackHeader>& fields, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  return impl_->http3->submit_connect(authority, protocol, fields);
}

Result<std::optional<Http3Response>> Http3TlsClient::take_connect_response(
    std::uint64_t stream_id) {
  if (!impl_ || !impl_->http3) return std::optional<Http3Response>{};
  return impl_->http3->take_connect_response(stream_id);
}

Result<std::vector<std::string>> Http3TlsClient::send_connect_data(
    std::uint64_t stream_id, std::string_view data, bool fin) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->send_connect_data(stream_id, data, fin);
  if (!sent) return sent.error();
  impl_->append_out(&sent.value());
  return sent;
}

std::string Http3TlsClient::take_connect_data(std::uint64_t stream_id) {
  if (!impl_ || !impl_->http3) return std::string{};
  return impl_->http3->take_connect_data(stream_id);
}

Result<std::vector<std::string>> Http3TlsClient::finish_connect(
    std::uint64_t stream_id) {
  return send_connect_data(stream_id, {}, true);
}

bool Http3TlsClient::connect_closed(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->http3 && impl_->http3->connect_closed(stream_id);
}

Result<std::vector<std::string>> Http3TlsClient::increase_max_push_id(
    std::uint64_t max_push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->increase_max_push_id(max_push_id);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return out;
}

Result<std::vector<std::string>> Http3TlsClient::cancel_push(
    std::uint64_t push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->cancel_push(push_id);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return out;
}

Result<std::optional<Http3PushResponse>> Http3TlsClient::take_push_response(
    std::uint64_t push_id) {
  if (!impl_ || !impl_->http3) return std::optional<Http3PushResponse>{};
  return impl_->http3->take_push_response(push_id);
}

std::vector<std::uint64_t> Http3TlsClient::pending_push_ids() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->pending_push_ids()
                                 : std::vector<std::uint64_t>{};
}

std::vector<std::uint64_t> Http3TlsClient::promised_push_ids() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->promised_push_ids()
                                 : std::vector<std::uint64_t>{};
}

Result<Http3EarlySubmit> Http3TlsClient::submit_early(
    const Http3Request& request, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  if (!impl_->tls.early_data_ready()) {
    return Error(ErrorCode::kInvalidState,
                 "HTTP/3 over TLS: 0-RTT requires an unused resumption session");
  }
  auto started = impl_->tls.start(now_ms);
  if (!started) return started.error();
  std::vector<std::string> out = std::move(started).take();
  impl_->current_now_ms = now_ms;
  impl_->in_early_phase = true;
  if (!impl_->http3) {
    auto created = Http3Session::create_with_transport(impl_->make_transport(),
                                                       impl_->http3_options);
    if (!created) {
      impl_->in_early_phase = false;
      return created.error();
    }
    impl_->http3 = std::make_unique<Http3Session>(std::move(created).take());
  }
  const std::uint64_t early_stream_id = impl_->http3->next_stream_id();
  auto sent = impl_->http3->submit(request);
  impl_->in_early_phase = false;
  if (!sent) return sent.error();
  impl_->early_requests[early_stream_id] = request;
  impl_->append_out(&out);
  Http3EarlySubmit result;
  result.stream_id = early_stream_id;
  result.packets = std::move(out);
  return result;
}

bool Http3TlsClient::early_data_ready() const noexcept {
  return impl_ && impl_->tls.early_data_ready();
}

bool Http3TlsClient::early_data_accepted() const noexcept {
  return impl_ && impl_->tls.early_data_accepted();
}

std::uint64_t Http3TlsClient::response_stream_id(
    std::uint64_t early_stream_id) const noexcept {
  if (!impl_) return early_stream_id;
  auto it = impl_->early_response_streams.find(early_stream_id);
  return it == impl_->early_response_streams.end() ? early_stream_id
                                                    : it->second;
}

Result<std::optional<Http3Response>> Http3TlsClient::take_response(
    std::uint64_t stream_id) {
  if (!impl_ || !impl_->http3) return std::optional<Http3Response>{};
  return impl_->http3->take_response(stream_id);
}

std::uint64_t Http3TlsClient::next_stream_id() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->next_stream_id() : 0U;
}

Result<std::vector<std::string>> Http3TlsClient::cancel_stream(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->cancel_stream(stream_id);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
Http3TlsClient::take_peer_settings() {
  if (!impl_ || !impl_->http3) {
    return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>{};
  }
  return impl_->http3->take_peer_settings();
}

std::optional<std::uint64_t> Http3TlsClient::peer_goaway() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->peer_goaway()
                                 : std::optional<std::uint64_t>{};
}

std::vector<std::uint64_t> Http3TlsClient::retryable_streams() const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->retryable_streams()
                               : std::vector<std::uint64_t>{};
}

Http3ShutdownPhase Http3TlsClient::shutdown_phase() const noexcept {
  if (!impl_) return Http3ShutdownPhase::kClosed;
  return impl_->http3 ? impl_->http3->shutdown_phase()
                      : (impl_->tls.closed() ? Http3ShutdownPhase::kClosed
                                             : Http3ShutdownPhase::kActive);
}

bool Http3TlsClient::shutdown_timed_out() const noexcept {
  return impl_ && impl_->http3 && impl_->http3->shutdown_timed_out();
}

Result<std::vector<std::string>> Http3TlsClient::close(
    std::uint64_t error_code, std::string_view reason) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.close(error_code, reason, true);
}

bool Http3TlsClient::connected() const noexcept {
  return impl_ && impl_->tls.connected();
}

bool Http3TlsClient::closed() const noexcept {
  return !impl_ || impl_->tls.closed();
}

bool Http3TlsClient::peer_closed() const noexcept {
  return impl_ && impl_->tls.peer_closed();
}

Result<std::vector<std::string>> Http3TlsClient::migrate_to(
    std::string new_dcid, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.migrate_to(std::move(new_dcid), now_ms);
}

Result<std::optional<std::string>> Http3TlsClient::on_peer_address_change(
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.on_peer_address_change(now_ms);
}

bool Http3TlsClient::rebinding_detected() const noexcept {
  return impl_ && impl_->tls.rebinding_detected();
}

bool Http3TlsClient::path_validated() const noexcept {
  return impl_ && impl_->tls.path_validated();
}

bool Http3TlsClient::stateless_reset_received() const noexcept {
  return impl_ && impl_->tls.stateless_reset_received();
}

Result<std::vector<std::string>> Http3TlsClient::issue_connection_id(
    std::string connection_id, std::string reset_token,
    std::uint64_t retire_prior_to, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.issue_connection_id(
      std::move(connection_id), std::move(reset_token), retire_prior_to, now_ms);
}

Result<std::vector<std::string>> Http3TlsClient::retire_connection_id(
    std::uint64_t sequence_number) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.retire_connection_id(sequence_number);
}

Result<std::vector<std::string>> Http3TlsClient::rotate_peer_dcid() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.rotate_peer_dcid();
}

std::uint64_t Http3TlsClient::current_peer_dcid_sequence() const noexcept {
  return impl_ ? impl_->tls.current_peer_dcid_sequence() : 0U;
}

std::vector<std::string> Http3TlsClient::peer_connection_ids() const noexcept {
  return impl_ ? impl_->tls.peer_connection_ids() : std::vector<std::string>{};
}

std::vector<std::string> Http3TlsClient::local_connection_ids() const noexcept {
  return impl_ ? impl_->tls.local_connection_ids() : std::vector<std::string>{};
}

Result<std::vector<std::string>> Http3TlsClient::reset_stream(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t final_size, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.reset_stream(stream_id, error_code, final_size, now_ms);
}

Result<std::vector<std::string>> Http3TlsClient::stop_sending(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.stop_sending(stream_id, error_code, now_ms);
}

Result<std::vector<std::string>> Http3TlsClient::increase_max_streams(
    std::uint64_t bidi_limit, std::uint64_t uni_limit, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.increase_max_streams(bidi_limit, uni_limit, now_ms);
}

std::vector<std::string> Http3TlsClient::take_new_tokens() {
  return impl_ ? impl_->tls.take_new_tokens() : std::vector<std::string>{};
}

std::string Http3TlsClient::issued_new_token() const noexcept {
  return impl_ ? impl_->tls.issued_new_token() : std::string{};
}

QuicTlsSession& Http3TlsClient::transport() noexcept { return impl_->tls; }
const QuicTlsSession& Http3TlsClient::transport() const noexcept {
  return impl_->tls;
}

// ------------------------------ Server -------------------------------------

Http3TlsServer::Http3TlsServer() = default;
Http3TlsServer::~Http3TlsServer() = default;
Http3TlsServer::Http3TlsServer(Http3TlsServer&&) noexcept = default;
Http3TlsServer& Http3TlsServer::operator=(Http3TlsServer&&) noexcept = default;

Result<Http3TlsServer> Http3TlsServer::create(
    QuicTlsSession tls, Http3SessionOptions http3_options) {
  Http3TlsServer server;
  server.impl_ = std::make_unique<Impl>(std::move(tls), std::move(http3_options));
  return server;
}

Result<std::vector<std::string>> Http3TlsServer::start(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.start(now_ms);
}

Result<std::vector<std::string>> Http3TlsServer::receive(
    std::string_view datagram, std::int64_t now_ms, QuicEcnCodepoint ecn) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto out = impl_->tls.receive(datagram, now_ms, ecn);
  if (!out) return out.error();
  auto absorbed = impl_->absorb_datagrams();
  if (!absorbed) return absorbed.error();
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::vector<std::string>> Http3TlsServer::retransmit(std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto out = impl_->tls.retransmit(now_ms);
  if (!out) return out.error();
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

bool Http3TlsServer::datagram_enabled() const noexcept {
  return impl_ && impl_->http3 && impl_->http3->datagram_enabled();
}

Result<std::vector<std::string>> Http3TlsServer::send_datagram(
    std::uint64_t stream_id, std::string_view payload, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->send_datagram(stream_id, payload);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Result<std::vector<Http3Datagram>> Http3TlsServer::take_datagrams() {
  if (!impl_ || !impl_->http3) {
    return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  }
  return impl_->http3->take_datagrams();
}

Http3Priority Http3TlsServer::priority_for_stream(
    std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->priority_for_stream(stream_id)
                               : Http3Priority{};
}

Http3Priority Http3TlsServer::priority_for_push(
    std::uint64_t push_id) const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->priority_for_push(push_id)
                               : Http3Priority{};
}

std::optional<std::uint64_t> Http3TlsServer::next_response_stream()
    const noexcept {
  return impl_ && impl_->http3 ? impl_->http3->next_response_stream()
                               : std::optional<std::uint64_t>{};
}

Result<std::vector<std::string>> Http3TlsServer::submit_response(
    std::uint64_t stream_id, int status, std::string_view body,
    const std::vector<HpackHeader>& fields, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->submit_response(stream_id, status, body, fields, now_ms);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Result<std::optional<Http3Request>> Http3TlsServer::take_request(
    std::uint64_t stream_id) {
  if (!impl_ || !impl_->http3) return std::optional<Http3Request>{};
  return impl_->http3->take_request(stream_id);
}

std::vector<std::uint64_t> Http3TlsServer::pending_request_streams() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->pending_request_streams()
                                 : std::vector<std::uint64_t>{};
}

Result<std::vector<std::string>> Http3TlsServer::send_connect_data(
    std::uint64_t stream_id, std::string_view data, bool fin) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->send_connect_data(stream_id, data, fin);
  if (!sent) return sent.error();
  impl_->append_out(&sent.value());
  return sent;
}

std::string Http3TlsServer::take_connect_data(std::uint64_t stream_id) {
  if (!impl_ || !impl_->http3) return std::string{};
  return impl_->http3->take_connect_data(stream_id);
}

Result<std::vector<std::string>> Http3TlsServer::finish_connect(
    std::uint64_t stream_id) {
  return send_connect_data(stream_id, {}, true);
}

bool Http3TlsServer::connect_closed(std::uint64_t stream_id) const noexcept {
  return impl_ && impl_->http3 && impl_->http3->connect_closed(stream_id);
}

Result<std::uint64_t> Http3TlsServer::promise_push(
    std::uint64_t request_stream_id, const Http3Request& pushed_request,
    const std::optional<std::uint64_t>& push_id, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto id = impl_->http3->promise_push(request_stream_id, pushed_request, push_id);
  if (!id) return id.error();
  auto flushed = impl_->sync(now_ms);
  if (!flushed) return flushed.error();
  return id;
}

Result<std::vector<std::string>> Http3TlsServer::submit_push_response(
    std::uint64_t push_id, int status, std::string_view body,
    const std::vector<HpackHeader>& fields, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto sent = impl_->http3->submit_push_response(push_id, status, body, fields);
  if (!sent) return sent.error();
  std::vector<std::string> out = std::move(sent).take();
  impl_->append_out(&out);
  return out;
}

Result<std::vector<std::string>> Http3TlsServer::cancel_push(
    std::uint64_t push_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->cancel_push(push_id);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return out;
}

std::optional<std::uint64_t> Http3TlsServer::client_max_push_id()
    const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->client_max_push_id()
                                 : std::optional<std::uint64_t>{};
}

Result<std::vector<std::string>> Http3TlsServer::cancel_stream(
    std::uint64_t stream_id) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->cancel_stream(stream_id);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>>
Http3TlsServer::take_peer_settings() {
  if (!impl_ || !impl_->http3) {
    return std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>>{};
  }
  return impl_->http3->take_peer_settings();
}

Result<std::vector<std::string>> Http3TlsServer::goaway(
    std::uint64_t max_stream_id, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->goaway(max_stream_id, now_ms);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Result<std::vector<std::string>> Http3TlsServer::initiate_shutdown(
    std::int64_t now_ms, std::int64_t grace_ms,
    std::uint64_t timeout_error_code) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  auto synced = impl_->sync(now_ms);
  if (!synced) return synced.error();
  auto ready = Http3TlsStreamBridge::require_http3(impl_->http3.get());
  if (!ready) return ready.error();
  auto out = impl_->http3->initiate_shutdown(now_ms, grace_ms, timeout_error_code);
  if (!out) return out.error();
  impl_->append_out(&out.value());
  return std::move(out).take();
}

Http3ShutdownPhase Http3TlsServer::shutdown_phase() const noexcept {
  if (!impl_) return Http3ShutdownPhase::kClosed;
  return impl_->http3 ? impl_->http3->shutdown_phase()
                      : (impl_->tls.closed() ? Http3ShutdownPhase::kClosed
                                             : Http3ShutdownPhase::kActive);
}

std::size_t Http3TlsServer::draining_request_count() const noexcept {
  return (impl_ && impl_->http3) ? impl_->http3->draining_request_count() : 0U;
}

bool Http3TlsServer::shutdown_timed_out() const noexcept {
  return impl_ && impl_->http3 && impl_->http3->shutdown_timed_out();
}

Result<std::vector<std::string>> Http3TlsServer::close(
    std::uint64_t error_code, std::string_view reason) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.close(error_code, reason, true);
}

bool Http3TlsServer::connected() const noexcept {
  return impl_ && impl_->tls.connected();
}

bool Http3TlsServer::closed() const noexcept {
  return !impl_ || impl_->tls.closed();
}

bool Http3TlsServer::peer_closed() const noexcept {
  return impl_ && impl_->tls.peer_closed();
}

bool Http3TlsServer::early_data_accepted() const noexcept {
  return impl_ && impl_->tls.early_data_accepted();
}

Result<std::vector<std::string>> Http3TlsServer::migrate_to(
    std::string new_dcid, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.migrate_to(std::move(new_dcid), now_ms);
}

Result<std::optional<std::string>> Http3TlsServer::on_peer_address_change(
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.on_peer_address_change(now_ms);
}

bool Http3TlsServer::rebinding_detected() const noexcept {
  return impl_ && impl_->tls.rebinding_detected();
}

bool Http3TlsServer::path_validated() const noexcept {
  return impl_ && impl_->tls.path_validated();
}

bool Http3TlsServer::stateless_reset_received() const noexcept {
  return impl_ && impl_->tls.stateless_reset_received();
}

Result<std::vector<std::string>> Http3TlsServer::issue_connection_id(
    std::string connection_id, std::string reset_token,
    std::uint64_t retire_prior_to, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.issue_connection_id(
      std::move(connection_id), std::move(reset_token), retire_prior_to, now_ms);
}

Result<std::vector<std::string>> Http3TlsServer::retire_connection_id(
    std::uint64_t sequence_number) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.retire_connection_id(sequence_number);
}

Result<std::vector<std::string>> Http3TlsServer::rotate_peer_dcid() {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.rotate_peer_dcid();
}

std::uint64_t Http3TlsServer::current_peer_dcid_sequence() const noexcept {
  return impl_ ? impl_->tls.current_peer_dcid_sequence() : 0U;
}

std::vector<std::string> Http3TlsServer::peer_connection_ids() const noexcept {
  return impl_ ? impl_->tls.peer_connection_ids() : std::vector<std::string>{};
}

std::vector<std::string> Http3TlsServer::local_connection_ids() const noexcept {
  return impl_ ? impl_->tls.local_connection_ids() : std::vector<std::string>{};
}

Result<std::vector<std::string>> Http3TlsServer::reset_stream(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t final_size, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.reset_stream(stream_id, error_code, final_size, now_ms);
}

Result<std::vector<std::string>> Http3TlsServer::stop_sending(
    std::uint64_t stream_id, std::uint64_t error_code,
    std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.stop_sending(stream_id, error_code, now_ms);
}

Result<std::vector<std::string>> Http3TlsServer::increase_max_streams(
    std::uint64_t bidi_limit, std::uint64_t uni_limit, std::int64_t now_ms) {
  if (!impl_) return Error(ErrorCode::kInvalidState, "HTTP/3 over TLS: no session");
  return impl_->tls.increase_max_streams(bidi_limit, uni_limit, now_ms);
}

std::vector<std::string> Http3TlsServer::take_new_tokens() {
  return impl_ ? impl_->tls.take_new_tokens() : std::vector<std::string>{};
}

std::string Http3TlsServer::issued_new_token() const noexcept {
  return impl_ ? impl_->tls.issued_new_token() : std::string{};
}

QuicTlsSession& Http3TlsServer::transport() noexcept { return impl_->tls; }
const QuicTlsSession& Http3TlsServer::transport() const noexcept {
  return impl_->tls;
}

}  // namespace apparch::platform
