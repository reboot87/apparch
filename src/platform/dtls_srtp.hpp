#pragma once

// Minimal DTLS-SRTP (RFC 5764) offer/answer negotiation built on the existing
// DTLS session and SRTP exporter. SDP carries the certificate fingerprint and
// setup role; the DTLS handshake provides the shared exporter material.
//
// The caller still exchanges SDP out of band. No ICE/SDP bundle/signalling
// stack is included, and only the default AES-128-CM + HMAC-SHA1-80 SRTP suite
// is supported (see platform/srtp.hpp).

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/dtls.hpp"
#include "platform/sdp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"

namespace apparch::platform {

struct DtlsSrtpOptions {
  DtlsOptions dtls;
  // Address placed in the SDP c= line. For a server answer this should be an
  // address the remote DTLS client can reach.
  std::string connection_address = "127.0.0.1";
  std::string media_type = "audio";
  std::uint16_t port = 9U;
  std::string mid = "0";
  std::vector<std::string> formats{"111"};
  // Role the answerer requests when the offer allows both. Defaults to active
  // (the answerer becomes the DTLS client).
  SdpSetup answer_setup = SdpSetup::kActive;
};

// SHA-256 fingerprint ("AA:BB:...") of the local certificate from
// DtlsOptions::certificate_pem or DtlsOptions::cert_file.
foundation::Result<std::string> dtls_certificate_fingerprint_sha256(
    const DtlsOptions& options);

// Builds an SDP offer with a=setup:actpass and the local fingerprint.
foundation::Result<std::string> dtls_srtp_make_offer(
    const DtlsSrtpOptions& options);

// Builds an SDP answer for `offer_sdp`, preserving the offered media and
// choosing answer_setup (active/passive) as permitted by the offer's setup.
foundation::Result<std::string> dtls_srtp_make_answer(
    std::string_view offer_sdp, const DtlsSrtpOptions& options);

struct DtlsSrtpSession {
  DtlsSession dtls;
  // Keys used to protect outbound RTP/RTCP and unprotect inbound traffic.
  SrtpKeys send_keys;
  SrtpKeys receive_keys;
  // True when this side is the DTLS client (active role).
  bool client = false;
};

// Runs the DTLS handshake according to the setup roles in local_sdp and
// remote_sdp, verifies the peer certificate against the remote fingerprint and
// derives directional SRTP keys. `peer` is required for the DTLS client and
// ignored for the DTLS server. Server-side client-certificate requests are
// forced on so the fingerprint can be checked.
foundation::Result<DtlsSrtpSession> dtls_srtp_handshake(
    UdpSocket& socket, const Endpoint& peer, std::string_view local_sdp,
    std::string_view remote_sdp, const DtlsOptions& options);

}  // namespace apparch::platform
