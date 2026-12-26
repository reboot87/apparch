#pragma once

// End-to-end WebRTC media session over one shared UDP socket: ICE connectivity
// checks and nomination (RFC 8445), DTLS-SRTP key exchange with use_srtp
// profile negotiation (RFC 5764, AES-128-CM and AEAD_AES_128_GCM), and SRTP /
// SRTCP media protected with those exported keys. RTP/SRTP packets flow
// directly on the selected UDP socket (not wrapped in DTLS records); STUN
// Binding Requests arriving later are still answered and non-DTLS traffic is
// kept out of OpenSSL's DTLS BIO.
//
// Multi-media-line offers/answers support a=group:BUNDLE, ICE credentials and
// candidates, rtpmap/fmtp/rtcp-fb, rtcp-mux, direction and setup/fingerprint
// attributes. On a BUNDLE transport, inbound RTP is demultiplexed by RFC 8285
// one-byte MID header extension, then known SSRC, then negotiated payload
// type; outbound RTP carries the MID extension (when enabled) and per-SSRC
// SRTP contexts keep ROC/sequence/replay state independent per stream.
//
// Boundaries:
// - DTLS requires an OpenSSL DTLS backend (dtls_available()); on SChannel or
//   no-TLS builds connect() returns kNotConfigured rather than using
//   plaintext. SDP builders and demux helpers work on every build.
// - Media runs over the bound UDP socket for host / peer-reflexive paths, or
//   over an attached UDP TURN allocation (TurnSession ChannelData) when the
//   selected ICE pair uses the local relay candidate. Both peers complete
//   DTLS-SRTP through the relay. RFC 6062 TCP relay legs are not supported.
// - On a shared RTP/SRTCP socket avoid RTP payload types 64..95 when marker
//   bit 1 would put byte 1 in the RTCP range 192..223 (RFC 5764 section 5.1.2).
// - SDP renegotiation with unchanged ICE ufrag/pwd and DTLS fingerprint reuses
//   the live DTLS-SRTP keys in place; credential/fingerprint changes require a
//   new session (renegotiate() rejects them).
// - Synchronous and caller-driven: no background threads are started.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "foundation/core/result.hpp"
#include "platform/dtls_srtp.hpp"
#include "platform/ice.hpp"
#include "platform/rtp.hpp"
#include "platform/rtp_codec.hpp"
#include "platform/sdp.hpp"
#include "platform/socket.hpp"
#include "platform/srtp.hpp"

namespace apparch::platform {

constexpr const char* kWebrtcMediaProtocol = "UDP/TLS/RTP/SAVPF";

struct IceLocalCredentials {
  std::string ufrag;     // 8 alphanumeric characters
  std::string password;  // 24 alphanumeric characters
};

// Generates RFC 8445-style local ICE credentials using secure randomness.
foundation::Result<IceLocalCredentials> webrtc_generate_ice_credentials();

// RFC 8285 one-byte header extensions carrying the BUNDLE MID (id 1..14).
foundation::Result<void> rtp_set_mid_extension(RtpPacket& packet,
                                               std::uint8_t extension_id,
                                               std::string_view mid);
// Nullopt when no one-byte extension block or item is present (or profile is
// not 0xBEDE). Malformed extension items return kFormat.
foundation::Result<std::optional<std::string>> rtp_mid_extension(
    const RtpPacket& packet, std::uint8_t extension_id);

struct WebRtcMediaSection {
  std::string mid = "0";
  std::string type = "audio";  // e.g. "audio" or "video"
  // Offered codecs with their desired payload types (PTs 0..127, unique).
  std::vector<SdpRtpMap> codecs;
  // Optional payload-type order; defaults to the order of `codecs`.
  std::vector<std::string> formats;
  std::vector<std::string> fmtp;     // "<pt> <params>" (without "a=fmtp:")
  std::vector<std::string> rtcp_fb;  // "<pt> <feedback>" (without "a=rtcp-fb:")
  std::string direction = "sendrecv";
  bool bundled = true;  // include mid in a=group:BUNDLE
};

struct WebRtcSdpOptions {
  DtlsOptions dtls;  // needs certificate_pem or cert_file for fingerprint
  std::string connection_address = "127.0.0.1";
  std::uint16_t port = 9U;
  std::vector<IceCandidate> local_candidates;
  std::string ice_ufrag;     // auto-generated when empty
  std::string ice_password;  // auto-generated when empty
  bool rtcp_mux = true;
  SdpSetup offer_setup = SdpSetup::kActpass;
  SdpSetup answer_setup = SdpSetup::kActive;  // active or passive
};

// Builds a multi-m= offer with a=group:BUNDLE over sections with bundled=true,
// a=mid, a=ice-ufrag/a=ice-pwd, a=candidate, a=setup, a=fingerprint, a=rtcp-mux,
// a=direction, rtpmap/fmtp/rtcp-fb.
foundation::Result<std::string> webrtc_make_offer(
    const std::vector<WebRtcMediaSection>& sections,
    const WebRtcSdpOptions& options);

// Builds an answer for `offer_sdp` preserving the offered m= line order. Each
// offered line is matched by a=mid against `local_sections`: when absent or
// without a common codec (sdp_negotiate_codec) it is rejected with port=0 and
// excluded from BUNDLE. Accepted lines keep common formats in offered order
// (so both peers negotiate the same first PT), answer DTLS setup compatible
// with the offer, intersect direction and echo a=rtcp-mux when offered.
foundation::Result<std::string> webrtc_make_answer(
    std::string_view offer_sdp,
    const std::vector<WebRtcMediaSection>& local_sections,
    const WebRtcSdpOptions& options);

struct WebRtcNegotiatedMedia {
  std::string mid;
  std::string type;
  int payload_type = 0;
  std::string encoding;
  std::uint32_t clock_rate = 0U;
  int channels = 0;
  std::string direction;  // effective local direction (sendrecv/sendonly/recvonly)
  bool bundled = false;
};

// Computes the active (non-port=0, non-inactive, common-codec) media sections
// for local_sdp against remote_sdp, matched by mid (or index when mids are
// empty). Errors when none are active.
foundation::Result<std::vector<WebRtcNegotiatedMedia>>
webrtc_negotiated_media(std::string_view local_sdp,
                        std::string_view remote_sdp);

// True when the effective ICE ufrag/password and DTLS sha-256 fingerprints in
// old and new SDP match on both sides, i.e. an in-place media renegotiation can
// reuse the existing ICE/DTLS-SRTP transport.
foundation::Result<bool> webrtc_can_reuse_transport(
    std::string_view old_local_sdp, std::string_view old_remote_sdp,
    std::string_view new_local_sdp, std::string_view new_remote_sdp);

struct WebRtcSessionOptions {
  DtlsOptions dtls;
  std::string bind_address = "127.0.0.1";  // local UDP bind host (e.g. 0.0.0.0)
  bool controlling = true;                 // initial ICE role
  SdpSetup answer_setup = SdpSetup::kActive;
  int ice_timeout_ms = 3000;
  int ice_rto_ms = 300;  // retransmit interval for unanswered checks
  int ice_ta_ms = 20;    // pacing between starting new checks
  // Controlling role attaches USE-CANDIDATE from the first check; otherwise
  // nomination checks are sent after a pair first succeeds.
  bool aggressive_nomination = true;
  std::vector<SrtpSuite> srtp_suites;  // empty -> AES-128-CM default
  // RFC 8285 one-byte extension id for MID (1..14; 0 disables MID stamping and
  // demux, leaving SSRC / payload type demux active).
  std::uint8_t mid_extension_id = 1U;
  // RFC 4588 RTX retransmission: caches sent RTP for NACK-driven retransmission
  // over a per-mid RTX SSRC, and unwraps inbound RTX packets registered with
  // set_remote_rtx_ssrc() back to their original RTP sequence/SSRC.
  bool enable_rtx = false;
  std::size_t retransmission_cache_size = 64U;
  // Optional owned TURN UDP relay: when turn_server.port != 0 and
  // turn_options.username is non-empty, create() allocates a UDP relay and
  // advertises its relayed endpoint as a kRelay local candidate alongside
  // the host candidate. Alternatively call attach_turn_session() before
  // create_offer()/create_answer().
  Endpoint turn_server;
  TurnOptions turn_options;
  // Like WebRTC iceTransportPolicy="relay": omit the host candidate and only
  // use the TURN relay candidate locally. Requires turn_server settings in
  // create() or a subsequent attach_turn_session() before SDP creation.
  bool relay_only = false;
};

enum class WebRtcInboundType { kRtp, kRtcp };

struct WebRtcInboundPacket {
  WebRtcInboundType type = WebRtcInboundType::kRtp;
  std::string mid;                    // demultiplexed media mid
  RtpPacket rtp;                      // type == kRtp
  bool retransmitted = false;         // RTP recovered from an RTX packet
  std::vector<RtcpPacket> rtcp;       // type == kRtcp (decoded compound)
};

// Owns one bound UDP socket for the whole WebRTC session (BUNDLE transport).
// Typical sequence:
//   offerer: create_offer(sections, sdp_options)
//   answerer: create_answer(offer_sdp, local_sections, sdp_options)
//   offerer: set_remote_description(answer_sdp)
//   both:    connect()  (blocks until ICE + DTLS-SRTP complete or timeout)
//   both:    send_rtp / send_rtcp / receive
class WebRtcSession final {
 public:
  ~WebRtcSession();
  WebRtcSession(WebRtcSession&&) noexcept;
  WebRtcSession& operator=(WebRtcSession&&) noexcept;
  WebRtcSession(const WebRtcSession&) = delete;
  WebRtcSession& operator=(const WebRtcSession&) = delete;

  static foundation::Result<WebRtcSession> create(
      const WebRtcSessionOptions& options);

  foundation::Result<std::string> create_offer(
      const std::vector<WebRtcMediaSection>& sections,
      const WebRtcSdpOptions& sdp_options);

  foundation::Result<std::string> create_answer(
      std::string_view offer_sdp,
      const std::vector<WebRtcMediaSection>& local_sections,
      const WebRtcSdpOptions& sdp_options);

  // Used by the offerer after create_offer(). Validates ICE credentials,
  // fingerprint/setup and at least one common active media line.
  foundation::Result<void> set_remote_description(
      std::string_view remote_sdp);

  // Runs ICE checks/nomination on the session socket and then DTLS-SRTP on the
  // selected pair socket (same 5-tuple), verifies the peer DTLS endpoint and
  // SDP fingerprint, and derives directional SRTP keys for the negotiated
  // profile.
  foundation::Result<void> connect();

  // Attaches a caller-owned UDP TURN allocation (non-owning; must outlive the
  // session) and adds its relayed address as a kRelay local candidate. Must be
  // called before create_offer()/create_answer() and connect(). ICE checks
  // from the relay candidate and, once a relay pair is selected, DTLS-SRTP and
  // SRTP/RTCP all run through TurnSession using ChannelData (and receive both
  // ChannelData and Data Indications).
  foundation::Result<void> attach_turn_session(TurnSession& turn);

  // True when connect() selected a pair whose local candidate is the TURN
  // relay allocation (false for direct host/srflx pairs or before connect()).
  bool selected_via_relay() const noexcept;

  bool connected() const noexcept;
  bool ice_controlling() const noexcept;
  SrtpSuite srtp_suite() const noexcept;
  std::uint16_t local_port() const noexcept;
  Endpoint local_candidate_endpoint() const;
  Endpoint selected_remote() const;
  const std::vector<IceCandidate>& local_candidates() const;
  const std::string& local_ice_ufrag() const;
  const std::string& local_ice_password() const;

  // Maps an inbound SSRC to a negotiated media mid for BUNDLE demux.
  foundation::Result<void> set_remote_ssrc(const std::string& mid,
                                          std::uint32_t ssrc);

  // Registers the peer's RFC 4588 RTX SSRC for `primary_ssrc` (enable_rtx must
  // be true). Inbound RTP on `rtx_ssrc` is unwrapped to its original sequence
  // and SSRC (OSN in the first two payload bytes) before demux and delivery.
  foundation::Result<void> set_remote_rtx_ssrc(const std::string& mid,
                                               std::uint32_t primary_ssrc,
                                               std::uint32_t rtx_ssrc);
  // Returns the locally allocated RTX SSRC for `mid` (0 when RTX is disabled
  // or no RTP has been sent on `mid` yet); pass it to the peer's
  // set_remote_rtx_ssrc().
  std::uint32_t local_rtx_ssrc(const std::string& mid) const;

  // Sends RTCP RTPFB NACK (fmt=1) requesting retransmission of `lost_sequences`
  // belonging to `media_ssrc`, or PSFB PLI (fmt=1) / FIR (fmt=4) requesting a
  // key frame. Both require a connected session and a negotiated `mid`.
  foundation::Result<void> send_nack(
      const std::string& mid, std::uint32_t media_ssrc,
      const std::vector<std::uint16_t>& lost_sequences);
  foundation::Result<void> send_pli(const std::string& mid,
                                    std::uint32_t media_ssrc);
  foundation::Result<void> send_fir(const std::string& mid,
                                    std::uint32_t media_ssrc,
                                    std::uint8_t sequence_number = 0U);

  // True when an inbound PLI or FIR was received (for `mid`, or any mid when
  // empty) since the last take_keyframe_requests(). The application triggers
  // its encoder's key frame; no encoder lives in this layer.
  bool keyframe_requested(const std::string& mid = std::string()) const;
  std::vector<std::string> take_keyframe_requests();
  // Number of RTP packets retransmitted via RTX in response to inbound NACKs.
  std::uint64_t retransmitted_packets() const noexcept;

  // Encodes RTP with the negotiated PT for `mid` (and MID extension when
  // enabled), stamps `packet.ssrc` (or the per-mid default SSRC when 0),
  // protects with an SSRC-specific SrtpContext and sends to selected_remote.
  foundation::Result<void> send_rtp(const std::string& mid, RtpPacket packet);

  // Protects an already-encoded plain RTCP (single or compound) packet with
  // SRTCP and sends it on the shared socket. `mid` must be negotiated and able
  // to receive RTCP feedback.
  foundation::Result<void> send_rtcp(std::string_view mid,
                                    std::string_view plain_rtcp);

  // Reads and classifies one inbound RTP or RTCP event. STUN Binding Requests
  // are answered and skipped; unrelated datagrams are skipped until timeout.
  // Empty optional means timeout. Authentication or malformed-packet errors
  // are reported as errors (caller may ignore kFormat and keep reading).
  foundation::Result<std::optional<WebRtcInboundPacket>> receive(
      int timeout_ms);

  // Applies a new offer/answer pair on the live transport. Requires ICE
  // credentials and fingerprint unchanged and the same DTLS role; updates
  // negotiated mids, PTs, codecs and directions without re-running DTLS.
  foundation::Result<void> renegotiate(std::string_view new_local_sdp,
                                      std::string_view new_remote_sdp);

 private:
  WebRtcSession();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace apparch::platform
