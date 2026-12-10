// Domain policy tests: no decoder, no clock, no window, no queue.
#include "application/media_player.hpp"
#include "domain/playback.hpp"
#include "foundation/diagnostics/test.hpp"

#include <type_traits>

using namespace apparch;

namespace {

// Defaults: 50 ms late tolerance, 2000 ms max lead, dropping enabled.
domain::SyncPolicy default_policy() { return domain::SyncPolicy{}; }

}  // namespace

APPARCH_TEST_CASE("frame decision delivers a due frame") {
  const domain::SyncPolicy policy = default_policy();
  APPARCH_CHECK(domain::decide_frame(1000, 1000, 1, policy, false) ==
                domain::FrameDecision::kDeliver);
  // Exactly on the late boundary is still on time.
  APPARCH_CHECK(domain::decide_frame(950, 1000, 2, policy, false) ==
                domain::FrameDecision::kDeliver);
}

APPARCH_TEST_CASE("frame decision waits for a future frame") {
  const domain::SyncPolicy policy = default_policy();
  APPARCH_CHECK(domain::decide_frame(1050, 1000, 1, policy, false) ==
                domain::FrameDecision::kWait);
  // force flushes the last frame at end of stream.
  APPARCH_CHECK(domain::decide_frame(1050, 1000, 1, policy, true) ==
                domain::FrameDecision::kDeliver);
}

APPARCH_TEST_CASE("frame decision drops stale frames only when covered") {
  const domain::SyncPolicy policy = default_policy();
  // 949 + 50 < 1000 -> stale, and a newer frame is queued.
  APPARCH_CHECK(domain::decide_frame(949, 1000, 2, policy, false) ==
                domain::FrameDecision::kDropStale);
  // Same frame but it is the only one: show it rather than go black.
  APPARCH_CHECK(domain::decide_frame(949, 1000, 1, policy, false) ==
                domain::FrameDecision::kDeliver);
  // Dropping disabled: the stale frame is delivered.
  domain::SyncPolicy no_drop = policy;
  no_drop.drop_enabled = false;
  APPARCH_CHECK(domain::decide_frame(949, 1000, 2, no_drop, false) ==
                domain::FrameDecision::kDeliver);
}

APPARCH_TEST_CASE("frame decision rejects frames far in the future") {
  const domain::SyncPolicy policy = default_policy();
  APPARCH_CHECK(domain::decide_frame(3001, 1000, 1, policy, false) ==
                domain::FrameDecision::kDropFuture);
  // Exactly on the lead boundary is still acceptable.
  APPARCH_CHECK(domain::decide_frame(3000, 1000, 1, policy, false) ==
                domain::FrameDecision::kWait);
  // force does not resurrect a frame that cannot belong to this position.
  APPARCH_CHECK(domain::decide_frame(3001, 1000, 1, policy, true) ==
                domain::FrameDecision::kDropFuture);
}

APPARCH_TEST_CASE("playback state vocabulary is domain-owned") {
  // Compile-time check that the alias the application exposes is the domain
  // type, so a view and the player can never drift to different enums.
  static_assert(std::is_same<application::PlaybackState,
                             domain::PlaybackState>::value,
                "PlaybackState must be the domain type");
  static_assert(application::PlaybackState::kPlaying ==
                    domain::PlaybackState::kPlaying,
                "PlaybackState values must stay identical");
}
