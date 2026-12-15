// Unit tests for CrossDesk clipboard sync protocol, ACK/kRejected receipt
// cleanup, LAN/IP mirrored controller routing, paste-queue unblocking, and
// Linux echo suppression.

#include "clipboard_text_channels.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Check(bool condition, const char* name) {
  if (!condition) {
    std::cerr << "FAIL: " << name << "\n";
    ++g_failures;
  }
}

std::filesystem::path FindRepoRoot() {
  std::filesystem::path current = std::filesystem::current_path();
  while (!current.empty()) {
    if (std::filesystem::exists(current / "xmake.lua") &&
        std::filesystem::exists(
            current / "apps/desktop/src/gui/features/clipboard/clipboard_text_channels.h")) {
      return current;
    }
    const auto parent = current.parent_path();
    if (parent == current) break;
    current = parent;
  }
  return {};
}

std::string ReadFile(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) return {};
  std::ostringstream stream;
  stream << file.rdbuf();
  return stream.str();
}

void ExpectContains(const char* name, const std::string& content,
                    const std::string& expected) {
  if (content.find(expected) == std::string::npos) {
    std::cerr << "FAIL [" << name << "]: missing expected text: " << expected << "\n";
    ++g_failures;
  }
}

// 1. Runtime tests for ClipboardTextChannels ACK / kRejected & receipt cleanup.
void TestReceiptAckAndReject() {
  using State = crossdesk::ClipboardTextChannels::WriteState;
  crossdesk::ClipboardTextChannels channels;
  const std::string remote = "lan/192.168.1.20:52888";

  // Without acknowledgment support, StartWrite returns null.
  channels.SetSupport(remote, true, false);
  Check(channels.StartWrite(remote, 1) == nullptr, "start-write-no-ack-null");

  // With acknowledgment support, StartWrite creates a Pending receipt.
  channels.SetSupport(remote, true, true);
  auto r1 = channels.StartWrite(remote, 10);
  Check(r1 != nullptr && r1->state.load() == State::Pending, "start-write-pending");
  Check(channels.LastWrite(remote, 10) == r1, "last-write-matches-revision");
  Check(channels.LastWrite(remote, 99) == nullptr, "last-write-wrong-revision-null");

  // Acknowledge(..., false) rejects and clears receipt so future pastes are not blocked.
  channels.Acknowledge(remote, r1->id, false);
  Check(r1->state.load() == State::Rejected, "ack-false-sets-rejected");
  Check(channels.LastWrite(remote, 10) == nullptr, "ack-false-clears-last-write");

  // Acknowledge(..., true) marks Applied and remains visible for revision 11.
  auto r2 = channels.StartWrite(remote, 11);
  Check(r2 != nullptr && r2->id != r1->id, "start-write-new-id");
  channels.Acknowledge(remote, r2->id, true);
  Check(r2->state.load() == State::Applied, "ack-true-sets-applied");
  Check(channels.LastWrite(remote, 11) == r2, "last-write-returns-applied");

  // ClearWrite with mismatched id leaves Pending receipt intact; matching id clears it.
  auto r3 = channels.StartWrite(remote, 12);
  Check(r3 != nullptr && r3->state.load() == State::Pending, "start-write-r3-pending");
  channels.ClearWrite(remote, r3->id + 100);
  Check(r3->state.load() == State::Pending && channels.LastWrite(remote, 12) == r3,
        "clear-write-wrong-id-noop");
  channels.ClearWrite(remote, r3->id);
  Check(r3->state.load() == State::Rejected, "clear-write-sets-rejected");
  Check(channels.LastWrite(remote, 12) == nullptr, "clear-write-clears-last-write");

  // Starting a new write supersedes an older Pending receipt as Rejected.
  auto r4 = channels.StartWrite(remote, 13);
  auto r5 = channels.StartWrite(remote, 14);
  Check(r4->state.load() == State::Rejected, "supersede-old-receipt-rejected");
  Check(r5->state.load() == State::Pending && channels.LastWrite(remote, 14) == r5,
        "supersede-new-receipt-pending");

  // Disabling ack support rejects and clears active receipt.
  channels.SetSupport(remote, true, false);
  Check(r5->state.load() == State::Rejected, "disable-ack-rejects-receipt");
  Check(channels.LastWrite(remote, 14) == nullptr, "disable-ack-clears-last-write");

  // Verify timeout constant is 5 seconds.
  Check(crossdesk::ClipboardTextChannels::kReceiptTimeout == std::chrono::seconds(5),
        "receipt-timeout-5s");
}

void TestReceiveRejectedAndSendProtocol() {
  crossdesk::ClipboardTextChannels channels;
  const std::string remote = "lan/100.64.0.10:52888";

  // Peer without ack: Send with request != 0 returns PeerLimit.
  channels.SetSupport(remote, true, false);
  std::vector<std::string> packets;
  auto res = channels.Send(
      remote, "hello",
      [&](std::string_view pkt) {
        packets.emplace_back(pkt);
        return true;
      },
      7);
  Check(res == crossdesk::ClipboardTextChannels::SendResult::PeerLimit,
        "send-request-requires-ack");
  Check(packets.empty(), "send-request-no-packets-without-ack");

  // Peer with ack: Send with request != 0 emits framed kText packet.
  channels.SetSupport(remote, true, true);
  res = channels.Send(
      remote, "hello-crossdesk",
      [&](std::string_view pkt) {
        packets.emplace_back(pkt);
        return true;
      },
      7);
  Check(res == crossdesk::ClipboardTextChannels::SendResult::Sent, "send-request-sent");
  Check(packets.size() == 1, "send-request-one-packet");

  // Valid single-chunk kText frame decodes cleanly with rejected == false.
  auto decoded = channels.Receive(remote, packets[0], 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(!decoded.rejected && decoded.request == 7 && decoded.text == "hello-crossdesk",
        "receive-valid-framed-text");

  // Oversized frame carrying kText header returns rejected == true and preserves request id.
  std::string oversized =
      crossdesk::web_clipboard::Frame(crossdesk::web_clipboard::kText, 42, 100, 0);
  oversized.resize(crossdesk::kMaxClipboardBytes + 1, 'a');
  auto rej_oversized = channels.Receive(remote, oversized, 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(rej_oversized.rejected && rej_oversized.request == 42 && rej_oversized.text.empty(),
        "receive-oversized-ktext-rejected");

  // Invalid kText header (total == 0) returns rejected == true with request id.
  const std::string invalid_total =
      crossdesk::web_clipboard::Frame(crossdesk::web_clipboard::kText, 43, 0, 0) + "abc";
  auto rej_zero_total = channels.Receive(remote, invalid_total, 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(rej_zero_total.rejected && rej_zero_total.request == 43,
        "receive-zero-total-ktext-rejected");

  // Invalid kText payload containing embedded NUL returns rejected == true.
  std::string embedded_nul =
      crossdesk::web_clipboard::Frame(crossdesk::web_clipboard::kText, 44, 4, 0);
  embedded_nul.append("a\0bc", 4);
  auto rej_nul = channels.Receive(remote, embedded_nul, 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(rej_nul.rejected && rej_nul.request == 44, "receive-nul-ktext-rejected");

  // Valid intermediate multi-chunk frame: still_assembling -> text empty, rejected == false.
  std::string first_chunk =
      crossdesk::web_clipboard::Frame(crossdesk::web_clipboard::kText, 45, 10, 0) + "12345";
  auto mid = channels.Receive(remote, first_chunk, 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(!mid.rejected && mid.text.empty() && mid.request == 45,
        "receive-intermediate-chunk-not-rejected");
  std::string second_chunk =
      crossdesk::web_clipboard::Frame(crossdesk::web_clipboard::kText, 45, 10, 5) + "67890";
  auto done = channels.Receive(remote, second_chunk, 1, 1, crossdesk::ClipboardTextChannels::LocalVersion{});
  Check(!done.rejected && done.text == "1234567890" && done.request == 45,
        "receive-second-chunk-reassembled");
}

// 2. Contract tests for mirrored_controllers_ lan/... routing (normal & IP-only).
void TestMirroredLanRoutingContract(const std::filesystem::path& repo_root) {
  const std::string local_host = ReadFile(
      repo_root / "apps/desktop/src/platform/windows/gui/application/local_host_application.cpp");
  const std::string lan_runtime =
      ReadFile(repo_root / "apps/desktop/src/gui/runtime/lan_runtime.cpp");
  const std::string trust_runtime =
      ReadFile(repo_root / "apps/desktop/src/gui/runtime/device_trust_runtime.cpp");
  const std::string privacy_runtime =
      ReadFile(repo_root / "apps/desktop/src/gui/runtime/privacy_runtime.cpp");
  const std::string peer_handler =
      ReadFile(repo_root / "apps/desktop/src/gui/runtime/peer_event_handler.cpp");
  const std::string gui_runtime =
      ReadFile(repo_root / "apps/desktop/src/gui/runtime/gui_runtime.cpp");

  // Frontend sends to a service-mirrored lan/ session must use the local-host relay.
  ExpectContains("gui_runtime.cpp", gui_runtime,
                 "return UsesHostMirror(id) || IsMirroredController(id);");

  ExpectContains("local_host_application.cpp", local_host,
                 "const bool is_lan = id.rfind(\"lan/\", 0) == 0;");
  ExpectContains("local_host_application.cpp", local_host,
                 "if ((!is_lan && (!UsesHostMirror(id) || config_center_->IsIpDirectOnly()))");
  ExpectContains("local_host_application.cpp", local_host,
                 "if (lan_controllers_.contains(id)) return false;");

  ExpectContains("lan_runtime.cpp", lan_runtime,
                 "if (id.rfind(\"lan/\", 0) == 0 && !IsMirroredController(id)) return nullptr;");
  ExpectContains("lan_runtime.cpp", lan_runtime,
                 "if (require_trusted && !TrustedControllerAllowed(id)) return -1;");
  ExpectContains("lan_runtime.cpp", lan_runtime,
                 "if (!peer || !events || !events->DataAllowed(id)) return -1;");

  ExpectContains("device_trust_runtime.cpp", trust_runtime,
                 "if (IsMirroredController(id)) return true;");
  ExpectContains("device_trust_runtime.cpp", trust_runtime,
                 "if (UsesHostMirror(id) || IsMirroredController(id)) return TrustedControllerAllowed(id);");

  ExpectContains("privacy_runtime.cpp", privacy_runtime,
                 "if (!events || !events->DataAllowed(remote_id)) return false;");

  ExpectContains("peer_event_handler.cpp", peer_handler,
                 "if (!owner_.config_center_->IsIpDirectOnly()) return true;");
  ExpectContains("peer_event_handler.cpp", peer_handler,
                 "return remote_id.rfind(\"lan/\", 0) == 0 &&");
  ExpectContains("peer_event_handler.cpp", peer_handler,
                 "owner_.IsMirroredController(std::string(remote_id));");
}

// 3. Contract tests for remote Ctrl+V unblocking and Linux echo suppression.
void TestPasteUnblockAndLinuxEchoContract(const std::filesystem::path& repo_root) {
  const std::string keyboard_ctrl =
      ReadFile(repo_root / "apps/desktop/src/gui/features/input/keyboard_controller.cpp");
  const std::string clipboard_ctrl =
      ReadFile(repo_root / "apps/desktop/src/gui/features/clipboard/clipboard_controller.cpp");
  const std::string gui_app =
      ReadFile(repo_root / "apps/desktop/src/gui/application/gui_application.cpp");

  ExpectContains("keyboard_controller.cpp", keyboard_ctrl,
                 "if (suppressed_paste_key_ && is_down)");
  ExpectContains("keyboard_controller.cpp", keyboard_ctrl,
                 "suppressed_paste_key_ = 0;");
  ExpectContains("keyboard_controller.cpp", keyboard_ctrl,
                 "session->peer_events_->ClipboardText().ClearWrite(session->remote_id_, receipt->id);");
  ExpectContains("keyboard_controller.cpp", keyboard_ctrl,
                 "ClipboardTextChannels::kWriteTimeout + std::chrono::milliseconds(500)");

  ExpectContains("clipboard_controller.cpp", clipboard_ctrl,
                 "reply(framed_request, false);");
  ExpectContains("clipboard_controller.cpp", clipboard_ctrl,
                 "reply(value.request, false);");
  ExpectContains("clipboard_controller.cpp", clipboard_ctrl,
                 "change == 0 && now < local_write_suppress_until_;");
  ExpectContains("clipboard_controller.cpp", clipboard_ctrl,
                 "!suppress_local_echo && failed_text_revision_ == clipboard_revision_.load()");
  ExpectContains("clipboard_controller.cpp", clipboard_ctrl,
                 "SDL_ClearError();");

  ExpectContains("gui_application.cpp", gui_app,
                 "#if defined(_WIN32) || (defined(__linux__) && !defined(__OHOS__))");
}

}  // namespace

int main() {
  TestReceiptAckAndReject();
  TestReceiveRejectedAndSendProtocol();

  const auto repo_root = FindRepoRoot();
  Check(!repo_root.empty(), "find-repo-root");
  if (!repo_root.empty()) {
    TestMirroredLanRoutingContract(repo_root);
    TestPasteUnblockAndLinuxEchoContract(repo_root);
  }

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "clipboard_sync_protocol_test: all checks passed\n";
  return 0;
}
