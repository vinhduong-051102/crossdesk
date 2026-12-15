/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _CLIPBOARD_TEXT_CHANNELS_H_
#define _CLIPBOARD_TEXT_CHANNELS_H_

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <unordered_map>

#include "clipboard_write_receipt.h"
#include "stream_names.h"
#include "web_clipboard_protocol.h"

namespace crossdesk {

// Both formats share the ordered native clipboard stream. A text frame has
// an embedded NUL in its kind field, which cannot occur in legacy UTF-8 text.
// Peers advertising write acknowledgments use framed text even for short copies.
class ClipboardTextChannels {
 public:
  static constexpr size_t kMaxTextBytes = 4 * 1024 * 1024;
  // Retry window for one write (dev): the viewer queries kWriteStatus and the
  // paste waits about this long plus a round trip.
  static constexpr auto kWriteTimeout = std::chrono::milliseconds(750);
  // Hard expiry for a stale receipt. After this a non-applied receipt is
  // dropped so it can never block later pastes.
  static constexpr auto kReceiptTimeout = std::chrono::seconds(5);

  using WriteState = ClipboardWriteReceipt::State;
  using Receipt = ClipboardWriteReceipt;

  void SetSupport(const std::string& remote, bool supported, bool acknowledges = false,
                  bool manual = false) {
    std::lock_guard lock(mutex_);
    auto& peer = *PeerFor(remote);
    peer.supports_chunks = supported;
    peer.acknowledges = acknowledges;
    peer.manual = manual;
    if (manual) peer.protected_revision = 0;
    if (!acknowledges && peer.receipt) {
      peer.receipt->state = WriteState::Rejected;
      peer.receipt.reset();
    }
  }

  void Forget(const std::string& remote) {
    std::lock_guard lock(mutex_);
    peers_.erase(remote);
  }

  std::shared_ptr<Receipt> LastWrite(const std::string& remote, uint64_t revision) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end()) return {};
    auto& receipt = it->second->receipt;
    if (!receipt || receipt->revision != revision) return {};
    const auto state = receipt->state.load();
    if (state == WriteState::Rejected) {
      receipt.reset();
      return {};
    }
    // A pending or timed-out write (dev keeps TimedOut so a late ACK can still
    // apply) must not block local pastes forever.
    if (state != WriteState::Applied &&
        std::chrono::steady_clock::now() - receipt->started_at >= kReceiptTimeout) {
      if (state == WriteState::Pending) receipt->state = WriteState::Rejected;
      receipt.reset();
      return {};
    }
    return receipt;
  }

  void ClearWrite(const std::string& remote, uint32_t id) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end()) return;
    auto& receipt = it->second->receipt;
    if (!receipt || (id && receipt->id != id)) return;
    if (receipt->state.load() == WriteState::Pending)
      receipt->state = WriteState::Rejected;
    receipt.reset();
  }

  void SupersedeWrite(const std::string& remote) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end() || !it->second->receipt) return;
    it->second->receipt->state = WriteState::Rejected;
    it->second->receipt.reset();
  }

  std::shared_ptr<Receipt> StartWrite(const std::string& remote, uint64_t revision) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end() || !it->second->acknowledges) return {};
    auto& receipt = it->second->receipt;
    if (receipt) receipt->state = WriteState::Rejected;
    if (!++next_request_) ++next_request_;
    receipt = std::make_shared<Receipt>(next_request_, revision);
    return receipt;
  }

  void Acknowledge(const std::string& remote, uint32_t id, bool applied) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end()) return;
    auto& receipt = it->second->receipt;
    if (receipt && receipt->id == id) {
      receipt->state = applied ? WriteState::Applied : WriteState::Rejected;
      if (!applied) receipt.reset();
    }
  }

  // If even the notification cannot get through, the viewer can still have
  // one old copy waiting for focus. Protect this revision from that write.
  uint32_t ProtectLocalCopy(const std::string& remote, uint64_t revision) {
    std::lock_guard lock(mutex_);
    auto& peer = *PeerFor(remote);
    if (peer.manual) return 0;
    peer.protected_revision = revision;
    // Raw-text clients must never receive a binary control packet.
    peer.notice = 0;
    if (peer.supports_chunks || peer.acknowledges) {
      if (!++next_request_) ++next_request_;
      peer.notice = next_request_;
    }
    return peer.notice;
  }

  void ConfirmLocalCopy(const std::string& remote, uint32_t id) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (id && it != peers_.end() && it->second->notice == id)
      it->second->protected_revision = 0;
  }

  enum class SendResult { Sent, PeerLimit, TooLarge, Failed };

  template <typename SendPacket>
  SendResult Send(const std::string& remote, std::string_view text, SendPacket send,
                  uint32_t request = 0) {
    if (text.size() > kMaxTextBytes) return SendResult::TooLarge;
    if (!request && text.size() <= kMaxClipboardBytes)
      return send(text) ? SendResult::Sent : SendResult::Failed;

    std::weak_ptr<Peer> connection;
    {
      std::lock_guard lock(mutex_);
      const auto it = peers_.find(remote);
      if (it == peers_.end() || !(request ? it->second->acknowledges : it->second->supports_chunks)) return SendResult::PeerLimit;
      connection = it->second;
    }
    const bool sent = web_clipboard::SendText(text, request, web_clipboard::kChunkBytes,
        [&](const std::string& frame) { return !connection.expired() && send(frame); },
        kMaxTextBytes);
    return sent ? SendResult::Sent : SendResult::Failed;
  }

  // The local clipboard at the start of a remote copy, before reassembly
  // or the UI queue can give a newer local copy time to arrive.
  struct LocalVersion {
    uint64_t change = 0;
    uint64_t revision = 0;
  };

  // Keep only the identity of the last successful write. A query may race
  // the UI write, so an unknown request must not produce a rejection.
  void RecordApplied(const std::string& remote, uint32_t id, LocalVersion local) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end()) return;
    it->second->applied_id = id;
    it->second->applied_local = local;
  }

  bool StillApplied(const std::string& remote, uint32_t id, LocalVersion current) {
    std::lock_guard lock(mutex_);
    const auto it = peers_.find(remote);
    if (it == peers_.end() || !id || it->second->applied_id != id) return false;
    const auto& local = it->second->applied_local;
    return local.revision == current.revision && local.change == current.change;
  }

  struct Value {
    std::string text;
    std::weak_ptr<void> connection;
    uint32_t request = 0;
    LocalVersion local;
    bool superseded = false;
    // A framed write that can never complete. The host answers kRejected so
    // the viewer does not wait for its receipt to time out.
    bool rejected = false;
  };

  // An unfocused viewer needs the copy boundary, but must not buffer the text.
  // A later fragment can arrive after another local copy.
  static bool StartsText(std::string_view packet) {
    namespace clip = web_clipboard;
    if (packet.size() > kMaxClipboardBytes) return false;
    if (packet.size() < clip::kHeaderBytes || clip::Read32(packet.data()) != clip::kText)
      return clip::ValidText(packet, kMaxClipboardBytes);
    const auto total = clip::Read32(packet.data() + 8);
    const auto offset = clip::Read32(packet.data() + 12);
    const auto bytes = packet.substr(clip::kHeaderBytes);
    if (offset || total > kMaxTextBytes || bytes.empty() ||
        bytes.size() > total || bytes.size() > clip::kChunkBytes) return false;
    // Only complete frames are guaranteed to end on a UTF-8 boundary.
    return bytes.size() == total ? clip::ValidText(bytes) : bytes.find('\0') == bytes.npos;
  }

  // Called only after admission. HostInfo and clipboard use different
  // streams, so the first chunk can arrive before the sender's HostInfo.
  Value Receive(const std::string& remote, std::string_view data,
                uint64_t generation, uint64_t input_generation, LocalVersion local) {
    std::lock_guard lock(mutex_);
    if (data.empty() || data.size() > kMaxClipboardBytes) {
      const auto it = peers_.find(remote);
      if (it != peers_.end()) it->second->assembler.Cancel();
      if (data.size() >= web_clipboard::kHeaderBytes &&
          web_clipboard::Read32(data.data()) == web_clipboard::kText) {
        Value rejected;
        rejected.request = web_clipboard::Read32(data.data() + 4);
        rejected.rejected = true;
        return rejected;
      }
      return {};
    }
    const auto& peer = PeerFor(remote);
    if (peer->generation != generation || peer->input_generation != input_generation) {
      peer->assembler.Cancel();
      peer->generation = generation;
      peer->input_generation = input_generation;
    }
    Value value;
    if (data.size() >= web_clipboard::kHeaderBytes &&
        web_clipboard::Read32(data.data()) == web_clipboard::kText) {
      const uint32_t request = web_clipboard::Read32(data.data() + 4);
      const uint32_t total = web_clipboard::Read32(data.data() + 8);
      const uint32_t offset = web_clipboard::Read32(data.data() + 12);
      if (!offset) peer->local = local;
      value = {peer->assembler.ReceiveText(data, kMaxTextBytes), peer, request, peer->local};
      if (value.text.empty()) {
        const size_t payload = data.size() - web_clipboard::kHeaderBytes;
        const bool still_assembling =
            total > 0 && total <= kMaxTextBytes && payload > 0 &&
            data.size() <= web_clipboard::kHeaderBytes + web_clipboard::kChunkBytes &&
            offset < total && payload < total - offset &&
            data.substr(web_clipboard::kHeaderBytes).find('\0') == std::string_view::npos;
        value.rejected = !still_assembling;
        return value;
      }
    } else {
      peer->assembler.Cancel();
      if (data.find('\0') != std::string_view::npos) return {};
      value = {std::string(data), peer, 0, local};
    }
    // The acknowledgment and writes share an ordered stream. Decide here,
    // before a later acknowledgment can release a write queued for the UI.
    if (!value.text.empty() && peer->protected_revision &&
        peer->protected_revision == value.local.revision) {
      value.superseded = true;
      peer->protected_revision = 0;
    }
    return value;
  }

 private:
  struct Peer {
    ~Peer() { if (receipt) receipt->state = WriteState::Rejected; }
    bool supports_chunks = false;
    bool acknowledges = false;
    bool manual = false;
    std::shared_ptr<Receipt> receipt;
    uint64_t generation = 0, input_generation = 0;
    uint64_t protected_revision = 0;
    uint32_t notice = 0;
    uint32_t applied_id = 0;
    LocalVersion applied_local;
    LocalVersion local;
    web_clipboard::Assembler assembler;
  };
  const std::shared_ptr<Peer>& PeerFor(const std::string& remote) {
    auto& peer = peers_[remote];
    if (!peer) peer = std::make_shared<Peer>();
    return peer;
  }
  uint32_t next_request_ = 0;
  std::mutex mutex_;
  std::unordered_map<std::string, std::shared_ptr<Peer>> peers_;
};

}  // namespace crossdesk

#endif
