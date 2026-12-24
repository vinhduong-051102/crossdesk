#include <algorithm>

#include <display_stream_id.h>
#include <system_audio_stream.h>

#include "rd_log.h"
#ifdef _WIN32
#include "platform/windows/service/unattended_config.h"
#include "platform/windows/service/shared_identity.h"
#endif
#include "runtime/gui_runtime.h"
#if defined(__linux__) && !defined(__OHOS__)
#include "platform/linux/headless/headless_console.h"
#endif

namespace crossdesk {
void GuiRuntime::RegisterStreams(MiniRtcPeerPtr* peer, size_t displays) {
  for (size_t i = 0; i < displays; ++i) {
    const auto id = MakeDisplayStreamId(i);
    MiniRtcAddVideoStream(peer, id.c_str());
  }
  system_audio::Register(peer, audio_label_.c_str());
  MiniRtcAddDataStream(peer, data_label_.c_str(), false);
  for (const auto& label :
       {mouse_label_, std::string(kCursorImageStream), keyboard_label_, control_data_label_, file_label_,
        file_feedback_label_, clipboard_label_})
    MiniRtcAddDataStream(peer, label.c_str(), true);
  MiniRtcAddDataStream(peer, kClipboardFilesStream, true);
}
std::filesystem::path GuiRuntime::LanDirectory() const {
#ifdef _WIN32
  if (unattended_host_) return SharedHostIdentity::LanDirectory();
  if (shared_identity_ && !unattended_host_) {
    const auto shared = SharedHostIdentity::LanDirectory();
    if (!shared.empty() && std::filesystem::exists(shared / "identity.json")) return shared;
  }
#endif
  return path_manager_->GetConfigPath() / "lan";
}

#ifdef _WIN32
bool GuiRuntime::PrepareUnattendedLan() {
  try {
    const auto directory = SharedHostIdentity::LanDirectory();
    if (directory.empty()) throw std::runtime_error("Missing machine LAN profile");
    if (!SharedHostIdentity::Configured() || !std::filesystem::exists(directory / "identity.json")) {
      if (lan_) lan_->FinishPasswordChange();
      const auto source = path_manager_->GetConfigPath() / "lan";
      lan::Identity profile(source);
      profile.Load();
      if (profile.verifier().is_null()) {
        // ID-only users may select IP-only and enable startup in the same save.
        auto [password, verifier] = lan::Identity::GeneratePassword();
        profile.SetPassword(password, verifier);
      }
      SharedHostIdentity::PrepareLanProfile(source);
    }
    lan::Identity machine(directory);
    machine.Load();
    if (!lan::Identity::CurrentVerifier(machine.verifier()) || machine.ReadPassword().empty())
      throw std::runtime_error("LAN password is not ready");
    return true;
  } catch (const std::exception& error) {
    lan_error_ = error.what();
    LOG_ERROR("Cannot prepare unattended LAN access: {}", error.what());
    return false;
  }
}
#endif

void GuiRuntime::InitializeLan() {
  lan_waiting_for_time_ = false;
  if (stopping_ || lan_ || !config_center_->IsIpDirectEnabled()) return;
#if defined(__linux__) && !defined(__OHOS__)
  if (HeadlessConsole::Instance().active()) return;
#endif
  lan_error_.clear();
  // In dual mode, wait for the same sample as ID registration before loading
  // or creating a certificate. The unattended host retries on its own loop.
  if (!UpdateNetworkTime()) {
    lan_waiting_for_time_ = !unattended_host_;
    return;
  }
  lan::SessionManager::Hooks hooks;
  hooks.diagnostic = [](const std::string& line) {
    LOG_INFO("LAN dial {}", line);
  };
  hooks.error = [this](const std::string& error) {
    if (!lan_stopping_ && !stopping_) lan_error_ = error;
  };
  if (power_endpoint_) {
    hooks.power = [this](const auto& session, auto message) {
      power_.Receive(std::move(message), session);
    };
    hooks.power_closed = [this](const auto& session) { power_.Closed(session); };
  }
  hooks.prepare = [this](const std::shared_ptr<lan::Session>& session) {
    if (stopping_ || lan_stopping_) throw std::runtime_error("LAN session cancelled");
    auto events = std::make_shared<PeerEventHandler>(*this, session->incoming && !unattended_host_ ? thumbnail_ : nullptr);
    events->BindDirect(session);
    // Direct initialization must not depend on cloud login/configuration having
    // successfully populated the managed peer's MiniRtcParams snapshot.
    MiniRtcParams params{};
    params.hardware_acceleration = true;
#if !defined(__OHOS__)
    params.native_video_output = true;
#endif
    const auto codec = config_center_->GetPreferredVideoCodec();
    params.enable_srtp = true;
    params.turn_mode = MiniRtcTurnDisabled;
    params.direct_start_bitrate_bps = config_center_->GetDirectStartBitrateBps();
    params.relay_start_bitrate_bps = config_center_->GetRelayStartBitrateBps();
    params.disable_receiver_padding_probing =
        config_center_->IsReceiverPaddingProbingDisabled();
    params.desktop_encoding_mode = config_center_->GetDesktopEncodingMode();
    params.video_content_type = MiniRtcVideoContentTypeScreenContent;
    params.video_quality = MiniRtcVideoQualityHigh;
    params.video_frame_rate = 60;
    params.video_degradation_preference =
        MiniRtcVideoDegradationPreferenceMaintainResolution;
    params.on_receive_audio_buffer = PeerEventHandler::OnReceiveAudioBuffer;
    params.on_receive_data_buffer = PeerEventHandler::OnReceiveDataBuffer;
    params.on_connection_status = PeerEventHandler::OnConnectionStatus;
    params.on_net_status_report = PeerEventHandler::OnNetStatusReport;
    params.user_id = session->local_id.c_str();
    params.user_data = events.get();
    size_t displays = 0;
    if (session->incoming) {
      // Connect anyway when the host can explain why it has no picture.
      if (devices_.EnsureCaptureReady() != 0 &&
          devices_.CaptureStatus() == HostCaptureStatus::Normal)
        throw std::runtime_error("Capture initialization failed");
      displays = std::max<size_t>(1, devices_.DisplayStreamCount());
    } else {
      params.on_receive_video_frame = PeerEventHandler::OnReceiveVideoBuffer;
      auto props = FindRemoteSession(session->key);
      if (!props) throw std::runtime_error("LAN session cancelled");
      InitializeViewerPreferences(*props,
          nlohmann::json::array({"lan", session->target.device_id}).dump());
      props->peer_events_ = events;
      props->local_id_ = session->local_id;
    }
    return [this, session, events, params, codec, displays, log_directory = dll_log_path_] {
      lan::SessionManager::Prepared result;
      result.callback_owner = events;
      result.drain_callbacks = [events] { events->Deactivate(); };
      result.peer = MiniRtcCreatePeerWithVideoCodec(&params, log_directory.c_str(), codec);
      events->BindPeer(result.peer);
      if (result.peer) {
        RegisterStreams(result.peer, displays);
        if (!session->incoming) MiniRtcAddAudioStream(result.peer, kMicrophoneStream);
      }
      return result;
    };
  };
  hooks.attached = [this](const std::shared_ptr<lan::Session>& session) {
    auto events =
        std::static_pointer_cast<PeerEventHandler>(session->callback_owner);
    std::unique_lock lock(remote_sessions_mutex_);
    if (session->incoming)
      lan_controllers_[session->key] = {session, events};
    else if (auto it = remote_sessions_.find(session->key);
             it != remote_sessions_.end())
      it->second->peer_ = session->peer;
  };
  hooks.connected = [this](const std::shared_ptr<lan::Session>& session) {
    if (!session->incoming) {
      if (auto props = FindRemoteSession(session->key);
          props && props->history_store_) {
        if (lan::IsDnsName(session->target.address))
          props->history_generation_ = props->history_store_->ClaimRecordGeneration(
              props->lan_record_id_, props->history_generation_);
        if (!props->used_temporary_password_)
          power_.policy.RememberPin({props->lan_record_id_, "lan", session->target.address,
                                     session->channel->peer_fingerprint, session->target.port});
      }
    }
    auto events =
        std::static_pointer_cast<PeerEventHandler>(session->callback_owner);
    events->ApplyConnectionStatus(MiniRtcConnectionConnected, session->key);
    events->FlushEarlyData();
  };
  hooks.closed = [this](const std::shared_ptr<lan::Session>& session) {
    auto events =
        std::static_pointer_cast<PeerEventHandler>(session->callback_owner);
    bool attached = !session->incoming;
    if (session->incoming) {
      std::shared_lock lock(remote_sessions_mutex_);
      attached = lan_controllers_.count(session->key) != 0;
    }
    if (events) {
      if (attached)
        events->ApplyConnectionStatus(MiniRtcConnectionClosed, session->key);
      events->StopAccepting();
      transfers_.Cancel(events.get());
    }
    if (session->incoming) {
      std::unique_lock lock(remote_sessions_mutex_);
      lan_controllers_.erase(session->key);
    } else if (auto props = FindRemoteSession(session->key))
      CloseRemoteSession(props);
  };
  hooks.password_committed = [this](const std::string& password) {
    if (keyvault_sync_) keyvault_sync_->OnPasswordCommitted(password);
  };
  try {
    lan_ = std::make_unique<lan::SessionManager>(
        LanDirectory(), std::move(hooks));
  } catch (const std::exception& error) {
    lan_error_ = error.what();
    LOG_ERROR("LAN initialization failed: {}", error.what());
  }
  ReloadKeyVault();
}

void GuiRuntime::ReloadKeyVault() {
  keyvault_config_ = keyvault::LoadConfig(path_manager_->GetConfigPath());
  // Running lookups and sync threads finish on their own (they are detached).
  keyvault_sync_.reset();
  // The unattended host runs before anyone signs in, when KeyVault Client is
  // not running; the signed-in desktop keeps the shared profile in sync.
  const bool host_sync = keyvault_config_.enabled && keyvault_config_.host_sync && !unattended_host_;
  if (!lan_ || !host_sync) return;
  try {
    keyvault_sync_ = std::make_unique<keyvault::HostPasswordSync>(
        keyvault_config_, path_manager_->GetConfigPath());
    // Empty while the first password is generated; the commit hook follows.
    keyvault_sync_->Start(lan_->identity().ReadPassword());
  } catch (const std::exception& error) {
    keyvault_sync_.reset();
    LOG_ERROR("KeyVault host sync could not start: {}", error.what());
  }
}
void GuiRuntime::ApplyLanSettings() {
  if (unattended_host_) return;  // The host loop coordinates listener ownership.
#ifdef _WIN32
  // First-time provisioning copied the current credentials. Switch the live
  // manager to their protected store without interrupting established LAN sessions.
  if (shared_identity_ && lan_ && lan_->identity().directory() != LanDirectory()) {
    try {
      lan::Identity machine(LanDirectory());
      machine.Load();
      if (machine.id() == lan_->identity().id() && machine.verifier() == lan_->identity().verifier() &&
          machine.settings() == lan_->identity().settings())
        lan_->identity() = std::move(machine);
    } catch (const std::exception& failure) {
      LOG_ERROR("Cannot adopt the machine LAN profile: {}", failure.what());
    }
  }
#endif
  if (config_center_->IsIpDirectEnabled() && (!lan_ || lan_->identity().directory() == LanDirectory())) {
    InitializeLan();
  } else {
    lan_connecting_.reset();
    lan_error_.clear();
    if (lan_ && !lan_stopping_) {
      lan_stopping_ = true;
      lan_->Stop();
    }
  }
}
bool GuiRuntime::LanAvailable() const {
  return lan_ && !lan_stopping_ && !stopping_;
}
void GuiRuntime::TickLan() {
  if (lan_waiting_for_time_ && (network_time_ == NetworkTimeStatus::Ready ||
                                network_time_ == NetworkTimeStatus::System))
    InitializeLan();
  if (lan_) lan_->Tick();
  TickKeyVault();
  if (lan_ && lan_stopping_ && lan_->Quiescent()) {
    // Drain async authentication, media preparation and callbacks before
    // releasing the manager. A quick off/on waits here before rebinding.
    keyvault_sync_.reset();
    lan_.reset();
    lan_stopping_ = false;
    if (!unattended_host_) InitializeLan();
  }
}
void GuiRuntime::ConnectLan(const std::string& address, unsigned port,
                            std::string password, bool remember_password, RemoteSession::StartMode mode) {
  if (!LanAvailable() || (lan_connecting_ && !lan_connecting_->closing))
    return;
  // Remembered so TickKeyVault can re-fetch from KeyVault once when the
  // remote machine rejects the used password with InvalidCredentials.
  lan_last_address_ = address;
  lan_last_port_ = port;
  lan_last_remember_ = remember_password;
  lan_last_mode_ = mode;
  lan_last_endpoint_ = lan::FormatEndpoint(address, port);
  try {
    auto props = std::make_shared<RemoteSession>(mode);
    props->used_temporary_password_ = !TemporaryPassword::Normalize(password).empty();
    props->remember_password_ = remember_password && !props->used_temporary_password_;
    if (remember_password && lan::ValidPassword(password))
      std::memcpy(props->remote_password_, password.data(), password.size());
    auto session =
        lan_->Connect(address, port, std::move(password), lan_expected_key_,
                      std::exchange(lan_saved_password_, false));
    lan_connecting_ = session;
    props->history_store_ = thumbnail_;
    props->lan_record_id_ = Thumbnail::LanRecordId(session->target.address, session->target.port);
    props->history_generation_ = thumbnail_->RecordGeneration(props->lan_record_id_);
    props->history_password_revision_ = thumbnail_->PasswordRevision(props->lan_record_id_);
    props->lan_session_ = session;
    props->remote_id_ = session->key;
    props->connection_status_ = MiniRtcConnectionConnecting;
    props->connection_auth_.Complete();
    {
      std::unique_lock lock(remote_sessions_mutex_);
      remote_sessions_[session->key] = props;
    }
    if (!mode.background) {
      connection_dialog_target_ = session->key;
      show_connection_status_window_ = false;
    }
    lan_error_.clear();
  } catch (const std::exception& error) {
    lan_error_ = error.what();
  }
}
namespace {
// Maps a KeyVault failure to the stable code that LanStrings.error() and the
// device picker localize; the raw message stays in the log for diagnostics.
std::string KeyVaultErrorCode(keyvault::Error::Kind kind) {
  switch (kind) {
    case keyvault::Error::Denied: return "KeyVaultDenied";
    case keyvault::Error::NotFound: return "KeyVaultNotFound";
    case keyvault::Error::Ambiguous: return "KeyVaultAmbiguous";
    case keyvault::Error::Unauthorized: return "KeyVaultUnauthorized";
    default: return "KeyVaultUnavailable";
  }
}
}  // namespace

void GuiRuntime::TickKeyVault() {
  // Host: apply a password that was changed in KeyVault.
  if (keyvault_sync_ && LanAvailable() && !lan_->password_pending()) {
    if (auto password = keyvault_sync_->TakePasswordToApply()) {
      try {
        lan_->SetPassword(std::move(password->value));
        LOG_INFO("KeyVault: applied the access password stored in KeyVault");
      } catch (const std::exception& error) {
        LOG_ERROR("KeyVault: cannot apply the access password: {}", error.what());
      }
    }
  }
  // Device picker: apply a finished KeyVault host-list load.
  if (keyvault_hosts_ && keyvault_hosts_->loading) {
    if (auto result = keyvault_hosts_->fetch->Take()) {
      keyvault_hosts_->loading = false;
      keyvault_hosts_->fetch.reset();
      if (!result->error.empty()) {
        keyvault_hosts_->error = KeyVaultErrorCode(result->error_kind);
        keyvault_hosts_->hosts.clear();
        LOG_WARN("KeyVault host list failed: {}", result->error);
      } else {
        keyvault_hosts_->error.clear();
        keyvault_hosts_->hosts = std::move(result->hosts);
      }
    }
  }
  // Fallback: the remote machine rejected the password just used. When KeyVault
  // lookups are enabled, fetch a fresh one once per endpoint instead of asking
  // the user to type it again (a wrong KeyVault password must not loop).
  if (LanAvailable() && lan_error_ == "InvalidCredentials" && !keyvault_connect_ &&
      !lan_last_endpoint_.empty() &&
      lan_keyvault_retry_endpoint_ != lan_last_endpoint_ &&
      keyvault_config_.enabled && keyvault_config_.controller_fetch) {
    lan_keyvault_retry_endpoint_ = lan_last_endpoint_;
    LOG_INFO("KeyVault: the used password was rejected, requesting a fresh one from KeyVault");
    ConnectLanWithKeyVault(lan_last_address_, lan_last_port_,
                           lan_last_remember_, lan_last_mode_);
    return;
  }
  // Controller: finish a connection that waited for a KeyVault password.
  if (!keyvault_connect_) return;
  auto result = keyvault_connect_->fetch->Take();
  if (!result) return;
  auto request = std::move(*keyvault_connect_);
  keyvault_connect_.reset();
  if (!result->error.empty() || result->password.empty()) {
    // The UI localizes the stable code; the raw message stays in the log.
    if (!result->error.empty())
      LOG_WARN("KeyVault password lookup failed: {}", result->error);
    lan_error_ = result->error.empty() ? "KeyVaultUnavailable"
                                       : KeyVaultErrorCode(result->error_kind);
    return;
  }
  lan_error_.clear();
  ConnectLan(request.address, request.port, std::move(result->password.value),
             request.remember, request.mode);
}

bool GuiRuntime::ConnectLanWithKeyVault(const std::string& address, unsigned port,
                                        bool remember_password,
                                        RemoteSession::StartMode mode) {
  if (!keyvault_config_.enabled || !keyvault_config_.controller_fetch) return false;
  if (keyvault_connect_) return true;  // a lookup is already waiting
  KeyVaultConnect request;
  request.fetch = std::make_unique<keyvault::PasswordFetch>(
      keyvault_config_, path_manager_->GetConfigPath(), address);
  request.address = address;
  request.port = port;
  request.remember = remember_password;
  request.mode = mode;
  keyvault_connect_ = std::move(request);
  lan_error_.clear();
  LOG_INFO("KeyVault: requesting the password of {}", lan::NormalizeAddress(address));
  return true;
}

bool GuiRuntime::ConnectLanKeyVaultEntry(const std::string& entry_id, const std::string& address,
                                         unsigned port, bool remember_password,
                                         RemoteSession::StartMode mode) {
  if (!KeyVaultPickerEnabled()) return false;
  if (keyvault_connect_) return true;  // a lookup is already waiting
  if (entry_id.empty())
    return ConnectLanWithKeyVault(address, port, remember_password, mode);
  KeyVaultConnect request;
  request.fetch = std::make_unique<keyvault::PasswordFetch>(
      keyvault_config_, path_manager_->GetConfigPath(), address, entry_id);
  request.entry_id = entry_id;
  request.address = address;
  request.port = port;
  request.remember = remember_password;
  request.mode = mode;
  keyvault_connect_ = std::move(request);
  lan_error_.clear();
  LOG_INFO("KeyVault: requesting the password of the selected host {}", address);
  return true;
}

bool GuiRuntime::KeyVaultHostsLoading() const {
  return keyvault_hosts_ && keyvault_hosts_->loading;
}

const std::vector<keyvault::HostEntry>& GuiRuntime::KeyVaultHosts() const {
  static const std::vector<keyvault::HostEntry> empty;
  return keyvault_hosts_ ? keyvault_hosts_->hosts : empty;
}

const std::string& GuiRuntime::KeyVaultHostsError() const {
  static const std::string empty;
  return keyvault_hosts_ ? keyvault_hosts_->error : empty;
}

void GuiRuntime::RefreshKeyVaultHosts() {
  if (!KeyVaultPickerEnabled()) return;
  if (keyvault_hosts_ && keyvault_hosts_->loading) return;  // one load at a time
  KeyVaultHostList list;
  list.loading = true;
  // Include keyvault.json's host_address so a machine reached by that alias is
  // recognized as local; the live listener address covers the rest.
  auto local_addresses = keyvault::CollectLocalAddresses(
      keyvault_config_.host_address,
      lan_ ? lan_->identity().settings().value("address", std::string()) : std::string(), {});
  list.fetch = std::make_unique<keyvault::HostListFetch>(
      keyvault_config_, path_manager_->GetConfigPath(), std::move(local_addresses),
      keyvault::LocalDeviceName(),
      keyvault_sync_ ? keyvault_sync_->self_entry_id() : std::string{});
  keyvault_hosts_ = std::move(list);
}

std::shared_ptr<PeerEventHandler> GuiRuntime::ControllerEvents(
    const std::string& id) {
  std::shared_lock lock(remote_sessions_mutex_);
  return ControllerEventsLocked(id);
}
std::shared_ptr<PeerEventHandler> GuiRuntime::ControllerEventsLocked(const std::string& id) {
#ifdef _WIN32
  if (auto it = endpoint_peers_.find(id); it != endpoint_peers_.end()) return it->second;
#endif
  auto it = lan_controllers_.find(id);
  if (it != lan_controllers_.end()) return it->second.events;
  // A LAN/IP session accepted by the persistent host service is mirrored to
  // this frontend through peer_events_, also in IP-direct-only mode.
  if (id.rfind("lan/", 0) == 0 && !IsMirroredController(id)) return nullptr;
  return peer_events_;
}
int GuiRuntime::WithController(
    const std::string& id,
    const std::function<int(MiniRtcPeerPtr*, const std::string&)>& operation,
    bool require_trusted) {
  std::shared_lock lock(remote_sessions_mutex_);
  auto events = ControllerEventsLocked(id);
  MiniRtcPeerPtr* peer = events ? events->BoundPeer(peer_) : nullptr;
  // Pass the id so a mirrored lan/... controller stays allowed in IP-only mode.
  if (!peer || !events || !events->DataAllowed(id)) return -1;
  auto callback = events->EnterCallback();
  if (!callback) return -1;
  const auto wire_id = events->WireId(id);
  lock.unlock();
  if (require_trusted && !TrustedControllerAllowed(id)) return -1;
  return operation(peer, wire_id);
}
int GuiRuntime::SendControllerData(const std::string& id, const char* data,
                                   size_t size, const char* label) {
  return WithController(id, [&](MiniRtcPeerPtr* peer, const std::string& wire) {
    return PeerSendReliableDataFrameToPeer(peer, data, size, label, wire.data(),
                                       wire.size());
  });
}
std::vector<std::string> GuiRuntime::ConnectedControllers(uint64_t* newest_epoch) {
  std::vector<std::string> ids;
  std::shared_lock lock(connection_status_mutex_);
  ids.reserve(connection_status_.size());
  if (newest_epoch) *newest_epoch = 0;
  for (const auto& [id, status] : connection_status_) {
    if (status != MiniRtcConnectionConnected) continue;
    ids.push_back(id);
    if (newest_epoch) {
      const auto it = controller_connection_epochs_.find(id);
      if (it != controller_connection_epochs_.end())
        *newest_epoch = std::max(*newest_epoch, it->second);
    }
  }
  return ids;
}
void GuiRuntime::BeginShutdown() {
  if (stopping_) return;
  stopping_ = true;
  StopMicrophone();
  UpdateMicrophoneDefaults();
  shutdown_report_at_ =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  if (lan_) lan_->Stop();
  CloseAllRemoteSessions();
  RestoreHostDisplayResolutions(true);
}
bool GuiRuntime::ShutdownDrained() {
  TickLan();
  HandleSessionCleanup();
  const bool drained = UpdateMicrophoneDefaults() != MicrophoneInputStatus::pending &&
      (!lan_ || lan_->Quiescent()) && !connection_peer_cleanup_.valid() &&
      session_cleanup_tasks_.empty() && controller_cleanup_tasks_.empty();
  if (drained) {
    FlushIncomingHistory();
    RestoreHostDisplayResolutions(true);
  }
  if (!drained && std::chrono::steady_clock::now() >= shutdown_report_at_) {
    LOG_WARN(
        "Shutdown waiting: LAN [{}], cloud peer={}, viewers={}, controllers={}",
        lan_ ? lan_->PendingWork() : "none", connection_peer_cleanup_.valid(),
        session_cleanup_tasks_.size(), controller_cleanup_tasks_.size());
    shutdown_report_at_ =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
  }
  return drained;
}
}  // namespace crossdesk
