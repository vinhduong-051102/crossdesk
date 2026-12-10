#include "keyvault/keyvault_sync.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "network/lan/lan_identity.h"
#include "rd_log.h"

namespace crossdesk::keyvault {
namespace {
constexpr char kPullReason[] = "Đồng bộ mật khẩu truy cập CrossDesk của máy này";
constexpr char kPushReason[] = "CrossDesk vừa đổi mật khẩu truy cập của máy này, lưu bản mới vào KeyVault";
constexpr char kCreateReason[] = "Lưu mật khẩu truy cập CrossDesk của máy này vào KeyVault lần đầu";
}  // namespace

std::string LocalDeviceName() {
#ifdef _WIN32
  char name[MAX_COMPUTERNAME_LENGTH + 1]{};
  DWORD size = sizeof(name);
  if (GetComputerNameA(name, &size)) return std::string(name, size);
#else
  char name[256]{};
  if (gethostname(name, sizeof(name) - 1) == 0) return name;
#endif
  return "CrossDesk";
}

// ---------------------------------------------------------------------------
// HostPasswordSync

struct HostPasswordSync::State {
  Config config;
  std::filesystem::path directory;
  std::string address, device_name;

  mutable std::mutex mutex;
  std::condition_variable wake;
  bool stop = false, run_now = false, pending_push = false, started = false;
  // current: committed locally; synced: known equal in KeyVault;
  // applying: handed to the GUI, not committed yet; to_apply: waiting for the GUI.
  SecretString current, synced, applying, to_apply;
  std::string status;

  void SetStatus(const std::string& text, bool warn) {
    std::lock_guard lock(mutex);
    if (stop || text == status) return;
    status = text;
    if (warn)
      LOG_WARN("KeyVault host sync: {}", text);
    else
      LOG_INFO("KeyVault host sync: {}", text);
  }

  static void Run(std::shared_ptr<State> self);
};

void HostPasswordSync::State::Run(std::shared_ptr<State> self) {
  auto& s = *self;
  auto wait = std::chrono::seconds(s.config.interval_sec);
  for (;;) {
    bool push = false, create = false;
    SecretString local;
    {
      std::unique_lock lock(s.mutex);
      s.wake.wait_for(lock, wait, [&] { return s.stop || s.run_now; });
      if (s.stop) return;
      s.run_now = false;
      push = s.pending_push;
      local = SecretString(s.current.value);
    }
    wait = std::chrono::seconds(s.config.interval_sec);
    if (!lan::ValidPassword(local.value)) continue;  // first password not ready yet

    try {
      Client client(s.directory, s.config.port);
      if (!client.HasToken()) {
        s.SetStatus("KeyVault token is not configured (keyvault.token)", true);
        continue;
      }
      if (!push) {
        try {
          const auto entry = client.FindHost(s.address);
          auto remote = client.GetPassword(entry.id, kPullReason);
          std::lock_guard lock(s.mutex);
          if (s.stop) return;
          if (s.pending_push) {
            s.run_now = true;  // changed locally while reading: push it next round
          } else if (remote.value == s.current.value) {
            s.synced = std::move(remote);
            s.to_apply.Clear();
            s.applying.Clear();
          } else if (remote.value != s.applying.value) {
            LOG_INFO("KeyVault host sync: KeyVault has a different password, applying it");
            s.applying = SecretString(remote.value);
            s.to_apply = std::move(remote);
          }
          s.status = "In sync";
          continue;
        } catch (const Error& error) {
          if (error.kind != Error::NotFound) throw;
          create = true;  // no login for this host yet: publish the current password
        }
      }
      client.StoreHostPassword(s.address, "CrossDesk " + s.device_name, s.device_name, local.value,
                               create ? kCreateReason : kPushReason);
      std::lock_guard lock(s.mutex);
      if (s.stop) return;
      if (s.current.value == local.value) {
        s.synced = SecretString(local.value);
        s.pending_push = false;
      } else {
        s.run_now = true;  // changed again meanwhile
      }
      s.status = create ? "Published to KeyVault" : "Pushed to KeyVault";
      LOG_INFO("KeyVault host sync: {}", s.status);
    } catch (const Error& error) {
      s.SetStatus(error.what(), true);
      // A refusal should not raise a new prompt every interval.
      if (error.kind == Error::Denied)
        wait = std::min(std::chrono::seconds(s.config.interval_sec * 4), std::chrono::seconds(3600));
    } catch (const std::exception& error) {
      s.SetStatus(std::string("unexpected error: ") + error.what(), true);
    }
  }
}

HostPasswordSync::HostPasswordSync(Config config, std::filesystem::path config_directory)
    : state_(std::make_shared<State>()) {
  state_->config = std::move(config);
  state_->directory = std::move(config_directory);
  state_->address = state_->config.host_address.empty() ? DetectTailscaleAddress()
                                                        : state_->config.host_address;
  state_->device_name = LocalDeviceName();
}

HostPasswordSync::~HostPasswordSync() {
  {
    std::lock_guard lock(state_->mutex);
    state_->stop = true;
  }
  state_->wake.notify_all();
}

void HostPasswordSync::Start(const std::string& current) {
  std::lock_guard lock(state_->mutex);
  if (state_->started) return;
  state_->started = true;
  state_->current = SecretString(current);
  state_->run_now = true;
  if (state_->address.empty()) {
    state_->status = "No Tailscale address found; set host_address in keyvault.json";
    LOG_WARN("KeyVault host sync disabled: {}", state_->status);
    return;
  }
  LOG_INFO("KeyVault host sync started for {} (every {} s)", state_->address,
           state_->config.interval_sec);
  std::thread(&State::Run, state_).detach();
}

void HostPasswordSync::OnPasswordCommitted(const std::string& password) {
  auto& s = *state_;
  {
    std::lock_guard lock(s.mutex);
    s.current = SecretString(password);
    if (!s.applying.empty() && s.applying.value == password) {
      // The GUI applied the password read from KeyVault: already in sync.
      s.synced = SecretString(password);
      s.applying.Clear();
      return;
    }
    if (s.synced.value == password) return;
    s.pending_push = true;
    s.run_now = true;
  }
  s.wake.notify_all();
}

std::optional<SecretString> HostPasswordSync::TakePasswordToApply() {
  auto& s = *state_;
  std::lock_guard lock(s.mutex);
  if (s.to_apply.empty()) return std::nullopt;
  if (s.pending_push) {
    // A local change happened after the read; it wins and is pushed next.
    s.to_apply.Clear();
    s.applying.Clear();
    return std::nullopt;
  }
  return std::optional<SecretString>(std::move(s.to_apply));
}

std::string HostPasswordSync::Status() const {
  std::lock_guard lock(state_->mutex);
  return state_->status;
}

std::string HostPasswordSync::address() const { return state_->address; }

// ---------------------------------------------------------------------------
// PasswordFetch

struct PasswordFetch::State {
  std::mutex mutex;
  bool done = false, taken = false;
  FetchResult result;
};

PasswordFetch::PasswordFetch(const Config& config, const std::filesystem::path& config_directory,
                             const std::string& address)
    : state_(std::make_shared<State>()) {
  std::thread([state = state_, port = config.port, directory = config_directory, address]() {
    FetchResult result;
    try {
      Client client(directory, port);
      if (!client.HasToken()) throw Error(Error::Unauthorized, "KeyVault token is not configured");
      const auto entry = client.FindHost(address);
      result.password =
          client.GetPassword(entry.id, "Kết nối CrossDesk tới " + lan::NormalizeAddress(address));
    } catch (const std::exception& error) {
      result.error = error.what();
    }
    std::lock_guard lock(state->mutex);
    state->result = std::move(result);
    state->done = true;
  }).detach();
}

std::optional<FetchResult> PasswordFetch::Take() {
  std::lock_guard lock(state_->mutex);
  if (!state_->done || state_->taken) return std::nullopt;
  state_->taken = true;
  return std::optional<FetchResult>(std::move(state_->result));
}

}  // namespace crossdesk::keyvault
