/*
 * Two-way sync of this host's LAN access password with KeyVault Client, and
 * asynchronous lookup of remote host passwords for outgoing LAN connections.
 *
 * Host rules:
 *  - A password committed by CrossDesk (reset, manual change, first start) is
 *    pushed to KeyVault with login_upsert. KeyVault asks the user first.
 *  - Otherwise KeyVault is the source of truth: every interval the worker reads
 *    the login and hands a different password to the GUI thread to apply.
 *  - If KeyVault has no login for this host yet, the current password is pushed.
 *
 * Requests can wait up to a minute for the user's approval in KeyVault, so the
 * worker threads are detached and share their state: closing CrossDesk never
 * waits for them.
 */

#ifndef _KEYVAULT_SYNC_H_
#define _KEYVAULT_SYNC_H_

#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "keyvault/keyvault_bridge.h"

namespace crossdesk::keyvault {

class HostPasswordSync {
 public:
  HostPasswordSync(Config config, std::filesystem::path config_directory);
  ~HostPasswordSync();
  HostPasswordSync(const HostPasswordSync&) = delete;
  HostPasswordSync& operator=(const HostPasswordSync&) = delete;

  // GUI thread. `current` is the committed LAN password (may be empty while
  // the first password is still being generated).
  void Start(const std::string& current);
  // GUI thread, from SessionManager::Hooks::password_committed.
  void OnPasswordCommitted(const std::string& password);
  // GUI thread: a password from KeyVault that should be applied with
  // SessionManager::SetPassword, if any.
  std::optional<SecretString> TakePasswordToApply();
  // Last error or state, for logs and diagnostics.
  std::string Status() const;
  std::string address() const;
  // KeyVault entry id of this machine's crossdesk.host login, once found or published.
  std::string self_entry_id() const;

  struct State;

 private:
  std::shared_ptr<State> state_;
};

struct FetchResult {
  SecretString password;
  std::string error;
  Error::Kind error_kind = Error::Unavailable;
};

// Looks up the KeyVault login (directly by `entry_id` when non-empty, or by
// `address` otherwise) and reads its password on a detached thread. KeyVault
// may ask the user, so this can take up to a minute.
class PasswordFetch {
 public:
  PasswordFetch(const Config& config, const std::filesystem::path& config_directory,
                const std::string& address, const std::string& entry_id = {});
  // Non-blocking. Returns the result once, when it is ready.
  std::optional<FetchResult> Take();

  struct State;

 private:
  std::shared_ptr<State> state_;
};

struct HostListResult {
  std::vector<HostEntry> hosts;
  std::string error;
  Error::Kind error_kind = Error::Unavailable;
};

// Queries KeyVault for remote CrossDesk hosts on a detached thread and excludes
// entries belonging to the current device.
class HostListFetch {
 public:
  HostListFetch(const Config& config, const std::filesystem::path& config_directory,
                std::string self_entry_id = {}, std::string listener_address = {},
                std::vector<std::string> extra_local_addresses = {},
                std::string local_device_name = {});
  HostListFetch(const Config& config, const std::filesystem::path& config_directory,
                std::set<std::string> local_addresses, std::string local_device_name,
                std::string self_entry_id = {});
  // Non-blocking. Returns the result once, when it is ready.
  std::optional<HostListResult> Take();

  struct State;

 private:
  std::shared_ptr<State> state_;
};

std::string LocalDeviceName();

}  // namespace crossdesk::keyvault

#endif
