/*
 * KeyVault Client integration: talks to the local KeyVault Client MCP bridge
 * (http://127.0.0.1:<port>/mcp) to read and store CrossDesk LAN passwords.
 *
 * Each CrossDesk host is one KeyVault login tagged with the app target
 * "crossdesk.host" and a web target holding the host's address (for example
 * its Tailscale IP). The password is the 6 character LAN access password.
 */

#ifndef _KEYVAULT_BRIDGE_H_
#define _KEYVAULT_BRIDGE_H_

#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace crossdesk::keyvault {

inline constexpr char kHostTag[] = "crossdesk.host";
inline constexpr char kAgentName[] = "CrossDesk";
inline constexpr unsigned kDefaultPort = 47800;
// Credential store target of the MCP bearer token.
inline constexpr char kTokenTarget[] = "CrossDesk/KeyVault/token";

// <config>/keyvault.json, for example:
// {"enabled": true, "port": 47800, "host_address": "", "interval_sec": 300,
//  "host_sync": true, "controller_fetch": true}
// The bearer token is imported once from <config>/keyvault.token into the
// operating system credential store and the file is then deleted.
struct Config {
  bool enabled = false;
  unsigned port = kDefaultPort;
  // Address this machine is published under. Empty: first Tailscale address.
  std::string host_address;
  int interval_sec = 300;
  bool host_sync = true;         // keep this host's LAN password in KeyVault
  bool controller_fetch = true;  // fetch remote passwords when connecting
};

Config LoadConfig(const std::filesystem::path& config_directory);
// Writes the edited fields to keyvault.json, keeping the others.
bool SaveConfig(const std::filesystem::path& config_directory, const Config& config);
// True if a bearer token is stored (importing keyvault.token on first use).
bool HasToken(const std::filesystem::path& config_directory);
// Replaces the bearer token in the credential store (keyvault.token as fallback).
bool SaveToken(const std::filesystem::path& config_directory, const std::string& token);

// Clears its contents on destruction.
struct SecretString {
  std::string value;
  SecretString() = default;
  explicit SecretString(std::string v) : value(std::move(v)) {}
  SecretString(SecretString&& other) noexcept : value(std::move(other.value)) {}
  SecretString& operator=(SecretString&& other) noexcept;
  SecretString(const SecretString&) = delete;
  SecretString& operator=(const SecretString&) = delete;
  ~SecretString();
  void Clear();
  bool empty() const { return value.empty(); }
};

// Raised when KeyVault answers but refuses or cannot complete the request.
struct Error : std::runtime_error {
  enum Kind { Unavailable, Unauthorized, Denied, NotFound, Ambiguous, Invalid };
  Error(Kind k, const std::string& message) : std::runtime_error(message), kind(k) {}
  Kind kind;
};

struct HostEntry {
  std::string id, title, username;
  std::vector<std::string> hosts;
  std::string agent_access;
};

class Client {
 public:
  // Loads the bearer token (importing keyvault.token on first use).
  Client(const std::filesystem::path& config_directory, unsigned port);
  // Uses `token` instead of the stored one, for testing a new token.
  Client(unsigned port, SecretString token);
  bool HasToken() const { return !token_.empty(); }

  // Checks that KeyVault answers, accepts the token and offers login_upsert.
  void CheckConnection();

  // Lists all logins tagged crossdesk.host that carry at least one valid host.
  std::vector<HostEntry> ListHosts();
  // Finds the single login tagged crossdesk.host whose web target equals
  // `address`. Throws NotFound / Ambiguous.
  HostEntry FindHost(const std::string& address);
  // Returns the password of `entry_id`. KeyVault may ask the user, which can
  // take up to its 60 second approval timeout.
  SecretString GetPassword(const std::string& entry_id, const std::string& reason);
  // Creates or updates the crossdesk.host login for `address`. Returns its id.
  // KeyVault asks the user before writing unless the password is unchanged.
  std::string StoreHostPassword(const std::string& address, const std::string& title,
                                const std::string& username, const std::string& password,
                                const std::string& reason);

 private:
  // Returns the "result" of a successful JSON-RPC call.
  nlohmann::json Rpc(const std::string& method, const nlohmann::json& params);
  // Returns the parsed JSON text of a successful tools/call result.
  nlohmann::json CallTool(const std::string& name, const nlohmann::json& arguments);
  unsigned port_;
  SecretString token_;
  unsigned next_id_ = 1;
  int read_timeout_sec_ = 0;  // 0: long enough for the user's approval
};

// Collects normalized local IP addresses from lan::LocalIpInterfaces(false)
// (including Tailscale 100.64.0.0/10 and LAN interfaces), plus optional
// configured_host_address (from keyvault.json), active LAN listener_address,
// and any extra_addresses snapshot.
std::set<std::string> CollectLocalAddresses(
    const std::string& configured_host_address = {},
    const std::string& listener_address = {},
    const std::vector<std::string>& extra_addresses = {});

// True if `entry` represents the current device:
//  - `entry.id` equals non-empty `self_entry_id`, or
//  - any host in `entry.hosts` matches a normalized IP in `local_addresses`, or
//  - any host in `entry.hosts` matches `local_device_name` case-insensitively
//    (bare hostname or MagicDNS / FQDN `<hostname>.<tailnet>`).
bool IsCurrentDeviceHost(const HostEntry& entry,
                         const std::set<std::string>& local_addresses,
                         std::string_view local_device_name,
                         std::string_view self_entry_id = {});

// Filters out all entries belonging to the current device.
std::vector<HostEntry> FilterCurrentDeviceHosts(
    const std::vector<HostEntry>& entries,
    const std::set<std::string>& local_addresses,
    std::string_view local_device_name,
    std::string_view self_entry_id = {});

// First local address inside the Tailscale range 100.64.0.0/10, or empty.
std::string DetectTailscaleAddress();
bool IsTailscaleAddress(const std::string& address);

}  // namespace crossdesk::keyvault

#endif
