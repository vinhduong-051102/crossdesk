#include "keyvault/keyvault_bridge.h"

#include <httplib.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <system_error>

#include "common/credential_store.h"
#include "network/lan/lan_identity.h"
#include "rd_log.h"

namespace crossdesk::keyvault {
namespace {
// login_get waits for the user for up to 60 seconds in KeyVault Client.
constexpr int kReadTimeoutSec = 75;
constexpr size_t kMaxTokenSize = 512;
constexpr size_t kMaxResponseSize = 1 << 20;

void Cleanse(std::string& text) {
  if (!text.empty()) OPENSSL_cleanse(text.data(), text.size());
  text.clear();
}

std::string Trim(std::string text) {
  const auto not_space = [](unsigned char c) { return !std::isspace(c); };
  text.erase(text.begin(), std::find_if(text.begin(), text.end(), not_space));
  text.erase(std::find_if(text.rbegin(), text.rend(), not_space).base(), text.end());
  return text;
}

std::string Lower(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return text;
}

bool HasString(const nlohmann::json& list, const std::string& wanted) {
  if (!list.is_array()) return false;
  const auto target = Lower(wanted);
  return std::any_of(list.begin(), list.end(), [&](const nlohmann::json& item) {
    return item.is_string() && Lower(item.get<std::string>()) == target;
  });
}

bool HasExplicitPort(std::string_view text) {
  if (text.empty()) return false;
  if (text.front() == '[') {
    const auto close = text.find(']');
    return close != std::string_view::npos && close + 1 < text.size() && text[close + 1] == ':';
  }
  const auto colon = text.find(':');
  return colon != std::string_view::npos && text.find(':', colon + 1) == std::string_view::npos;
}

bool IsBareHostnameLabel(std::string_view label) {
  if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
  bool has_alpha = false;
  for (unsigned char c : label) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
      has_alpha = true;
    } else if (!((c >= '0' && c <= '9') || c == '-')) {
      return false;
    }
  }
  return has_alpha;
}

struct NormalizedHostTarget {
  std::string value;
  bool dialable = false;
};

std::optional<NormalizedHostTarget> NormalizeHostTarget(const std::string& raw) {
  const auto text = Trim(raw);
  if (text.empty() || text.size() > lan::kMaxDialEndpointSize) return std::nullopt;
  for (unsigned char c : text) {
    if (c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' || c == '@') return std::nullopt;
  }

  const bool explicit_port = HasExplicitPort(text);
  try {
    const auto endpoint = lan::ParseDialEndpoint(text, 52888);
    if (endpoint.kind == lan::DialEndpoint::IpLiteral &&
        (endpoint.host == "::" || endpoint.host == "0.0.0.0")) {
      return std::nullopt;
    }
    return NormalizedHostTarget{
        explicit_port ? lan::FormatEndpoint(endpoint.host, endpoint.port) : endpoint.host,
        true};
  } catch (const std::exception&) {
  }

  // Also accept a single-label RFC-1123 hostname (e.g. "my-pc" or "my-pc:52888")
  // so bare hostnames stored in KeyVault can still be matched and self-filtered.
  std::string_view host_part = text;
  unsigned port = 52888;
  if (explicit_port) {
    const auto colon = host_part.find(':');
    try {
      port = lan::ParsePort(std::string(host_part.substr(colon + 1)));
    } catch (const std::exception&) {
      return std::nullopt;
    }
    host_part = host_part.substr(0, colon);
  }
  if (!host_part.empty() && host_part.back() == '.') host_part.remove_suffix(1);
  if (!IsBareHostnameLabel(host_part)) return std::nullopt;
  auto lowered = Lower(std::string(host_part));
  if (explicit_port) lowered += ":" + std::to_string(port);
  return NormalizedHostTarget{std::move(lowered), false};
}

std::string StripIpv6Zone(const std::string& ip) {
  const auto percent = ip.find('%');
  return percent == std::string::npos ? ip : ip.substr(0, percent);
}

std::optional<std::string> ExtractNormalizedIp(std::string_view raw) {
  const auto text = Trim(std::string(raw));
  if (text.empty()) return std::nullopt;
  if (lan::IsIpAddress(text)) {
    const auto normalized = lan::NormalizeAddress(text);
    if (normalized == "::" || normalized == "0.0.0.0") return std::nullopt;
    return normalized;
  }
  try {
    const auto endpoint = lan::ParseDialEndpoint(text, 52888);
    if (endpoint.kind == lan::DialEndpoint::IpLiteral &&
        endpoint.host != "::" && endpoint.host != "0.0.0.0") {
      return endpoint.host;
    }
  } catch (const std::exception&) {
  }
  return std::nullopt;
}

std::string ExtractHostnameOnly(std::string_view raw) {
  auto text = Trim(std::string(raw));
  if (text.empty() || text.front() == '[') return {};
  if (ExtractNormalizedIp(text).has_value()) return {};
  if (HasExplicitPort(text)) {
    const auto colon = text.find(':');
    text.resize(colon);
  }
  while (!text.empty() && text.back() == '.') text.pop_back();
  return Lower(std::move(text));
}

bool MatchesLocalHostname(std::string_view candidate_host, std::string_view local_device_name) {
  auto local_full = Lower(Trim(std::string(local_device_name)));
  while (!local_full.empty() && local_full.back() == '.') local_full.pop_back();
  if (local_full.empty()) return false;

  const auto dot = local_full.find('.');
  const std::string_view local_short =
      dot == std::string::npos ? std::string_view(local_full)
                               : std::string_view(local_full).substr(0, dot);

  const auto host = ExtractHostnameOnly(candidate_host);
  if (host.empty()) return false;
  if (host == local_full || host == local_short) return true;
  if (host.size() > local_full.size() &&
      std::string_view(host).substr(0, local_full.size()) == local_full &&
      host[local_full.size()] == '.') {
    return true;
  }
  if (!local_short.empty() && host.size() > local_short.size() &&
      std::string_view(host).substr(0, local_short.size()) == local_short &&
      host[local_short.size()] == '.') {
    return true;
  }
  return false;
}

std::set<std::string> BuildNormalizedIpSet(const std::set<std::string>& raw_addresses) {
  std::set<std::string> normalized;
  for (const auto& address : raw_addresses) {
    if (auto ip = ExtractNormalizedIp(address)) {
      normalized.insert(*ip);
      normalized.insert(StripIpv6Zone(*ip));
    }
  }
  return normalized;
}

bool IsCurrentDeviceHostWithNormalizedIps(const HostEntry& entry,
                                          const std::set<std::string>& normalized_local_ips,
                                          std::string_view local_device_name,
                                          std::string_view self_id_trimmed) {
  if (!self_id_trimmed.empty() && Trim(entry.id) == self_id_trimmed) return true;
  for (const auto& host : entry.hosts) {
    if (auto ip = ExtractNormalizedIp(host)) {
      if (normalized_local_ips.count(*ip) != 0 ||
          normalized_local_ips.count(StripIpv6Zone(*ip)) != 0) {
        return true;
      }
    } else if (MatchesLocalHostname(host, local_device_name)) {
      return true;
    }
  }
  return false;
}

std::optional<HostEntry> ParseHostEntry(const nlohmann::json& item) {
  if (!item.is_object()) return std::nullopt;
  if (!HasString(item.value("apps", nlohmann::json::array()), kHostTag)) return std::nullopt;
  const auto id = Trim(item.value("id", std::string{}));
  if (id.empty()) return std::nullopt;

  const auto& raw_hosts = item.value("hosts", nlohmann::json::array());
  if (!raw_hosts.is_array()) return std::nullopt;
  std::vector<NormalizedHostTarget> targets;
  std::set<std::string> seen;
  for (const auto& host_item : raw_hosts) {
    if (!host_item.is_string()) continue;
    auto parsed = NormalizeHostTarget(host_item.get<std::string>());
    if (!parsed) continue;
    if (seen.insert(parsed->value).second) targets.push_back(std::move(*parsed));
  }
  if (targets.empty()) return std::nullopt;

  // Keep original relative order while preferring directly dialable endpoints
  // (IP literals and dotted DNS names) over bare single-label hostnames.
  std::stable_partition(targets.begin(), targets.end(),
                        [](const NormalizedHostTarget& t) { return t.dialable; });
  std::vector<std::string> hosts;
  hosts.reserve(targets.size());
  for (auto& t : targets) hosts.push_back(std::move(t.value));

  auto access = Lower(Trim(item.value("agent_access", std::string("ask"))));
  if (access.empty()) access = "ask";

  return HostEntry{id, item.value("title", std::string{}),
                   item.value("username", std::string{}),
                   std::move(hosts), std::move(access)};
}

// Reads <config>/keyvault.token once, moves it into the credential store and
// removes the file. Returns the stored token.
SecretString LoadToken(const std::filesystem::path& directory) {
  using credential_store::Purpose;
  credential_store::Secret stored;
  if (credential_store::Load(Purpose::Connection, kTokenTarget, stored) && !stored.text.empty())
    return SecretString(Trim(stored.text));

  const auto file = directory / "keyvault.token";
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) return {};
  std::ifstream in(file, std::ios::binary);
  std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  in.close();
  SecretString token(Trim(raw));
  Cleanse(raw);
  if (token.empty() || token.value.size() > kMaxTokenSize) {
    LOG_WARN("KeyVault: ignoring invalid keyvault.token");
    return {};
  }
  credential_store::Secret secret;
  secret.text = token.value;
  if (credential_store::Save(Purpose::Connection, kTokenTarget, secret)) {
    std::filesystem::remove(file, ec);
    LOG_INFO("KeyVault: token imported into the credential store");
  } else {
    LOG_WARN("KeyVault: credential store unavailable, keeping keyvault.token on disk");
  }
  return token;
}
}  // namespace

SecretString& SecretString::operator=(SecretString&& other) noexcept {
  if (this != &other) {
    Clear();
    value = std::move(other.value);
  }
  return *this;
}
SecretString::~SecretString() { Clear(); }
void SecretString::Clear() { Cleanse(value); }

Config LoadConfig(const std::filesystem::path& config_directory) {
  Config config;
  const auto file = config_directory / "keyvault.json";
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) return config;
  try {
    std::ifstream in(file);
    const auto j = nlohmann::json::parse(in);
    config.enabled = j.value("enabled", false);
    const int port = j.value("port", static_cast<int>(kDefaultPort));
    if (port > 0 && port < 65536) config.port = static_cast<unsigned>(port);
    // Empty means "detect the Tailscale address"; a bad value must not turn
    // the whole integration off.
    const auto host_address = j.value("host_address", std::string{});
    if (!host_address.empty()) {
      try {
        config.host_address = lan::NormalizeAddress(host_address);
      } catch (const std::exception& error) {
        LOG_WARN("KeyVault: ignoring host_address in keyvault.json: {}", error.what());
      }
    }
    config.interval_sec = std::clamp(j.value("interval_sec", 300), 30, 24 * 3600);
    config.host_sync = j.value("host_sync", true);
    config.controller_fetch = j.value("controller_fetch", true);
  } catch (const std::exception& error) {
    LOG_WARN("KeyVault: cannot read keyvault.json: {}", error.what());
    config.enabled = false;
  }
  return config;
}

bool SaveConfig(const std::filesystem::path& config_directory, const Config& config) {
  const auto file = config_directory / "keyvault.json";
  std::error_code ec;
  std::filesystem::create_directories(config_directory, ec);
  // Keep fields this version does not edit (host_address, interval_sec, ...).
  nlohmann::json j = nlohmann::json::object();
  if (std::filesystem::exists(file, ec)) {
    try {
      std::ifstream in(file);
      j = nlohmann::json::parse(in);
      if (!j.is_object()) j = nlohmann::json::object();
    } catch (const std::exception&) {
      j = nlohmann::json::object();
    }
  }
  j["enabled"] = config.enabled;
  j["port"] = config.port;
  j["host_sync"] = config.host_sync;
  j["controller_fetch"] = config.controller_fetch;
  if (!j.contains("interval_sec")) j["interval_sec"] = config.interval_sec;
  if (!j.contains("host_address")) j["host_address"] = config.host_address;
  auto temporary = file;
  temporary += ".tmp";
  {
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    out << j.dump(2) << '\n';
    if (!out) return false;
  }
  std::filesystem::rename(temporary, file, ec);
  if (ec) {
    LOG_WARN("KeyVault: cannot save keyvault.json: {}", ec.message());
    std::filesystem::remove(temporary, ec);
    return false;
  }
  return true;
}

bool HasToken(const std::filesystem::path& config_directory) {
  return !LoadToken(config_directory).empty();
}

bool SaveToken(const std::filesystem::path& config_directory, const std::string& token) {
  SecretString value(Trim(token));
  if (value.empty() || value.value.size() > kMaxTokenSize) return false;
  credential_store::Secret secret;
  secret.text = value.value;
  std::error_code ec;
  const auto file = config_directory / "keyvault.token";
  if (credential_store::Save(credential_store::Purpose::Connection, kTokenTarget, secret)) {
    std::filesystem::remove(file, ec);
    return true;
  }
  // No credential store (for example a Linux session without a keyring):
  // keep the token in the config directory, as an imported file would be.
  LOG_WARN("KeyVault: credential store unavailable, saving keyvault.token on disk");
  std::filesystem::create_directories(config_directory, ec);
  std::ofstream out(file, std::ios::binary | std::ios::trunc);
  out << value.value;
  out.close();
  std::filesystem::permissions(file, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace, ec);
  return static_cast<bool>(out);
}

Client::Client(const std::filesystem::path& config_directory, unsigned port)
    : port_(port), token_(LoadToken(config_directory)) {}

Client::Client(unsigned port, SecretString token) : port_(port), token_(std::move(token)) {}

nlohmann::json Client::Rpc(const std::string& method, const nlohmann::json& params) {
  if (token_.empty()) throw Error(Error::Unauthorized, "KeyVault token is not configured");
  httplib::Client http("127.0.0.1", static_cast<int>(port_));
  http.set_connection_timeout(3);
  http.set_read_timeout(read_timeout_sec_ > 0 ? read_timeout_sec_ : kReadTimeoutSec);
  http.set_write_timeout(10);
  http.set_keep_alive(false);

  const nlohmann::json request = {
      {"jsonrpc", "2.0"}, {"id", next_id_++}, {"method", method}, {"params", params}};
  std::string body = request.dump();
  std::string authorization = "Bearer " + token_.value;
  httplib::Headers headers = {{"Authorization", authorization}};
  auto result = http.Post("/mcp", headers, body, "application/json");
  Cleanse(authorization);
  Cleanse(body);  // may contain a password for login_upsert

  if (!result)
    throw Error(Error::Unavailable,
                "KeyVault Client is not reachable on 127.0.0.1:" + std::to_string(port_) +
                    " (" + httplib::to_string(result.error()) + ")");
  if (result->status == 401) throw Error(Error::Unauthorized, "KeyVault rejected the token");
  if (result->status != 200)
    throw Error(Error::Unavailable, "KeyVault HTTP " + std::to_string(result->status));
  if (result->body.size() > kMaxResponseSize) throw Error(Error::Invalid, "KeyVault response too large");

  nlohmann::json response;
  try {
    response = nlohmann::json::parse(result->body);
  } catch (const std::exception&) {
    Cleanse(result->body);
    throw Error(Error::Invalid, "KeyVault returned invalid JSON");
  }
  Cleanse(result->body);
  if (response.contains("error")) {
    const auto& e = response["error"];
    throw Error(Error::Invalid, "KeyVault: " + e.value("message", std::string("RPC error")));
  }
  auto r = response.value("result", nlohmann::json::object());
  response.clear();
  return r;
}

void Client::CheckConnection() {
  read_timeout_sec_ = 10;  // tools/list never waits for the user
  const auto result = Rpc("tools/list", nlohmann::json::object());
  for (const auto& tool : result.value("tools", nlohmann::json::array()))
    if (tool.is_object() && tool.value("name", std::string{}) == "login_upsert") return;
  throw Error(Error::Invalid, "KeyVault Client is too old (needs 1.6 or newer)");
}

nlohmann::json Client::CallTool(const std::string& name, const nlohmann::json& arguments) {
  auto r = Rpc("tools/call", {{"name", name}, {"arguments", arguments}});
  const auto& content = r.value("content", nlohmann::json::array());
  std::string text = content.is_array() && !content.empty() && content[0].is_object()
                         ? content[0].value("text", std::string{})
                         : std::string{};
  if (r.value("isError", false)) {
    // KeyVault Client >= 1.6 adds a machine readable "code" to tool errors.
    const auto code = r.value("code", std::string{});
    const auto kind = code == "denied"      ? Error::Denied
                      : code == "not_found" ? Error::NotFound
                      : code == "not_ready" ? Error::Unavailable
                                            : Error::Invalid;
    throw Error(kind, "KeyVault: " + text);
  }
  try {
    auto parsed = nlohmann::json::parse(text);
    Cleanse(text);
    r.clear();
    return parsed;
  } catch (const std::exception&) {
    Cleanse(text);
    throw Error(Error::Invalid, "KeyVault returned an unexpected tool result");
  }
}

std::vector<HostEntry> Client::ListHosts() {
  const auto result = CallTool("logins_search", {{"query", kHostTag}, {"agent", kAgentName}});
  std::vector<HostEntry> hosts;
  for (const auto& item : result.value("logins", nlohmann::json::array())) {
    auto entry = ParseHostEntry(item);
    if (!entry) continue;
    if (!HasString(item.value("apps", nlohmann::json::array()), kHostTag)) continue;
    hosts.push_back(std::move(*entry));
  }
  return hosts;
}

HostEntry Client::FindHost(const std::string& address) {
  const auto wanted = lan::NormalizeAddress(address);
  const auto result = CallTool("logins_search", {{"query", wanted}, {"agent", kAgentName}});
  std::vector<HostEntry> found;
  for (const auto& item : result.value("logins", nlohmann::json::array())) {
    if (!item.is_object()) continue;
    if (!HasString(item.value("apps", nlohmann::json::array()), kHostTag)) continue;
    if (!HasString(item.value("hosts", nlohmann::json::array()), wanted)) continue;
    if (auto parsed = ParseHostEntry(item); parsed) {
      found.push_back(std::move(*parsed));
    } else {
      std::vector<std::string> hosts;
      for (const auto& host_item : item.value("hosts", nlohmann::json::array()))
        if (host_item.is_string()) hosts.push_back(host_item.get<std::string>());
      auto access = Lower(Trim(item.value("agent_access", std::string("ask"))));
      if (access.empty()) access = "ask";
      found.push_back({item.value("id", std::string{}), item.value("title", std::string{}),
                       item.value("username", std::string{}), std::move(hosts), std::move(access)});
    }
  }
  if (found.empty()) throw Error(Error::NotFound, "KeyVault has no CrossDesk login for " + wanted);
  if (found.size() > 1)
    throw Error(Error::Ambiguous, "KeyVault has several CrossDesk logins for " + wanted);
  return found.front();
}

SecretString Client::GetPassword(const std::string& entry_id, const std::string& reason) {
  auto result = CallTool("login_get", {{"id", entry_id}, {"agent", kAgentName}, {"reason", reason}});
  SecretString password(result.value("password", std::string{}));
  if (result.contains("password") && result["password"].is_string()) {
    auto& field = result["password"].get_ref<std::string&>();
    Cleanse(field);
  }
  if (!lan::ValidPassword(password.value))
    throw Error(Error::Invalid, "KeyVault password is not a valid CrossDesk LAN password (6 letters or digits)");
  return password;
}

std::string Client::StoreHostPassword(const std::string& address, const std::string& title,
                                      const std::string& username, const std::string& password,
                                      const std::string& reason) {
  if (!lan::ValidPassword(password)) throw Error(Error::Invalid, "Invalid CrossDesk LAN password");
  nlohmann::json args = {{"agent", kAgentName},
                         {"reason", reason},
                         {"app", kHostTag},
                         {"hosts", nlohmann::json::array({lan::NormalizeAddress(address)})},
                         {"title", title},
                         {"username", username},
                         {"password", password}};
  const auto result = CallTool("login_upsert", args);
  if (args.contains("password")) Cleanse(args["password"].get_ref<std::string&>());
  return result.value("id", std::string{});
}

std::set<std::string> CollectLocalAddresses(const std::string& configured_host_address,
                                            const std::string& listener_address,
                                            const std::vector<std::string>& extra_addresses) {
  std::set<std::string> raw;
  for (const auto& item : lan::LocalIpInterfaces(false)) raw.insert(item.address);
  if (!configured_host_address.empty()) raw.insert(configured_host_address);
  if (!listener_address.empty()) raw.insert(listener_address);
  for (const auto& address : extra_addresses) raw.insert(address);
  return BuildNormalizedIpSet(raw);
}

bool IsCurrentDeviceHost(const HostEntry& entry, const std::set<std::string>& local_addresses,
                         std::string_view local_device_name, std::string_view self_entry_id) {
  const auto normalized = BuildNormalizedIpSet(local_addresses);
  return IsCurrentDeviceHostWithNormalizedIps(entry, normalized, local_device_name,
                                              Trim(std::string(self_entry_id)));
}

std::vector<HostEntry> FilterCurrentDeviceHosts(
    const std::vector<HostEntry>& entries, const std::set<std::string>& local_addresses,
    std::string_view local_device_name, std::string_view self_entry_id) {
  const auto normalized = BuildNormalizedIpSet(local_addresses);
  const auto self_id = Trim(std::string(self_entry_id));
  std::vector<HostEntry> result;
  result.reserve(entries.size());
  for (const auto& entry : entries) {
    if (!IsCurrentDeviceHostWithNormalizedIps(entry, normalized, local_device_name, self_id))
      result.push_back(entry);
  }
  return result;
}

bool IsTailscaleAddress(const std::string& address) {
  unsigned a = 0, b = 0, c = 0, d = 0;
  char tail = 0;
  if (std::sscanf(address.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4) return false;
  return a == 100 && b >= 64 && b <= 127 && c <= 255 && d <= 255;
}

std::string DetectTailscaleAddress() {
  for (const auto& item : lan::LocalIpInterfaces(false))
    if (IsTailscaleAddress(item.address)) return item.address;
  return {};
}

}  // namespace crossdesk::keyvault
