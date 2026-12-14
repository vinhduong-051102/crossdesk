// Unit tests for the KeyVault host list current-device filter.
//
// FilterCurrentDeviceHosts() must drop every entry that represents the local
// machine (matching self entry id, any local IP, or the local hostname in
// bare or MagicDNS form) while keeping all other machines. The tests inject
// fixed local address sets, so they run without a KeyVault server and without
// depending on the real network configuration of the test machine.

#include "keyvault/keyvault_bridge.h"

#include <httplib.h>

#include <algorithm>
#include <iostream>
#include <nlohmann/json.hpp>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

void Check(bool condition, const char* name) {
  if (!condition) {
    std::cerr << "FAIL: " << name << "\n";
    ++g_failures;
  }
}

crossdesk::keyvault::HostEntry MakeEntry(std::string id, std::vector<std::string> hosts,
                                         std::string access = "ask") {
  crossdesk::keyvault::HostEntry entry;
  entry.id = std::move(id);
  entry.title = "test-" + entry.id;
  entry.username = "user";
  entry.hosts = std::move(hosts);
  entry.agent_access = std::move(access);
  return entry;
}

bool HasId(const std::vector<crossdesk::keyvault::HostEntry>& entries,
           const std::string& id) {
  return std::any_of(entries.begin(), entries.end(),
                     [&id](const auto& entry) { return entry.id == id; });
}

// Runs one filter scenario and checks the surviving ids.
void RunFilterCase(const char* name,
                   const std::vector<crossdesk::keyvault::HostEntry>& entries,
                   const std::set<std::string>& local_addresses,
                   const std::string& device_name, const std::string& self_id,
                   const std::vector<std::string>& expected_kept) {
  const auto result = crossdesk::keyvault::FilterCurrentDeviceHosts(
      entries, local_addresses, device_name, self_id);
  Check(result.size() == expected_kept.size(), name);
  for (const auto& id : expected_kept) Check(HasId(result, id), name);
  for (const auto& entry : entries) {
    const auto expected = std::find(expected_kept.begin(), expected_kept.end(), entry.id) !=
                          expected_kept.end();
    Check(HasId(result, entry.id) == expected, name);
  }
}

void TestSelfEntryId() {
  const std::set<std::string> ips{"192.168.1.10"};
  RunFilterCase("self-entry-id",
                {MakeEntry("self-1", {"192.168.1.20"}),
                 MakeEntry("other-1", {"192.168.1.99"})},
                ips, "pc", "self-1", {"other-1"});
  // An empty self id must never match, not even an entry with an empty id.
  RunFilterCase("empty-self-id",
                {MakeEntry("", {"192.168.1.20"}),
                 MakeEntry("other-1", {"192.168.1.99"})},
                ips, "pc", "", {"", "other-1"});
  // Whitespace around the id is trimmed before comparing.
  RunFilterCase("self-id-trimmed",
                {MakeEntry(" self-1 ", {"192.168.1.20"}),
                 MakeEntry("other-1", {"192.168.1.99"})},
                ips, "pc", "self-1", {"other-1"});
}

void TestLocalIpMatches() {
  const std::set<std::string> ips{"192.168.1.50", "100.101.102.103", "fd00::1"};
  RunFilterCase("lan-ip",
                {MakeEntry("a", {"192.168.1.50"}),
                 MakeEntry("b", {"192.168.1.99"})},
                ips, "pc", "", {"b"});
  RunFilterCase("tailscale-ip",
                {MakeEntry("a", {"100.101.102.103"}),
                 MakeEntry("b", {"100.200.1.1"})},
                ips, "pc", "", {"b"});
  RunFilterCase("ipv6-ip",
                {MakeEntry("a", {"fd00::1"}),
                 MakeEntry("b", {"fd00::2"})},
                ips, "pc", "", {"b"});
  // Ports and URL-like forms normalize to the same IP.
  RunFilterCase("ip-with-port",
                {MakeEntry("a", {"192.168.1.50:52888"}),
                 MakeEntry("b", {"192.168.1.99:52888"})},
                ips, "pc", "", {"b"});
  // One local host among several still marks the entry as self.
  RunFilterCase("mixed-hosts",
                {MakeEntry("a", {"other-pc", "192.168.1.50"}),
                 MakeEntry("b", {"remote-pc"})},
                ips, "pc", "", {"b"});
  // Wildcard addresses never count as local matches.
  RunFilterCase("wildcard-not-local",
                {MakeEntry("a", {"0.0.0.0"}),
                 MakeEntry("b", {"::"})},
                ips, "pc", "", {"a", "b"});
}

void TestHostnameMatches() {
  RunFilterCase("bare-hostname",
                {MakeEntry("a", {"my-pc"}),
                 MakeEntry("b", {"other-pc"})},
                {}, "my-pc", "", {"b"});
  RunFilterCase("hostname-case-insensitive",
                {MakeEntry("a", {"MY-PC:52888"}),
                 MakeEntry("b", {"OTHER-PC"})},
                {}, "My-Pc", "", {"b"});
  // MagicDNS form: entry stores the full name, device name may be short or full.
  RunFilterCase("magicdns-full-device-name",
                {MakeEntry("a", {"my-pc.tailnet-1234.ts.net"}),
                 MakeEntry("b", {"other.tailnet-1234.ts.net"})},
                {}, "my-pc.tailnet-1234.ts.net", "", {"b"});
  RunFilterCase("magicdns-short-device-name",
                {MakeEntry("a", {"my-pc.tailnet-1234.ts.net"}),
                 MakeEntry("b", {"other.tailnet-1234.ts.net"})},
                {}, "my-pc", "", {"b"});
  // A different machine whose name merely starts with the local short name
  // must survive: "mypc" is not "my-pc.<tail>".
  RunFilterCase("similar-hostname-kept",
                {MakeEntry("a", {"mypc.tailnet-1234.ts.net"}),
                 MakeEntry("b", {"other-pc"})},
                {}, "my-pc", "", {"a", "b"});
  // Empty device name disables hostname matching.
  RunFilterCase("empty-device-name",
                {MakeEntry("a", {"my-pc"}),
                 MakeEntry("b", {"other-pc"})},
                {}, "", "", {"a", "b"});
}

void TestNoOverFiltering() {
  const std::set<std::string> ips{"192.168.1.50"};
  RunFilterCase("no-over-filtering",
                {MakeEntry("work", {"10.0.0.5"}),
                 MakeEntry("home", {"home.tailnet.ts.net", "192.168.8.5"}),
                 MakeEntry("office", {"office-pc"})},
                ips, "my-pc", "self-1", {"work", "home", "office"});
}

void TestCollectLocalAddressesIncludesInputs() {
  const auto addresses = crossdesk::keyvault::CollectLocalAddresses(
      "192.168.77.8", "100.64.0.9:52888", {"172.16.5.6"});
  Check(addresses.count("192.168.77.8") != 0, "collect-configured-host-address");
  Check(addresses.count("100.64.0.9") != 0, "collect-listener-address");
  Check(addresses.count("172.16.5.6") != 0, "collect-extra-address");
  // lan::LocalIpInterfaces() skips loopback interfaces on every platform, so
  // 127.0.0.1/::1 must never appear even though enumeration ran for real.
  Check(addresses.count("127.0.0.1") == 0 && addresses.count("::1") == 0,
        "collect-skips-loopback");

  // End-to-end filter check with collected config.host_address and listener_address.
  RunFilterCase("filter-collected-config-and-listener",
                {MakeEntry("cfg", {"192.168.77.8"}),
                 MakeEntry("lst", {"100.64.0.9"}),
                 MakeEntry("remote", {"100.64.0.10"})},
                addresses, "other-device", "", {"remote"});
}

void TestTailscaleRangeBoundaries() {
  Check(crossdesk::keyvault::IsTailscaleAddress("100.64.0.0"), "tailscale-range-start");
  Check(crossdesk::keyvault::IsTailscaleAddress("100.127.255.255"), "tailscale-range-end");
  Check(!crossdesk::keyvault::IsTailscaleAddress("100.63.255.255"), "tailscale-below-range");
  Check(!crossdesk::keyvault::IsTailscaleAddress("100.128.0.0"), "tailscale-above-range");
  Check(!crossdesk::keyvault::IsTailscaleAddress("192.168.1.1"), "tailscale-lan-ip");
}

nlohmann::json WrapMcpToolResult(const nlohmann::json& id, const nlohmann::json& payload,
                                 bool is_error = false, const std::string& code = {}) {
  nlohmann::json result = {
      {"content", nlohmann::json::array({{{"type", "text"}, {"text", payload.dump()}}})},
      {"isError", is_error}};
  if (!code.empty()) result["code"] = code;
  return {{"jsonrpc", "2.0"}, {"id", id}, {"result", result}};
}

void TestListHostsAndErrors() {
  using crossdesk::keyvault::Client;
  using crossdesk::keyvault::Error;
  using crossdesk::keyvault::SecretString;

  // 1. Empty token fails immediately with Unauthorized without touching network.
  {
    Client client(1, SecretString{});
    bool threw_unauth = false;
    try {
      (void)client.ListHosts();
    } catch (const Error& e) {
      threw_unauth = (e.kind == Error::Unauthorized);
    }
    Check(threw_unauth, "list-hosts-empty-token-unauthorized");
  }

  // 2. Spin up a local mock KeyVault MCP server on an ephemeral port.
  httplib::Server server;
  server.Post("/mcp", [](const httplib::Request& req, httplib::Response& res) {
    const auto auth = req.get_header_value("Authorization");
    if (auth != "Bearer valid-token") {
      res.status = 401;
      res.set_content("Unauthorized", "text/plain");
      return;
    }
    const auto rpc = nlohmann::json::parse(req.body);
    const auto id = rpc.value("id", nlohmann::json(1));
    const auto params = rpc.value("params", nlohmann::json::object());
    const auto tool = params.value("name", std::string{});
    const auto args = params.value("arguments", nlohmann::json::object());

    if (tool == "logins_search") {
      const nlohmann::json logins = nlohmann::json::array({
          {{"id", "ok-always"},
           {"title", "Workstation"},
           {"username", "alice"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array({"work-pc", "100.64.0.5"})},
           {"agent_access", "always"}},
          {{"id", "ok-dns"},
           {"title", "Lab"},
           {"username", "bob"},
           {"apps", nlohmann::json::array({"CROSSDESK.HOST"})},
           {"hosts", nlohmann::json::array({"lab.tailnet.ts.net:52888"})},
           {"agent_access", "ask"}},
          {{"id", "ok-never"},
           {"title", "Locked"},
           {"username", "carol"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array({"192.168.1.40"})},
           {"agent_access", "never"}},
          {{"id", "wrong-app"},
           {"title", "WebApp"},
           {"apps", nlohmann::json::array({"other.app"})},
           {"hosts", nlohmann::json::array({"192.168.1.41"})}},
          {{"id", "empty-hosts"},
           {"title", "NoHost"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array()}},
          {{"id", "wildcard-only"},
           {"title", "Wildcard"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array({"0.0.0.0", "::"})}},
          {{"id", "invalid-hosts"},
           {"title", "BadUrl"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array({"http://bad/path", "has space"})}},
          {{"id", ""},
           {"title", "MissingId"},
           {"apps", nlohmann::json::array({"crossdesk.host"})},
           {"hosts", nlohmann::json::array({"192.168.1.42"})}},
      });
      res.status = 200;
      res.set_content(WrapMcpToolResult(id, {{"logins", logins}}).dump(), "application/json");
      return;
    }

    if (tool == "login_get") {
      if (args.value("id", std::string{}) == "ok-never") {
        nlohmann::json result = {
            {"content", nlohmann::json::array({{{"type", "text"}, {"text", "Access denied by policy"}}})},
            {"isError", true},
            {"code", "denied"}};
        res.status = 200;
        res.set_content(nlohmann::json({{"jsonrpc", "2.0"}, {"id", id}, {"result", result}}).dump(),
                        "application/json");
        return;
      }
      if (args.value("id", std::string{}) == "not-ready") {
        nlohmann::json result = {
            {"content", nlohmann::json::array({{{"type", "text"}, {"text", "Vault locked"}}})},
            {"isError", true},
            {"code", "not_ready"}};
        res.status = 200;
        res.set_content(nlohmann::json({{"jsonrpc", "2.0"}, {"id", id}, {"result", result}}).dump(),
                        "application/json");
        return;
      }
    }

    res.status = 400;
  });

  const int port = server.bind_to_any_port("127.0.0.1");
  Check(port > 0, "mock-keyvault-bind-port");
  std::thread server_thread([&server]() { server.listen_after_bind(); });

  // 2a. Valid token: keeps only crossdesk.host entries with >=1 valid host.
  {
    Client client(static_cast<unsigned>(port), SecretString("valid-token"));
    const auto hosts = client.ListHosts();
    Check(hosts.size() == 3, "list-hosts-valid-count");
    Check(HasId(hosts, "ok-always"), "list-hosts-keeps-always");
    Check(HasId(hosts, "ok-dns"), "list-hosts-keeps-dns-case-insensitive-app");
    Check(HasId(hosts, "ok-never"), "list-hosts-keeps-never-entry");
    Check(!HasId(hosts, "wrong-app"), "list-hosts-drops-wrong-app");
    Check(!HasId(hosts, "empty-hosts"), "list-hosts-drops-empty-hosts");
    Check(!HasId(hosts, "wildcard-only"), "list-hosts-drops-wildcard-hosts");
    Check(!HasId(hosts, "invalid-hosts"), "list-hosts-drops-invalid-hosts");
    Check(!HasId(hosts, ""), "list-hosts-drops-empty-id");

    // Dialable IP is partitioned ahead of bare hostname; agent_access preserved.
    for (const auto& h : hosts) {
      if (h.id == "ok-always") {
        Check(h.hosts.size() == 2 && h.hosts[0] == "100.64.0.5" && h.hosts[1] == "work-pc",
              "list-hosts-dialable-first");
        Check(h.agent_access == "always", "list-hosts-access-always");
      }
      if (h.id == "ok-never") {
        Check(h.agent_access == "never", "list-hosts-access-never");
      }
    }

    // agent_access: "never" entry returns Error::Denied on GetPassword.
    bool threw_denied = false;
    try {
      (void)client.GetPassword("ok-never", "Connect");
    } catch (const Error& e) {
      threw_denied = (e.kind == Error::Denied);
    }
    Check(threw_denied, "get-password-agent-access-never-denied");

    // Locked vault returns Error::Unavailable.
    bool threw_not_ready = false;
    try {
      (void)client.GetPassword("not-ready", "Connect");
    } catch (const Error& e) {
      threw_not_ready = (e.kind == Error::Unavailable);
    }
    Check(threw_not_ready, "get-password-not-ready-unavailable");
  }

  // 2b. Wrong token returns Error::Unauthorized.
  {
    Client client(static_cast<unsigned>(port), SecretString("wrong-token"));
    bool threw_unauth = false;
    try {
      (void)client.ListHosts();
    } catch (const Error& e) {
      threw_unauth = (e.kind == Error::Unauthorized);
    }
    Check(threw_unauth, "list-hosts-wrong-token-unauthorized");
  }

  server.stop();
  server_thread.join();

  // 3. Unreachable KeyVault (stopped server port) returns Error::Unavailable.
  {
    Client client(static_cast<unsigned>(port), SecretString("valid-token"));
    bool threw_unavail = false;
    try {
      (void)client.ListHosts();
    } catch (const Error& e) {
      threw_unavail = (e.kind == Error::Unavailable);
    }
    Check(threw_unavail, "list-hosts-unreachable-unavailable");
  }
}

}  // namespace

int main() {
  TestSelfEntryId();
  TestLocalIpMatches();
  TestHostnameMatches();
  TestNoOverFiltering();
  TestCollectLocalAddressesIncludesInputs();
  TestTailscaleRangeBoundaries();
  TestListHostsAndErrors();
  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "keyvault_host_filter_test: all checks passed\n";
  return 0;
}
