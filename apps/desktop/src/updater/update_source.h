/*
 * Where this build looks for updates: GitHub Releases of CROSSDESK_UPDATE_REPO.
 *
 *  manifest: https://github.com/<repo>/releases/latest/download/version.json
 *  package:  https://github.com/<repo>/releases/download/v<version>/<filename>
 *
 * version.json and its per-platform envelopes are still signed with the
 * Ed25519 key whose public half is compiled in as CROSSDESK_UPDATE_PUBLIC_KEY,
 * and every package is checked against the signed SHA-256 and size.
 * GitHub answers both URLs with a redirect to its asset storage, so clients
 * must follow redirects.
 */

#ifndef _UPDATE_SOURCE_H_
#define _UPDATE_SOURCE_H_

#include <string>

#ifndef CROSSDESK_UPDATE_REPO
#define CROSSDESK_UPDATE_REPO "vinhduong-051102/crossdesk"
#endif

namespace crossdesk::updater {

inline constexpr char kUpdateHost[] = "github.com";
inline constexpr char kUpdateOrigin[] = "https://github.com";
inline constexpr char kUpdateRepo[] = CROSSDESK_UPDATE_REPO;

inline std::string ManifestPath() {
  return std::string("/") + kUpdateRepo + "/releases/latest/download/version.json";
}
inline std::string ManifestUrl() { return std::string(kUpdateOrigin) + ManifestPath(); }

// Path on kUpdateOrigin of a release asset. Release tags are "v" + version.
inline std::string ReleaseAssetPath(const std::string& version, const std::string& filename) {
  return std::string("/") + kUpdateRepo + "/releases/download/v" + version + "/" + filename;
}
inline std::string ReleaseAssetUrl(const std::string& version, const std::string& filename) {
  return std::string(kUpdateOrigin) + ReleaseAssetPath(version, filename);
}
inline std::string ReleasesPage() {
  return std::string(kUpdateOrigin) + "/" + kUpdateRepo + "/releases";
}

}  // namespace crossdesk::updater

#endif
