#include <aegis/control/native_controller_sessions.hpp>
#include <iostream>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

using namespace aegis::control;
namespace crypto = aegis::crypto;
static unsigned checks{};
static void require(bool ok, const char* label) {
    if (!ok) throw std::runtime_error(label);
    ++checks; std::cout << "PASS: " << label << '\n';
}
static void denied(NativeControllerSessions& sessions, const std::string& id,
        ExtensionGrantDirection direction) {
    int fd[2]{-1,-1};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fd) == 0,
        "connected Unix transaction fixture");
    const bool result = sessions.serve_connected(fd[0], id, direction);
    char byte{};
    const auto count = ::recv(fd[1], &byte, 1, MSG_DONTWAIT);
    ::close(fd[0]); ::close(fd[1]);
    require(!result && count == 0, "denied transaction closes without challenge or credentials");
}
int main() {
    try {
        crypto::Ed25519KeyPair ed{};
        crypto::MlDsa65KeyPair pq{};
        require(crypto::ed25519_generate_key_pair(ed) &&
                crypto::ml_dsa_65_generate_key_pair(pq), "independent client identity keys");
        NativeCredentialIpcSession s{};
        s.authorized_uid = ::geteuid(); s.session_id = "authorized-session";
        s.initiator_id = "authorized-client";
        s.initiator_keys = {ed.public_key, pq.public_key};
        s.direction = ExtensionGrantDirection::outbound;
        unsigned issued{};
        const auto issue = [&](const auto&, NativeCredentialSet&) { ++issued; return false; };
        const auto no = [] { return false; };
        const auto expiry = native_credential_time() + 60;
        NativeControllerSessions registry;
        denied(registry, s.session_id, s.direction);
        require(registry.size() == 0 && issued == 0, "requests never enroll an unknown session");
        auto invalid = s; invalid.initiator_keys = {};
        require(!registry.enroll(invalid, expiry, no, issue), "empty trusted identity keys denied");
        invalid = s; invalid.session_id.clear();
        require(!registry.enroll(invalid, expiry, no, issue), "empty session denied");
        invalid = s; invalid.authorized_uid = static_cast<uid_t>(-1);
        require(!registry.enroll(invalid, expiry, no, issue), "invalid peer UID denied");
        require(!registry.enroll(s, native_credential_time(), no, issue), "expired enrollment denied");
        require(!registry.enroll(s, expiry, {}, issue), "missing authorization callback denied");
        require(!registry.enroll(s, expiry, no, {}), "missing Controller issuer denied");
        require(registry.enroll(s, expiry, no, issue), "trusted session enrollment accepted");
        require(!registry.enroll(s, expiry, [] { return true; }, issue), "session ownership cannot be overwritten");
        denied(registry, s.session_id, s.direction);
        require(issued == 0, "current authorization denial causes zero issuance");
        const auto other_direction = ExtensionGrantDirection::return_path;
        denied(registry, s.session_id, other_direction);
        auto back = s; back.direction = other_direction;
        require(registry.enroll(back, expiry, no, issue) && registry.size() == 2,
            "forward and return sessions have independent registrations");
        require(registry.revoke(s.session_id, s.direction) && registry.size() == 1,
            "revocation removes only the selected direction");
        denied(registry, s.session_id, s.direction);
        require(!registry.revoke(s.session_id, s.direction), "repeated revocation cannot restore session");
        require(registry.enroll(s, expiry, [&registry, s] {
                (void)registry.revoke(s.session_id, s.direction); return true;
            }, issue), "revocation-during-authorization fixture enrolled");
        denied(registry, s.session_id, s.direction);
        require(issued == 0, "revocation during authorization cannot issue or challenge");
        require(registry.enroll(s, expiry, []() -> bool {
                throw std::runtime_error("authorization unavailable");
            }, issue), "authorization failure fixture enrolled");
        denied(registry, s.session_id, s.direction);
        require(issued == 0, "authorization exception fails closed");
        NativeControllerSessions bounded;
        for (std::size_t i = 0; i < NativeControllerSessions::capacity; ++i) {
            auto item = s; item.session_id += std::to_string(i);
            require(bounded.enroll(item, expiry, no, issue), "bounded registry fixture enrollment");
        }
        require(!bounded.enroll(s, expiry, no, issue), "registry capacity enforced");
        require(bounded.revoke(s.session_id + "0", s.direction) &&
                bounded.enroll(s, expiry, no, issue), "revocation releases registry capacity");
        std::cout << "CONTROLLER SESSION DISPATCH PASS checks=" << checks << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n'; return 1;
    }
}
