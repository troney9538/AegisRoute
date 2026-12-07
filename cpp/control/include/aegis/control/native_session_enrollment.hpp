#pragma once
#include <aegis/control/native_credential_ipc.hpp>
#include <set>

namespace aegis::control {
struct NativePendingSessionReceipt {
    std::string session_id;
    ExtensionGrantDirection direction{};
    std::uint8_t hop_count{};
    std::uint64_t expires_at{};
    bool route_allocated{false};
    std::uint64_t inventory_generation{};
    std::vector<std::uint64_t> hop_circuit_ids{};
    std::vector<std::string> relay_ids{};
};

[[nodiscard]] inline std::vector<std::uint8_t> native_enrollment_proof_body(
    uid_t uid, std::string_view initiator,
    const std::array<std::uint8_t, 32>& nonce,
    ExtensionGrantDirection direction, std::uint8_t hops)
{
    if (!native_credential_identifier(initiator) ||
        (direction != ExtensionGrantDirection::outbound && direction != ExtensionGrantDirection::return_path) ||
        (hops != 3 && hops != 4)) return {};
    constexpr std::string_view domain = "AegisRoute/NativeSessionEnrollment/v1";
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    bytes.push_back(0); bytes.insert(bytes.end(), nonce.begin(), nonce.end());
    for (int shift = 56; shift >= 0; shift -= 8)
        bytes.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(uid) >> shift));
    bytes.push_back(static_cast<std::uint8_t>(initiator.size()));
    bytes.insert(bytes.end(), initiator.begin(), initiator.end());
    bytes.push_back(static_cast<std::uint8_t>(direction)); bytes.push_back(hops);
    return bytes;
}

[[nodiscard]] inline bool request_native_session_enrollment(
    int fd, uid_t server_uid, std::string_view initiator,
    ExtensionGrantDirection direction, std::uint8_t hops,
    const crypto::Ed25519PrivateKey& ed, const crypto::MlDsa65PrivateKey& pq,
    NativePendingSessionReceipt& output)
{
    using namespace credential_ipc_detail;
    Shutdown shutdown{fd};
    try {
        if (!stream_peer(fd, server_uid)) return false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        std::vector<std::uint8_t> challenge;
        if (!read_frame(fd, 11, 32, deadline, challenge) || challenge.size() != 32) return false;
        std::array<std::uint8_t, 32> nonce{};
        std::copy(challenge.begin(), challenge.end(), nonce.begin());
        const auto body = native_enrollment_proof_body(::geteuid(), initiator, nonce, direction, hops);
        crypto::HybridSignature proof{};
        if (body.empty() || !crypto::hybrid_sign(ed, pq, body, proof)) return false;
        std::vector<std::uint8_t> request{static_cast<std::uint8_t>(direction), hops};
        request.insert(request.end(), proof.ed25519.begin(), proof.ed25519.end());
        request.insert(request.end(), proof.ml_dsa_65.begin(), proof.ml_dsa_65.end());
        std::vector<std::uint8_t> receipt;
        if (!send_frame(fd, 12, request, deadline) || ::shutdown(fd, SHUT_WR) != 0 ||
            !read_frame(fd, 13, 512, deadline, receipt) || !require_eof(fd, deadline) ||
            receipt.size() < 18) return false;
        const std::array<std::uint8_t, 8> prefix{'A','G','S','E',1,1,
            static_cast<std::uint8_t>(direction),hops};
        auto expected = prefix;
        if (receipt[5] != 1 && receipt[5] != 3) return false;
        expected[5] = receipt[5];
        if (!std::equal(expected.begin(), expected.end(), receipt.begin())) return false;
        std::uint64_t expiry{};
        for (unsigned i = 8; i < 16; ++i) expiry = (expiry << 8) | receipt[i];
        const std::size_t length = receipt[16];
        const std::size_t extra = receipt[5] == 3 ? 8 + 8 * hops : 0;
        if (length == 0 || receipt.size() < 17 + length + extra ||
            (receipt[5]==1 && receipt.size()!=17+length) || expiry <= native_credential_time()) return false;
        NativePendingSessionReceipt value;
        value.session_id.assign(receipt.begin() + 17, receipt.begin() + 17 + length);
        if (!native_credential_identifier(value.session_id)) return false;
        value.direction = direction; value.hop_count = hops; value.expires_at = expiry;
        if (receipt[5] == 3) {
            std::size_t offset = 17 + length;
            const auto take = [&]() {
                std::uint64_t number{};
                for (unsigned i = 0; i < 8; ++i) number = (number << 8) | receipt[offset++];
                return number;
            };
            value.route_allocated = true; value.inventory_generation = take();
            if (value.inventory_generation == 0) return false;
            std::set<std::uint64_t> seen;
            for (unsigned i = 0; i < hops; ++i) {
                const auto id = take();
                if (id == 0 || !seen.insert(id).second) return false;
                value.hop_circuit_ids.push_back(id);
            }
            for(unsigned i=0;i<hops;++i) {
                if(offset>=receipt.size())return false;
                const auto size=receipt[offset++];
                if(size==0 || size>31 || receipt.size()-offset<size)return false;
                value.relay_ids.emplace_back(receipt.begin()+offset,receipt.begin()+offset+size);offset+=size;
            }
            if(offset!=receipt.size() || !valid_controller_route(value.relay_ids))return false;
        }
        output = std::move(value); return true;
    } catch (...) { return false; }
}
} // namespace aegis::control
