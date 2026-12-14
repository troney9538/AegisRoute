#include <aegis/control/native_boundary_delivery.hpp>

using namespace aegis::control;
using namespace aegis::control::remote;

int main()
{
    try {
        Ed25519KeyPair ed;
        MlDsa65KeyPair pq;
        require(ed25519_generate_key_pair(ed) && ml_dsa_65_generate_key_pair(pq), "key generation failed");
        const auto now = native_credential_time();
        NativeTerminalTrustContext trusted;
        trusted.relay = {"test-issuer", "C1", "native-C1-v1", 7,
            {ed.public_key, pq.public_key}, {ed.public_key, pq.public_key}};
        trusted.boundary = NativeBoundary::exit;
        trusted.boundary_id = "aegisroute-destination";
        trusted.boundary_instance_id = "native-exit-v1";
        trusted.boundary_address = "10.52.0.10";
        trusted.boundary_port = 17443;
        NativeTerminalBinding binding{"test-issuer", 123, ExtensionGrantDirection::outbound, 7,
            "C1", "native-C1-v1", NativeBoundary::exit, trusted.boundary_id,
            trusted.boundary_instance_id, trusted.boundary_address, trusted.boundary_port, now + 30};
        BoundaryReply reply;
        reply.status = 0;
        reply.request_nonce = nonce();
        reply.expires = now + 10;
        require(sign_native_terminal_authorization(binding, ed.private_key, pq.private_key, reply.terminal), "terminal signing failed");
        const auto encoded = encode_boundary_reply(reply);
        const auto decoded = decode_boundary_reply(encoded);
        const auto check = [&](const BoundaryReply& candidate, const Nonce& expected,
            const std::string& role, const std::string& peer, std::uint64_t time) {
            return verify_boundary_reply(candidate, expected, role, peer,
                ExtensionGrantDirection::outbound, trusted, time);
        };
        require(check(decoded, reply.request_nonce, "destination", trusted.boundary_id, now), "valid terminal delivery rejected");
        require(!check(decoded, nonce(), "destination", trusted.boundary_id, now), "wrong nonce accepted");
        require(!check(decoded, reply.request_nonce, "client", trusted.boundary_id, now), "cross-role delivery accepted");
        require(!check(decoded, reply.request_nonce, "destination", "another-destination", now), "wrong recipient accepted");
        require(!check(decoded, reply.request_nonce, "destination", trusted.boundary_id, now + 10), "expired delivery accepted");
        auto bad = decoded;
        bad.terminal.signature.ml_dsa_65[0] ^= 1;
        require(!check(bad, reply.request_nonce, "destination", trusted.boundary_id, now), "tampered signature accepted");
        bad = decoded;
        bad.expires = now + 16;
        require(!check(bad, reply.request_nonce, "destination", trusted.boundary_id, now), "excessive release lifetime accepted");
        bad = decoded;
        bad.terminal.binding.circuit_id++;
        require(!check(bad, reply.request_nonce, "destination", trusted.boundary_id, now), "substituted circuit accepted");
        for (unsigned test = 0; test < 3; ++test) {
            auto wire = encoded;
            if (test == 0) wire.push_back(0);
            if (test == 1) wire.resize(8);
            if (test == 2) wire[4] = 2;
            bool rejected = false;
            try { (void)decode_boundary_reply(wire); } catch (...) { rejected = true; }
            require(rejected, "malformed boundary response accepted");
        }
        require(decode_boundary_reply(Bytes{2}).status == 2, "boundary denial failed");
        require(!boundary_recipient("destination", "aegisroute-client", ExtensionGrantDirection::return_path, reply.terminal), "destination received return permission");
        auto return_trust = trusted;
        return_trust.boundary = NativeBoundary::edge;
        return_trust.boundary_id = "aegisroute-client";
        return_trust.boundary_instance_id = "native-edge-v1";
        return_trust.boundary_address = "10.51.0.10";
        binding.direction = ExtensionGrantDirection::return_path;
        binding.boundary = return_trust.boundary;
        binding.boundary_id = return_trust.boundary_id;
        binding.boundary_instance_id = return_trust.boundary_instance_id;
        binding.boundary_address = return_trust.boundary_address;
        require(sign_native_terminal_authorization(binding, ed.private_key, pq.private_key, reply.terminal), "return signing failed");
        require(verify_boundary_reply(reply, reply.request_nonce, "client", return_trust.boundary_id,
            ExtensionGrantDirection::return_path, return_trust, now), "return boundary delivery rejected");
        return_trust.relay.inventory_generation++;
        require(!verify_boundary_reply(reply, reply.request_nonce, "client", return_trust.boundary_id,
            ExtensionGrantDirection::return_path, return_trust, now), "wrong generation accepted");
        OPENSSL_cleanse(ed.private_key.data(), ed.private_key.size());
        std::cout << "TERMINAL-ONLY DELIVERY CODEC, SIGNATURE, NONCE, ROLE, RECIPIENT AND EXPIRY CHECKS PASS\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "BOUNDARY DELIVERY TEST FAILED: " << e.what() << '\n';
        return 1;
    }
}
