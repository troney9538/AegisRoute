#pragma once

#include <aegis/control/native_remote_rpc.hpp>
#include <aegis/control/native_terminal_wire.hpp>

namespace aegis::control::remote {

// Terminal-only response. No initiator keys, upstream route, grants or
// complete Trust snapshots cross this boundary.
struct BoundaryReply {
    std::uint8_t status{1};
    Nonce request_nonce{};
    std::uint64_t expires{};
    SignedNativeTerminalAuthorization terminal;
};

inline Bytes encode_boundary_reply(const BoundaryReply& reply)
{
    if (reply.status != 0) return {reply.status};
    Bytes bytes{'A', 'G', 'B', 'D', 1};
    bytes.insert(bytes.end(), reply.request_nonce.begin(), reply.request_nonce.end());
    number(bytes, reply.expires);
    Bytes terminal;
    require(encode_native_terminal_wire(reply.terminal, terminal), "invalid terminal delivery");
    blob(bytes, terminal, max_native_terminal_wire_size);
    return bytes;
}

inline BoundaryReply decode_boundary_reply(const Bytes& bytes)
{
    BoundaryReply reply;
    require(!bytes.empty(), "empty boundary response");
    if (bytes.size() == 1) {
        require(bytes[0] != 0, "invalid boundary denial");
        reply.status = bytes[0];
        return reply;
    }
    Reader reader(bytes);
    const auto magic = reader.take(5);
    const Bytes expected{'A', 'G', 'B', 'D', 1};
    require(std::equal(magic.begin(), magic.end(), expected.begin()), "invalid boundary response version");
    const auto nonce_bytes = reader.take(32);
    std::copy(nonce_bytes.begin(), nonce_bytes.end(), reply.request_nonce.begin());
    reply.expires = reader.value();
    const auto wire = reader.blob(max_native_terminal_wire_size);
    require(reader.done() && decode_native_terminal_wire(wire, reply.terminal), "invalid boundary terminal wire");
    reply.status = 0;
    return reply;
}

inline bool boundary_recipient(const std::string& role, const std::string& peer,
    ExtensionGrantDirection direction, const SignedNativeTerminalAuthorization& terminal)
{
    return terminal.binding.boundary_id == peer && terminal.binding.direction == direction &&
        ((role == "destination" && direction == ExtensionGrantDirection::outbound &&
          terminal.binding.boundary == NativeBoundary::exit) ||
         (role == "client" && direction == ExtensionGrantDirection::return_path &&
          terminal.binding.boundary == NativeBoundary::edge));
}

// Verify against independently configured identity, endpoint and issuer context.
// An encrypted response is not itself permission to accept application bytes.
inline bool verify_boundary_reply(const BoundaryReply& reply, const Nonce& request_nonce,
    const std::string& role, const std::string& peer,
    ExtensionGrantDirection direction, const NativeTerminalTrustContext& trusted,
    std::uint64_t now)
{
    return reply.status == 0 && reply.request_nonce == request_nonce && now != 0 &&
        reply.expires > now && reply.expires - now <= 15 &&
        reply.expires <= reply.terminal.binding.expires_at_unix_seconds &&
        boundary_recipient(role, peer, direction, reply.terminal) &&
        verify_native_terminal_authorization(reply.terminal, trusted,
            reply.terminal.binding.circuit_id, direction, now);
}

} // namespace aegis::control::remote
