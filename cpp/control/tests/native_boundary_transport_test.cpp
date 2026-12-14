#include <netinet/in.h>
#include <aegis/control/native_boundary_peer_driver.hpp>
#include <aegis/control/native_boundary_hybrid_exchange.hpp>
#include <aegis/control/native_boundary_relay_driver.hpp>
#include <aegis/control/native_boundary_handshake_transport.hpp>
#include <aegis/control/native_boundary_transport.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

using namespace aegis::control;
using namespace std::chrono_literals;

using Result = NativeTransportResult;
using Direction = NativeRecordDirection;

static unsigned assertions = 0;

static void require(
    bool condition,
    const char* description)
{
    if (!condition) {
        std::cerr << "FAIL: "
                  << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++assertions;

    std::cout << "PASS: "
              << description << '\n';
}

static aegis::crypto::ChaCha20Poly1305Key
key(std::uint8_t seed)
{
    aegis::crypto::ChaCha20Poly1305Key result{};

    for (std::size_t i = 0; i < result.size(); ++i)
        result.data()[i] =
            static_cast<std::uint8_t>(seed + i);

    return result;
}

static std::array<int, 2> pair()
{
    std::array<int, 2> fd{-1, -1};

    require(
        ::socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC,
            0,
            fd.data()) == 0,
        "create connected stream sockets");

    return fd;
}

static void write_raw(
    int fd,
    std::span<const std::uint8_t> bytes)
{
    require(
        native_transport_detail::write_exact(
            fd, bytes,
            std::chrono::steady_clock::now() + 2s)
            == Result::success,
        "write test wire bytes");
}

static std::vector<std::uint8_t> make_wire()
{
    NativeBoundaryRecordChannel sender(
        key(17),
        Direction::relay_to_boundary);

    const std::vector<std::uint8_t> message{
        1, 2, 3, 4, 5
    };

    NativeBoundaryRecord record{};

    require(
        sender.seal(message, record),
        "seal test record");

    NativeRecordHeaderBytes header{};

    require(
        encode_native_record_header(
            {Direction::relay_to_boundary,
             record.sequence,
             static_cast<std::uint32_t>(
                 message.size())},
            header),
        "encode test record header");

    std::vector<std::uint8_t> wire(
        header.begin(), header.end());

    wire.insert(
        wire.end(),
        record.encrypted.ciphertext.begin(),
        record.encrypted.ciphertext.end());

    wire.insert(
        wire.end(),
        record.encrypted.tag.begin(),
        record.encrypted.tag.end());

    return wire;
}

static void test_header()
{
    NativeRecordHeaderBytes raw{};

    require(
        encode_native_record_header(
            {Direction::relay_to_boundary,
             0x010203, 65536},
            raw),
        "encode canonical header");

    const NativeRecordHeaderBytes expected{
        'A', 'G', 'R', 1, 1,
        0, 0, 0, 0, 0, 1, 2, 3,
        0, 1, 0, 0
    };

    require(
        raw == expected,
        "canonical big-endian header bytes");

    NativeRecordWireHeader parsed{};

    require(
        decode_native_record_header(raw, parsed),
        "decode canonical header");

    require(
        parsed.sequence == 0x010203 &&
        parsed.length == 65536 &&
        parsed.direction ==
            Direction::relay_to_boundary,
        "canonical header round trip");

    auto invalid = raw;
    invalid[0] = 'X';

    require(
        !decode_native_record_header(
            invalid, parsed),
        "reject invalid magic");

    invalid = raw;
    invalid[3] = 2;

    require(
        !decode_native_record_header(
            invalid, parsed),
        "reject unsupported version");

    invalid = raw;
    invalid[4] = 0;

    require(
        !decode_native_record_header(
            invalid, parsed),
        "reject invalid direction");

    invalid = raw;
    std::fill(
        invalid.begin() + 13,
        invalid.end(), 0);

    require(
        !decode_native_record_header(
            invalid, parsed),
        "reject zero-length record");

    invalid = raw;
    invalid[16] = 1;

    require(
        !decode_native_record_header(
            invalid, parsed),
        "reject oversized record");

    require(
        !encode_native_record_header(
            {Direction::relay_to_boundary,
             NativeBoundaryRecordChannel::record_limit,
             1},
            raw),
        "reject exhausted sequence");

    require(
        !decode_native_record_header(
            std::span<const std::uint8_t>(
                raw.data(), raw.size() - 1),
            parsed),
        "reject truncated header");
}

static void test_bidirectional()
{
    auto fd = pair();

    NativeBoundaryTransport relay(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary);

    NativeBoundaryTransport boundary(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    require(
        relay.active() && boundary.active(),
        "both transport endpoints active");

    std::vector<std::uint8_t> output{};

    for (unsigned i = 0; i < 8; ++i) {
        std::vector<std::uint8_t> message(
            32 + i,
            static_cast<std::uint8_t>(i));

        require(
            relay.send_record(message)
                == Result::success,
            "send ordered relay record");

        require(
            boundary.receive_record(output)
                == Result::success &&
            output == message,
            "authenticate ordered relay record");

        message[0] = 0xA5;

        require(
            boundary.send_record(message)
                == Result::success,
            "send reverse-direction transport record");

        require(
            relay.receive_record(output)
                == Result::success &&
            output == message,
            "authenticate reverse-direction transport record");
    }

    std::vector<std::uint8_t> large(
        NativeBoundaryRecordChannel::max_plaintext,
        0x5A);

    Result send_result = Result::internal_error;

    std::thread writer([&] {
        send_result =
            relay.send_record(large, 3s);
    });

    const auto receive_result =
        boundary.receive_record(output, 3s);

    writer.join();

    require(
        send_result == Result::success,
        "send maximum-length record");

    require(
        receive_result == Result::success &&
        output == large,
        "authenticate maximum-length record");

    relay.close();

    require(
        !relay.active(),
        "explicit close deactivates transport");

    require(
        boundary.receive_record(output, 500ms)
            == Result::disconnected,
        "detect peer disconnect");

    require(
        !boundary.active() && output.empty(),
        "disconnect closes channel and clears output");
}

static void test_tamper()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    auto wire = make_wire();
    wire.back() ^= 0x80;

    write_raw(fd[0], wire);

    std::vector<std::uint8_t> output{9, 9, 9};

    require(
        receiver.receive_record(output)
            == Result::authentication_failed,
        "reject modified authentication tag");

    require(
        !receiver.active() && output.empty(),
        "authentication failure closes transport");

    ::close(fd[0]);
}

static void test_replay()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    const auto wire = make_wire();

    write_raw(fd[0], wire);

    std::vector<std::uint8_t> output{};

    require(
        receiver.receive_record(output)
            == Result::success,
        "accept first authentic record");

    write_raw(fd[0], wire);

    require(
        receiver.receive_record(output)
            == Result::invalid_frame,
        "reject replayed sequence");

    require(
        !receiver.active() && output.empty(),
        "replay closes transport");

    ::close(fd[0]);
}

static void test_wrong_direction()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    auto wire = make_wire();
    wire[4] = 2;

    write_raw(fd[0], wire);

    std::vector<std::uint8_t> output{};

    require(
        receiver.receive_record(output)
            == Result::invalid_frame,
        "reject wrong wire direction");

    require(
        !receiver.active(),
        "wrong direction closes transport");

    ::close(fd[0]);
}

static void test_wrong_key()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(99),
        Direction::boundary_to_relay);

    const auto wire = make_wire();

    write_raw(fd[0], wire);

    std::vector<std::uint8_t> output{};

    require(
        receiver.receive_record(output)
            == Result::authentication_failed,
        "reject wrong traffic key");

    require(
        !receiver.active() && output.empty(),
        "wrong key closes transport");

    ::close(fd[0]);
}

static void test_fragmented_record()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    const auto wire = make_wire();

    bool written = true;

    std::thread writer([&] {
        const auto deadline =
            std::chrono::steady_clock::now() + 2s;

        for (const auto byte : wire) {
            const std::array<std::uint8_t, 1> part{
                byte
            };

            if (native_transport_detail::write_exact(
                    fd[0], part, deadline)
                    != Result::success) {
                written = false;
                break;
            }

            std::this_thread::sleep_for(1ms);
        }
    });

    std::vector<std::uint8_t> output{};

    const auto result =
        receiver.receive_record(output, 2s);

    writer.join();

    require(
        written,
        "write fragmented record");

    require(
        result == Result::success &&
        output ==
            std::vector<std::uint8_t>{1, 2, 3, 4, 5},
        "authenticate fragmented stream record");

    ::close(fd[0]);
}

static void test_timeout()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    const auto wire = make_wire();

    write_raw(
        fd[0],
        std::span<const std::uint8_t>(
            wire.data(), 5));

    std::vector<std::uint8_t> output{7};

    const auto start =
        std::chrono::steady_clock::now();

    require(
        receiver.receive_record(output, 100ms)
            == Result::timeout,
        "partial header reaches absolute deadline");

    require(
        std::chrono::steady_clock::now() - start < 2s,
        "partial header timeout remains bounded");

    require(
        !receiver.active() && output.empty(),
        "timeout closes transport");

    ::close(fd[0]);
}

static void test_truncated_record()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    const auto wire = make_wire();

    write_raw(
        fd[0],
        std::span<const std::uint8_t>(
            wire.data(), wire.size() - 1));

    ::shutdown(fd[0], SHUT_WR);

    std::vector<std::uint8_t> output{};

    require(
        receiver.receive_record(output)
            == Result::disconnected,
        "reject truncated authentication tag");

    require(
        !receiver.active() && output.empty(),
        "truncated record closes transport");

    ::close(fd[0]);
}

static void test_oversized_header()
{
    auto fd = pair();

    NativeBoundaryTransport receiver(
        fd[1], key(81), key(17),
        Direction::boundary_to_relay);

    NativeRecordHeaderBytes raw{
        'A', 'G', 'R', 1, 1,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 0, 1
    };

    write_raw(fd[0], raw);

    std::vector<std::uint8_t> output{};

    require(
        receiver.receive_record(output)
            == Result::invalid_frame,
        "reject oversized header without reading payload");

    require(
        !receiver.active() && output.empty(),
        "oversized frame closes transport");

    ::close(fd[0]);
}

static void test_write_timeout()
{
    auto fd = pair();

    const int small_buffer = 4096;

    require(
        ::setsockopt(
            fd[0], SOL_SOCKET, SO_SNDBUF,
            &small_buffer,
            sizeof(small_buffer)) == 0,
        "configure constrained send buffer");

    NativeBoundaryTransport sender(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary);

    std::vector<std::uint8_t> message(
        NativeBoundaryRecordChannel::max_plaintext,
        0x42);

    require(
        sender.send_record(message, 100ms)
            == Result::timeout,
        "blocked write reaches deadline");

    require(
        !sender.active(),
        "partial write timeout retires traffic keys");

    ::close(fd[1]);
}

static void test_closed_peer_write()
{
    auto fd = pair();

    NativeBoundaryTransport sender(
        fd[0], key(17), key(81),
        Direction::relay_to_boundary);

    ::close(fd[1]);

    const std::array<std::uint8_t, 1> message{1};

    require(
        sender.send_record(message, 500ms)
            != Result::success,
        "closed-peer write fails without SIGPIPE");

    require(
        !sender.active(),
        "closed-peer write closes transport");
}


static void test_handshake_framing()
{
    using Message = NativeBoundaryHandshakeMessage;
    using Transport = NativeBoundaryHandshakeTransport;

    NativeBoundaryHandshakeHeader header{};

    require(
        encode_boundary_handshake_header(
            Message::relay_hello, 32, header),
        "encode native handshake header");

    require(
        header == NativeBoundaryHandshakeHeader{
            'A', 'G', 'H', 1, 1, 0, 0, 0, 32},
        "canonical handshake header encoding");

    Message type{};
    std::uint32_t length{};

    require(
        decode_boundary_handshake_header(
            header, type, length) &&
        type == Message::relay_hello &&
        length == 32,
        "decode native handshake header");

    auto invalid = header;
    invalid[0] = 'X';

    require(
        !decode_boundary_handshake_header(
            invalid, type, length),
        "reject invalid handshake magic");

    invalid = header;
    invalid[3] = 2;

    require(
        !decode_boundary_handshake_header(
            invalid, type, length),
        "reject invalid handshake version");

    invalid = header;
    invalid[4] = 7;

    require(
        !decode_boundary_handshake_header(
            invalid, type, length),
        "reject unknown handshake message");

    require(
        !encode_boundary_handshake_header(
            Message::relay_hello, 0, header),
        "reject empty handshake message");

    require(
        !encode_boundary_handshake_header(
            Message::relay_hello,
            native_boundary_handshake_max_payload + 1,
            header),
        "reject oversized handshake message");

    auto fd = pair();

    const auto deadline =
        Transport::Clock::now() + 3s;

    Transport relay(fd[0], deadline);
    Transport boundary(fd[1], deadline);

    const std::vector<std::uint8_t> payload(32, 0x41);
    std::vector<std::uint8_t> output{};

    require(
        relay.active() && boundary.active(),
        "handshake socket framing active");

    for (unsigned i = 1; i <= 6; ++i) {
        const auto message =
            static_cast<Message>(i);

        auto& sender =
            (i == 1 || i == 3 || i == 5)
                ? relay : boundary;

        auto& receiver =
            (i == 1 || i == 3 || i == 5)
                ? boundary : relay;

        require(
            sender.send(message, payload)
                == Result::success,
            "send bounded handshake message");

        require(
            receiver.receive(message, output)
                == Result::success &&
            output == payload,
            "receive expected handshake message");
    }

    require(
        relay.send(Message::relay_hello, payload)
            == Result::success,
        "send unexpected handshake message");

    require(
        boundary.receive(
            Message::relay_confirmation, output)
                == Result::invalid_frame &&
        output.empty() &&
        !boundary.active(),
        "reject unexpected handshake message");

    require(
        boundary.receive(
            Message::relay_hello, output)
                == Result::closed,
        "failed handshake framing cannot resume");

    ::close(fd[0]);
    ::close(fd[1]);

    fd = pair();

    Transport timed(
        fd[1],
        Transport::Clock::now() + 100ms);

    require(
        timed.receive(
            Message::relay_hello, output)
                == Result::timeout &&
        output.empty() &&
        !timed.active(),
        "handshake absolute deadline enforced");

    ::close(fd[0]);
    ::close(fd[1]);

    fd = pair();

    Transport truncated(
        fd[1],
        Transport::Clock::now() + 2s);

    require(
        encode_boundary_handshake_header(
            Message::relay_hello, 32, header),
        "prepare truncated handshake header");

    write_raw(fd[0], header);

    const std::array<std::uint8_t, 2> partial{1, 2};

    write_raw(fd[0], partial);
    ::shutdown(fd[0], SHUT_WR);

    require(
        truncated.receive(
            Message::relay_hello, output)
                == Result::disconnected &&
        output.empty() &&
        !truncated.active(),
        "truncated handshake fails closed");

    ::close(fd[0]);
    ::close(fd[1]);
}


static void test_relay_handshake_driver()
{
    using Driver = aegis::control::NativeBoundaryRelayDriver;
    using Parameters =
        aegis::control::NativeBoundaryRelayHandshakeParameters;
    using Exchange =
        aegis::control::NativeBoundaryRelayExchange;

    using Challenge =
        aegis::control::NativeBoundaryChallenge;

    using DriverResult = Driver::Result;

    Parameters parameters{};

    parameters.circuit_id = 41001;

    const Driver::BuildHello hello =
        [](const Challenge& challenge,
           Driver::Bytes& output) {
            output.assign(
                challenge.begin(),
                challenge.end());
            return true;
        };

    const Driver::ProcessBoundaryHello process =
        [](const Challenge&,
           std::span<const std::uint8_t>,
           std::span<const std::uint8_t>,
           Exchange&) {
            return false;
        };

    const Driver::WallClock wall =
        [] { return std::uint64_t{1000}; };

    const auto expiry =
        Driver::Clock::now() + 30s;

    {
        Driver driver(-1);

        require(
            !driver.establish(
                parameters, hello, process,
                wall, expiry,
                [] { return true; }),
            "reject invalid handshake socket");

        require(
            driver.result() ==
                DriverResult::initialization_failed,
            "invalid socket failure classified");
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        require(
            !driver.establish(
                parameters, hello, process,
                wall, expiry,
                [] { return false; }),
            "reject revoked authorization before hello");

        require(
            driver.result() ==
                DriverResult::authorization_failed,
            "authorization failure classified");

        std::uint8_t byte{};

        require(
            ::recv(fd[1], &byte, 1, MSG_DONTWAIT) == 0,
            "authorization failure closes socket");

        ::close(fd[1]);
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        const Driver::BuildHello failed_hello =
            [](const Challenge&,
               Driver::Bytes&) {
                return false;
            };

        require(
            !driver.establish(
                parameters, failed_hello, process,
                wall, expiry,
                [] { return true; }),
            "reject failed cryptographic hello");

        require(
            driver.result() ==
                DriverResult::initialization_failed,
            "hello failure classified");

        std::uint8_t byte{};

        require(
            ::recv(fd[1], &byte, 1, MSG_DONTWAIT) == 0,
            "failed hello closes socket");

        require(
            !driver.establish(
                parameters, hello, process,
                wall, expiry,
                [] { return true; }),
            "failed driver cannot be reused");

        ::close(fd[1]);
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        NativeBoundaryHandshakeTransport peer(
            fd[1],
            Driver::Clock::now() + 3s);

        const std::vector<std::uint8_t>
            invalid_hello(32, 0x41);

        require(
            peer.send(
                NativeBoundaryHandshakeMessage::boundary_hello,
                invalid_hello) == Result::success,
            "prepare invalid boundary response");

        require(
            !driver.establish(
                parameters, hello, process,
                wall, expiry,
                [] { return true; }),
            "reject unauthenticated boundary response");

        require(
            driver.result() ==
                DriverResult::authentication_failed,
            "boundary authentication failure classified");

        ::close(fd[1]);
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        require(
            !driver.establish(
                parameters, hello, process,
                wall, expiry,
                []() -> bool {
                    throw 1;
                }),
            "authorization exception fails closed");

        require(
            driver.result() ==
                DriverResult::internal_error,
            "exception failure classified");

        std::uint8_t byte{};

        require(
            ::recv(fd[1], &byte, 1, MSG_DONTWAIT) == 0,
            "exception closes owned socket");

        ::close(fd[1]);
    }
}


static void test_native_hybrid_exchange_payloads()
{
    using namespace aegis::control;
    namespace bx = aegis::control::boundary_exchange;
    namespace crypt = aegis::crypto;

    NativeBoundaryChallenge challenge{};

    require(
        bx::fresh_challenge(challenge),
        "generate unpredictable relay challenge");

    NativeBoundaryRelayHybridExchange relay;
    bx::Bytes hello{};

    require(
        relay.begin(challenge, hello),
        "generate fresh hybrid relay hello");

    require(
        hello.size() == bx::relay_hello_size,
        "canonical relay hello length");

    bx::RelayHello decoded{};

    require(
        bx::decode_relay_hello(hello, decoded),
        "decode hybrid relay hello");

    require(
        decoded.challenge == challenge,
        "relay challenge preserved");

    bx::Bytes second{};

    require(
        !relay.begin(challenge, second),
        "reject reuse of ephemeral relay exchange");

    auto malformed = hello;
    malformed[3] = 2;

    require(
        !bx::decode_relay_hello(malformed, decoded),
        "reject unsupported hybrid payload version");

    malformed = hello;
    malformed.pop_back();

    require(
        !bx::decode_relay_hello(malformed, decoded),
        "reject truncated hybrid public material");

    malformed = hello;
    malformed.push_back(0);

    require(
        !bx::decode_relay_hello(malformed, decoded),
        "reject trailing relay hello bytes");

    malformed = hello;

    std::fill(
        malformed.begin() + 5,
        malformed.begin() + 37,
        0);

    require(
        !bx::decode_relay_hello(malformed, decoded),
        "reject zero relay challenge");

    crypt::X25519KeyPair boundary_key{};
    bx::BoundaryHello boundary{};
    crypt::MlKem768SharedSecret pq{};

    require(
        bx::fresh_challenge(boundary.challenge),
        "generate independent boundary challenge");

    require(
        boundary.challenge != challenge,
        "peer challenges are distinct");

    require(
        crypt::x25519_generate_key_pair(boundary_key),
        "generate ephemeral boundary X25519 key");

    boundary.classical = boundary_key.public_key;

    require(
        crypt::ml_kem_768_encapsulate(
            decoded.pq,
            boundary.ciphertext,
            pq),
        "encapsulate fresh ML-KEM-768 secret");

    bx::Bytes response{};

    require(
        bx::encode_boundary_hello(boundary, response),
        "encode canonical boundary response");

    require(
        response.size() == bx::boundary_hello_size,
        "canonical boundary response length");

    bx::BoundaryHello parsed{};

    require(
        bx::decode_boundary_hello(response, parsed),
        "decode boundary response");

    require(
        parsed.challenge == boundary.challenge &&
        parsed.classical == boundary.classical &&
        parsed.ciphertext == boundary.ciphertext,
        "boundary public material preserved");

    bx::Bytes transcript1{};
    bx::Bytes transcript2{};

    require(
        bx::make_transcript(
            hello, boundary, transcript1),
        "construct canonical hybrid transcript");

    require(
        bx::make_transcript(
            hello, parsed, transcript2) &&
        transcript1 == transcript2,
        "both peers construct identical transcript");

    parsed.ciphertext[0] ^= 1;

    require(
        bx::make_transcript(
            hello, parsed, transcript2) &&
        transcript1 != transcript2,
        "KEM ciphertext mutation changes transcript");

    parsed = boundary;
    parsed.classical[0] ^= 1;

    require(
        bx::make_transcript(
            hello, parsed, transcript2) &&
        transcript1 != transcript2,
        "X25519 public key mutation changes transcript");

    parsed = boundary;
    parsed.challenge[0] ^= 1;

    require(
        bx::make_transcript(
            hello, parsed, transcript2) &&
        transcript1 != transcript2,
        "boundary challenge mutation changes transcript");

    parsed = boundary;
    parsed.challenge = challenge;

    require(
        !bx::make_transcript(
            hello, parsed, transcript2),
        "reject reflected challenge");

    response.pop_back();

    require(
        !bx::decode_boundary_hello(response, parsed),
        "reject truncated boundary signature");

    NativeBoundaryRelayHybridExchange another;

    require(
        another.begin(challenge, second),
        "generate second ephemeral exchange");

    require(
        second != hello,
        "fresh ephemeral material for separate exchange");

    bx::RelayHello second_decoded{};

    require(
        bx::decode_relay_hello(
            second, second_decoded) &&
        second_decoded.classical != decoded.classical &&
        second_decoded.pq != decoded.pq,
        "both hybrid ephemeral public keys refreshed");
}


static void test_boundary_peer_authentication()
{
    using namespace aegis::control;

    NativeBoundaryPeerAuthentication peer{};

    NativeTerminalTrustContext trusted{};
    SignedNativeTerminalAuthorization authorization{};

    aegis::crypto::HybridPublicKeys relay_keys{};
    aegis::crypto::HybridPublicKeys boundary_keys{};

    aegis::crypto::Ed25519PrivateKey ed{};
    aegis::crypto::MlDsa65PrivateKey pq{};

    NativeBoundaryTrafficKeys output{};

    boundary_exchange::Bytes proof{};
    boundary_exchange::Bytes response{};
    boundary_exchange::Bytes hello{};

    require(
        !peer.authenticate_relay(
            trusted,
            relay_keys,
            boundary_keys,
            proof,
            1000,
            output),
        "reject relay proof without pending handshake");

    require(
        !peer.begin(
            authorization,
            trusted,
            41001,
            ExtensionGrantDirection::outbound,
            hello,
            ed,
            pq,
            1000,
            response),
        "reject unauthorized receiving peer handshake");

    require(
        !peer.begin(
            authorization,
            trusted,
            41001,
            ExtensionGrantDirection::outbound,
            hello,
            ed,
            pq,
            1000,
            response),
        "reject reuse of failed receiving peer handshake");

    require(
        !peer.authenticate_relay(
            trusted,
            relay_keys,
            boundary_keys,
            proof,
            1000,
            output),
        "failed peer cannot release traffic keys");

    NativeBoundaryPeerAuthentication closed{};

    closed.close();

    require(
        !closed.begin(
            authorization,
            trusted,
            41001,
            ExtensionGrantDirection::outbound,
            hello,
            ed,
            pq,
            1000,
            response),
        "closed peer cannot begin authentication");
}


static void test_native_boundary_peer_driver()
{
    using namespace aegis::control;

    using Driver = NativeBoundaryPeerDriver;
    using DriverResult = Driver::Result;

    NativeBoundaryPeerParameters parameters{};
    parameters.handshake.circuit_id = 41001;

    aegis::crypto::Ed25519PrivateKey ed{};
    aegis::crypto::MlDsa65PrivateKey pq{};

    const Driver::WallClock wall =
        [] { return std::uint64_t{1000}; };

    const auto expiry =
        Driver::Clock::now() + 30s;

    {
        Driver driver(-1);

        require(
            !driver.establish(
                parameters, ed, pq, wall,
                expiry, [] { return true; }),
            "reject invalid receiving socket");

        require(
            driver.result() ==
                DriverResult::initialization_failed,
            "invalid receiving socket classified");
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        require(
            !driver.establish(
                parameters, ed, pq, wall,
                expiry, [] { return false; }),
            "reject receiving connection without authorization");

        require(
            driver.result() ==
                DriverResult::authorization_failed,
            "receiving authorization failure classified");

        std::uint8_t byte{};

        require(
            ::recv(fd[1], &byte, 1, MSG_DONTWAIT) == 0,
            "receiving authorization failure closes socket");

        ::close(fd[1]);
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        require(
            !driver.establish(
                parameters, ed, pq, wall,
                expiry,
                []() -> bool { throw 1; }),
            "receiving authorization exception fails closed");

        require(
            driver.result() ==
                DriverResult::internal_error,
            "receiving exception classified");

        require(
            !driver.establish(
                parameters, ed, pq, wall,
                expiry, [] { return true; }),
            "receiving driver cannot restart");

        ::close(fd[1]);
    }

    {
        auto fd = pair();

        Driver driver(fd[0]);

        require(
            !driver.establish(
                parameters, ed, pq, wall,
                Driver::Clock::now() - 1s,
                [] { return true; }),
            "reject expired receiving session");

        std::uint8_t byte{};

        require(
            ::recv(fd[1], &byte, 1, MSG_DONTWAIT) == 0,
            "expired receiving session closes socket");

        ::close(fd[1]);
    }
}


static void test_native_boundary_authorization_lifetime()
{
    using Lifetime = NativeBoundaryAuthorizationLifetime;

    std::uint64_t wall = 1000;
    bool authorized = true;

    const auto clock = [&] { return wall; };
    const auto policy = [&] { return authorized; };

    const auto requested =
        Lifetime::Clock::now() + 120s;

    auto lifetime =
        make_native_boundary_authorization_lifetime(
            1030, requested, clock, policy);

    require(
        lifetime.has_value(),
        "accept valid signed authorization lifetime");

    require(
        lifetime->deadline < requested,
        "signed authorization caps requested session lifetime");

    require(
        lifetime->deadline <=
            Lifetime::Clock::now() + 30s,
        "session deadline bounded by signed expiration");

    require(
        lifetime->check(),
        "current authorization permits established session");

    authorized = false;

    require(
        !lifetime->check(),
        "established session observes authorization revocation");

    authorized = true;
    wall = 1030;

    require(
        !lifetime->check(),
        "established session rejects signed expiration");

    wall = 999;

    require(
        !lifetime->check(),
        "established session rejects backward wall clock");

    wall = 0;

    require(
        !lifetime->check(),
        "established session rejects unavailable wall clock");

    wall = 1000;

    require(
        !make_native_boundary_authorization_lifetime(
            1000, requested, clock, policy),
        "reject already expired signed authorization");

    require(
        !make_native_boundary_authorization_lifetime(
            1061, requested, clock, policy),
        "reject excessive signed authorization lifetime");

    require(
        !make_native_boundary_authorization_lifetime(
            1030, Lifetime::Clock::now() - 1s,
            clock, policy),
        "reject expired requested session");

    authorized = false;

    require(
        !make_native_boundary_authorization_lifetime(
            1030, requested, clock, policy),
        "reject revoked authorization before activation");

    authorized = true;

    require(
        !make_native_boundary_authorization_lifetime(
            1030, requested, clock,
            []() -> bool { throw 1; }),
        "authorization exception prevents activation");

    const auto shorter =
        Lifetime::Clock::now() + 5s;

    auto short_lifetime =
        make_native_boundary_authorization_lifetime(
            1030, shorter, clock, policy);

    require(
        short_lifetime &&
        short_lifetime->deadline == shorter,
        "preserve shorter requested session deadline");

    auto expiring =
        make_native_boundary_authorization_lifetime(
            1030,
            Lifetime::Clock::now() + 50ms,
            clock,
            policy);

    require(
        expiring.has_value(),
        "create short monotonic session lifetime");

    std::this_thread::sleep_for(75ms);

    require(
        !expiring->check(),
        "monotonic deadline expires without wall clock change");
}


static std::array<int, 2> tcp_boundary_pair(int family)
{
    const int listener = ::socket(
        family, SOCK_STREAM | SOCK_CLOEXEC, 0);

    require(listener >= 0, "create TCP boundary listener");

    sockaddr_storage address{};
    socklen_t length{};

    if (family == AF_INET) {
        auto* a = reinterpret_cast<sockaddr_in*>(&address);
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a->sin_port = 0;
        length = sizeof(*a);
    } else {
        auto* a = reinterpret_cast<sockaddr_in6*>(&address);
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        a->sin6_port = 0;
        length = sizeof(*a);

        int only = 1;

        require(
            ::setsockopt(
                listener, IPPROTO_IPV6, IPV6_V6ONLY,
                &only, sizeof(only)) == 0,
            "enforce native IPv6 TCP listener");
    }

    require(
        ::bind(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "bind isolated loopback TCP listener");

    require(
        ::listen(listener, 1) == 0,
        "listen for terminal relay connection");

    require(
        ::getsockname(
            listener,
            reinterpret_cast<sockaddr*>(&address),
            &length) == 0,
        "resolve assigned TCP endpoint");

    const int relay = ::socket(
        family, SOCK_STREAM | SOCK_CLOEXEC, 0);

    require(relay >= 0, "create terminal relay TCP socket");

    require(
        ::connect(
            relay,
            reinterpret_cast<sockaddr*>(&address),
            length) == 0,
        "connect terminal relay to boundary");

    const int boundary =
        ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);

    require(
        boundary >= 0,
        "accept terminal relay TCP connection");

    ::close(listener);

    sockaddr_storage peer{};
    socklen_t peer_length = sizeof(peer);

    require(
        ::getpeername(
            boundary,
            reinterpret_cast<sockaddr*>(&peer),
            &peer_length) == 0 &&
        peer.ss_family == family,
        "verify actual TCP peer address family");

    return {relay, boundary};
}

static void test_boundary_tcp_transport()
{
    for (const int family : {AF_INET, AF_INET6}) {

        std::cout << "TCP TRANSPORT FAMILY: "
                  << (family == AF_INET ? "IPv4" : "IPv6")
                  << '\n';

        const auto fd = tcp_boundary_pair(family);

        aegis::crypto::ChaCha20Poly1305Key forward{};
        aegis::crypto::ChaCha20Poly1305Key reverse{};

        require(
            RAND_bytes(forward.data(), forward.size()) == 1 &&
            RAND_bytes(reverse.data(), reverse.size()) == 1,
            "generate fresh isolated transport test keys");

        aegis::crypto::ChaCha20Poly1305Key peer_forward{};
        aegis::crypto::ChaCha20Poly1305Key peer_reverse{};

        std::copy_n(
            forward.data(), forward.size(),
            peer_forward.data());

        std::copy_n(
            reverse.data(), reverse.size(),
            peer_reverse.data());

        NativeBoundaryTransport relay(
            fd[0],
            std::move(forward),
            std::move(reverse),
            Direction::relay_to_boundary);

        NativeBoundaryTransport boundary(
            fd[1],
            std::move(peer_reverse),
            std::move(peer_forward),
            Direction::boundary_to_relay);

        require(
            relay.active() && boundary.active(),
            "both TCP record transports active");

        std::vector<std::uint8_t> received{};

        for (unsigned i = 0; i < 16; ++i) {
            std::vector<std::uint8_t> payload(
                1024, static_cast<std::uint8_t>(i));

            require(
                relay.send_record(payload) == Result::success,
                "send encrypted TCP relay record");

            require(
                boundary.receive_record(received) ==
                    Result::success &&
                received == payload,
                "authenticate TCP relay record");

            payload[0] ^= 0xff;

            require(
                boundary.send_record(payload) == Result::success,
                "send reverse-direction TCP record");

            require(
                relay.receive_record(received) ==
                    Result::success &&
                received == payload,
                "authenticate reverse-direction TCP record");
        }

        relay.close();

        require(
            boundary.receive_record(received) != Result::success &&
            received.empty() &&
            !boundary.active(),
            "TCP disconnect retires receiving transport");
    }
}

int main()
{
    test_boundary_tcp_transport();
    test_native_boundary_authorization_lifetime();
    test_native_boundary_peer_driver();
    test_boundary_peer_authentication();
    test_native_hybrid_exchange_payloads();
    test_relay_handshake_driver();
    test_handshake_framing();
    test_header();
    test_bidirectional();
    test_tamper();
    test_replay();
    test_wrong_direction();
    test_wrong_key();
    test_fragmented_record();
    test_timeout();
    test_truncated_record();
    test_oversized_header();
    test_write_timeout();
    test_closed_peer_write();

    std::cout
        << "NATIVE TRANSPORT ASSERTIONS: "
        << assertions << '/'
        << assertions << " PASS\n";

    return EXIT_SUCCESS;
}
