#include <aegis/protocol/recursive_extension.hpp>

#include <cstdlib>
#include <iostream>

using namespace aegis::protocol;

static unsigned assertions = 0;

static void require(bool condition, const char* description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(EXIT_FAILURE);
    }

    ++assertions;
    std::cout << "PASS: " << description << '\n';
}

int main()
{
    using Kind = RecursiveExtensionKind;

    RecursiveExtensionEnvelope request{};

    request.downstream.header.protocol_version =
        hybrid_protocol_version;

    request.downstream.header.message_type =
        MessageType::circuit_extend;

    request.downstream.header.circuit_id = 42002;
    request.downstream.header.sequence_number = 7;
    // Structurally valid opaque hybrid extension payload.
    // This fixture tests framing, not cryptographic authentication.
    request.downstream.payload.resize(128);

    for (std::size_t i = 0;
         i < request.downstream.payload.size(); ++i) {
        request.downstream.payload[i] =
            static_cast<std::uint8_t>(i);
    }





    SerializedCircuitExtension wire{};
    RecursiveExtensionEnvelope decoded{};

    require(
        serialize_recursive_extension(
            request, Kind::request, wire),
        "Recursive request serialized");

    require(
        deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Recursive request decoded");

    require(
        decoded.downstream.header.circuit_id == 42002,
        "Downstream circuit identifier preserved");

    require(
        decoded.downstream.header.sequence_number == 7,
        "Downstream sequence preserved");

    require(
        decoded.downstream.payload ==
            request.downstream.payload,
        "Opaque downstream payload preserved");

    const auto original = wire;

    require(
        !deserialize_recursive_extension(
            wire, Kind::reply, decoded),
        "Request cannot be interpreted as reply");

    require(
        decoded.downstream.payload.empty(),
        "Rejected input clears previous decoded payload");

    wire = original;
    wire[0] ^= 1;

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Invalid recursive marker rejected");

    wire = original;
    wire[1] ^= 1;

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Unsupported recursive version rejected");

    wire = original;
    wire.pop_back();

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Truncated recursive envelope rejected");

    wire = original;
    wire.push_back(0);

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Trailing bytes rejected");

    HybridExtensionEnvelope direct{};

    require(
        !deserialize_hybrid_extension(
            original,
            HybridExtensionKind::request,
            direct),
        "Recursive envelope cannot become direct extension");

    GrantedExtensionRequest granted{};

    require(
        !deserialize_granted_extension_request(
            original, granted),
        "Recursive envelope cannot become granted extension");

    auto invalid = request;
    invalid.downstream.header.circuit_id = 0;

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Zero downstream circuit identifier rejected");

    invalid = request;
    invalid.downstream.header.sequence_number = 0;

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Zero downstream sequence rejected");

    invalid = request;
    invalid.downstream.payload.clear();

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Empty downstream payload rejected");

    invalid = request;
    invalid.downstream.header.message_type =
        MessageType::circuit_create;

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Direct CREATE prohibited in recursive envelope");

    invalid.downstream.header.message_type =
        MessageType::circuit_confirm;

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Direct CONFIRM prohibited in recursive envelope");

    invalid = request;
    invalid.downstream.header.protocol_version = 0;

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Invalid protocol version rejected");

    // Preserve existing hybrid extension size restrictions.
    invalid = request;
    invalid.downstream.payload.resize(91);

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Payload below hybrid minimum rejected");

    invalid.downstream.payload.resize(92);

    require(
        serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Minimum hybrid payload accepted");

    require(
        deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Minimum hybrid payload decoded");

    invalid.downstream.payload.resize((aegis::protocol::max_payload_size - aegis::protocol::header_size - 3U));

    require(
        serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Maximum hybrid payload accepted");

    require(
        deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Maximum hybrid payload decoded");

    invalid.downstream.payload.resize(((aegis::protocol::max_payload_size - aegis::protocol::header_size - 3U) + 1U));

    require(
        !serialize_recursive_extension(
            invalid, Kind::request, wire),
        "Oversized hybrid payload rejected");

    require(
        wire.empty(),
        "Rejected serialization clears output");

    wire = original;
    wire.insert(wire.end(), original.begin(), original.end());

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Concatenated recursive envelopes rejected");

    require(
        decoded.downstream.payload.empty(),
        "Trailing data rejection clears decoded output");

    auto reply = request;

    reply.downstream.header.message_type =
        MessageType::circuit_extended;

    require(
        serialize_recursive_extension(
            reply, Kind::reply, wire),
        "Recursive reply serialized");

    require(
        deserialize_recursive_extension(
            wire, Kind::reply, decoded),
        "Recursive reply decoded");

    require(
        !deserialize_recursive_extension(
            wire, Kind::request, decoded),
        "Reply cannot become recursive request");

    require(
        !serialize_recursive_extension(
            reply, Kind::request, wire),
        "Reply message type rejected in request encoder");

    std::cout << "Assertions passed: "
              << assertions << '\n';

    return EXIT_SUCCESS;
}
