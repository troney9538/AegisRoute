#include <aegis/control/route_protocol_v2.hpp>

#include <cassert>
#include <cstdint>
#include <vector>
#include <string>

using namespace aegis::control::protocol;

int main()
{
    const std::vector<std::string> three{
        "relayA", "relayB", "relayC"
    };

    const std::vector<std::string> four{
        "relayA", "relayB", "relayC", "relayD"
    };

    for (const auto& route : {three, four}) {
        const auto encoded = encode_request(route);

        assert(!encoded.empty());

        DecodedRoute decoded{};
        assert(decode_request(encoded, decoded));
        assert(decoded.relay_ids == route);
    }

    assert(encode_request({"relayA", "relayB"}).empty());

    assert(encode_request({
        "relayA", "relayB", "relayC",
        "relayD", "relayE"
    }).empty());

    assert(encode_request({
        "relayA", "relayB", "relayA"
    }).empty());

    auto malformed = encode_request(three);
    malformed[7] = 1;

    DecodedRoute rejected{};
    assert(!decode_request(malformed, rejected));

    auto truncated = encode_request(four);
    truncated.pop_back();
    assert(!decode_request(truncated, rejected));

    auto extra = encode_request(three);
    extra.push_back(0);
    assert(!decode_request(extra, rejected));

    auto noncanonical = encode_request(three);
    noncanonical[8 + 7] = 'X';
    assert(!decode_request(noncanonical, rejected));

    const auto response = encode_response(0);
    std::uint8_t decision = 255;

    assert(decode_response(response, decision));
    assert(decision == 0);

    return 0;
}
