#include "native_extension_transport.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>

struct Cell {
    unsigned value{0};
};

using Transport =
    aegis::client::NativeExtensionTransport<
        Cell, std::uint8_t>;

unsigned assertions = 0;

void check(bool condition, const char* description)
{
    if (!condition) {
        std::cerr << "FAIL: " << description << '\n';
        std::exit(1);
    }

    ++assertions;
    std::cout << "PASS: " << description << '\n';
}

int main()
{
    unsigned calls = 0;

    auto callback = [&](
        const Cell& request,
        Cell& reply,
        std::uint8_t sequence,
        std::span<const std::uint8_t> grant) {

        ++calls;

        if (grant.size() != 3 ||
            grant[0] != 1 ||
            grant[1] != 2 ||
            grant[2] != 3)
            return false;

        reply.value = request.value + sequence;
        return true;
    };

    Cell reply{};

    Transport unsigned_native({}, callback);

    check(!unsigned_native.active(),
          "Unsigned native transport rejected");

    check(!unsigned_native.exchange({10}, reply),
          "Unsigned native exchange rejected");

    check(calls == 0,
          "Unsigned request never transmitted");

    Transport valid({1, 2, 3}, callback);

    check(valid.active(),
          "Signed transport initialized");

    check(valid.exchange({10}, reply) &&
          reply.value == 11,
          "First exchange uses sequence one");

    check(valid.exchange({10}, reply) &&
          reply.value == 12,
          "Second exchange uses sequence two");

    check(valid.last_sequence() == 2,
          "Sequence retained");

    valid.close();

    check(!valid.exchange({10}, reply),
          "Closed transport cannot be reused");

    check(reply.value == 0,
          "Rejected exchange clears old response");

    Transport failed(
        {1}, [](const Cell&, Cell& response,
                std::uint8_t,
                std::span<const std::uint8_t>) {
            response.value = 99;
            return false;
        });

    check(!failed.exchange({10}, reply),
          "Failed exchange rejected");

    check(!failed.active(),
          "Failed exchange closes transport");

    check(reply.value == 0,
          "Failed exchange does not expose response");

    Transport throwing(
        {1}, [](const Cell&, Cell&,
                std::uint8_t,
                std::span<const std::uint8_t>) -> bool {
            throw std::runtime_error("test");
        });

    check(!throwing.exchange({10}, reply),
          "Exchange exception rejected");

    check(!throwing.active(),
          "Exception closes transport");

    Transport exhausted({1, 2, 3}, callback);

    bool all_valid = true;

    for (unsigned i = 1; i <= 255; ++i) {
        if (!exhausted.exchange({10}, reply) ||
            reply.value != 10 + i) {
            all_valid = false;
            break;
        }
    }

    check(all_valid,
          "All valid sequence values accepted");

    check(!exhausted.exchange({10}, reply),
          "Sequence wraparound prohibited");

    check(!exhausted.active(),
          "Sequence exhaustion closes transport");

    Transport legacy(
        {}, [](const Cell&, Cell&,
               std::uint8_t,
               std::span<const std::uint8_t> grant) {
            return grant.empty();
        }, false);

    check(legacy.exchange({10}, reply),
          "Explicit legacy compatibility retained");

    std::cout << "Assertions passed: "
              << assertions << '\n';
}
