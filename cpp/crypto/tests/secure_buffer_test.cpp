#include <aegis/crypto/secure_buffer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <new>
#include <memory>
#include <type_traits>
#include <utility>

namespace {

using aegis::crypto::SecureBuffer;

template <std::size_t Size>
bool all_zero(const SecureBuffer<Size>& buffer)
{
    return std::all_of(
        buffer.data(),
        buffer.data() + buffer.size(),
        [](std::uint8_t byte) {
            return byte == 0;
        });
}

bool expect(bool condition, const char* description)
{
    std::cout
        << (condition ? "PASS: " : "FAIL: ")
        << description << '\n';

    return condition;
}

struct DestructionTracker
{
    SecureBuffer<32> secret{};
    bool& destroyed;

    explicit DestructionTracker(bool& flag)
        : destroyed(flag)
    {
    }

    ~DestructionTracker()
    {
        // The secret member is destroyed automatically
        // after this destructor body finishes.
        destroyed = true;
    }
};


template <std::size_t Size>
bool destruction_clears_memory()
{
    using Buffer = SecureBuffer<Size>;

    void* storage = ::operator new(sizeof(Buffer));

    auto* buffer = new (storage) Buffer{};

    std::fill_n(
        buffer->data(),
        buffer->size(),
        static_cast<std::uint8_t>(0xA5)
    );

    const bool initialized = std::all_of(
        buffer->data(),
        buffer->data() + buffer->size(),
        [](std::uint8_t byte) {
            return byte == 0xA5;
        }
    );

    std::destroy_at(buffer);

    const volatile unsigned char* bytes =
        static_cast<const volatile unsigned char*>(storage);

    bool cleared = true;

    for (std::size_t i = 0; i < sizeof(Buffer); ++i) {
        if (bytes[i] != 0) {
            cleared = false;
            break;
        }
    }

    ::operator delete(storage);

    return initialized && cleared;
}

} // namespace

int main()
{
    static_assert(
        !std::is_copy_constructible_v<SecureBuffer<32>>);

    static_assert(
        !std::is_copy_assignable_v<SecureBuffer<32>>);

    static_assert(
        std::is_nothrow_move_constructible_v<SecureBuffer<32>>);

    static_assert(
        std::is_nothrow_move_assignable_v<SecureBuffer<32>>);

    bool passed = true;

    SecureBuffer<32> first{};
    first.data()[0] = 0xA5;
    first.data()[31] = 0x5A;

    SecureBuffer<32> second{std::move(first)};

    passed &= expect(
        all_zero(first),
        "Move construction clears source");

    passed &= expect(
        second.data()[0] == 0xA5 &&
        second.data()[31] == 0x5A,
        "Move construction preserves secret");

    SecureBuffer<32> third{};
    third.data()[0] = 0x11;

    third = std::move(second);

    passed &= expect(
        all_zero(second),
        "Move assignment clears source");

    passed &= expect(
        third.data()[0] == 0xA5 &&
        third.data()[31] == 0x5A,
        "Move assignment preserves secret");

    third.clear();

    passed &= expect(
        all_zero(third),
        "Explicit cleanup erases buffer");

    bool destroyed = false;

    {
        DestructionTracker tracked{destroyed};
        tracked.secret.data()[0] = 0xCC;
    }

    passed &= expect(
        destroyed,
        "Scope exit invokes owning destructor");


    passed &= expect(
        destruction_clears_memory<2400>(),
        "ML-KEM private-key destructor cleanses memory");

    passed &= expect(
        destruction_clears_memory<32>(),
        "ML-KEM shared-secret destructor cleanses memory");

    std::cout
        << (passed
            ? "SecureBuffer tests: PASS\n"
            : "SecureBuffer tests: FAIL\n");

    return passed ? 0 : 1;
}
