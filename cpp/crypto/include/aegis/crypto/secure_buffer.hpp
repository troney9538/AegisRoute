#pragma once

#include <openssl/crypto.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace aegis::crypto {

template <std::size_t Size>
class SecureBuffer
{
    static_assert(Size > 0);

public:
    SecureBuffer() = default;

    ~SecureBuffer()
    {
        clear();
    }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept
    {
        bytes_ = other.bytes_;
        other.clear();
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept
    {
        if (this != &other) {
            clear();
            bytes_ = other.bytes_;
            other.clear();
        }

        return *this;
    }

    [[nodiscard]]
    std::uint8_t* data() noexcept
    {
        return bytes_.data();
    }

    [[nodiscard]]
    const std::uint8_t* data() const noexcept
    {
        return bytes_.data();
    }

    [[nodiscard]]
    constexpr std::size_t size() const noexcept
    {
        return Size;
    }

    void clear() noexcept
    {
        OPENSSL_cleanse(bytes_.data(), bytes_.size());
    }

private:
    std::array<std::uint8_t, Size> bytes_{};
};

} // namespace aegis::crypto
