#pragma once

#include <cstdint>
#include <functional>
#include <limits>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace aegis::client {

// This component manages extension exchange sequencing
// and fail-closed lifecycle. Cryptographic framing and
// authenticated response decoding are supplied by the
// existing protocol implementation.

template<typename Cell, typename Sequence>
class NativeExtensionTransport final
{
public:
    using Exchange = std::function<bool(
        const Cell&, Cell&, Sequence,
        std::span<const std::uint8_t>)>;

    NativeExtensionTransport(
        std::vector<std::uint8_t> signed_grant,
        Exchange exchange,
        bool require_signed_grant = true)
        : signed_grant_(std::move(signed_grant)),
          exchange_(std::move(exchange)),
          active_(
              static_cast<bool>(exchange_) &&
              (!require_signed_grant ||
               !signed_grant_.empty()))
    {
    }

    NativeExtensionTransport(
        const NativeExtensionTransport&) = delete;

    NativeExtensionTransport& operator=(
        const NativeExtensionTransport&) = delete;

    NativeExtensionTransport(
        NativeExtensionTransport&&) = delete;

    NativeExtensionTransport& operator=(
        NativeExtensionTransport&&) = delete;

    [[nodiscard]]
    bool active() const noexcept
    {
        return active_;
    }

    [[nodiscard]]
    Sequence last_sequence() const noexcept
    {
        return sequence_;
    }

    void close() noexcept
    {
        active_ = false;
    }

    [[nodiscard]]
    bool exchange(const Cell& request, Cell& reply)
    {
        reply = Cell{};

        if (!active_ ||
            sequence_ ==
                std::numeric_limits<Sequence>::max()) {
            close();
            return false;
        }

        ++sequence_;

        try {
            Cell candidate{};

            if (!exchange_(
                    request,
                    candidate,
                    sequence_,
                    signed_grant_)) {
                close();
                return false;
            }

            reply = std::move(candidate);
            return true;

        } catch (...) {
            close();
            return false;
        }
    }

private:
    std::vector<std::uint8_t> signed_grant_{};
    Exchange exchange_{};
    Sequence sequence_{0};
    bool active_{false};
};

} // namespace aegis::client
