#pragma once

#include <aegis/control/native_boundary_key_schedule.hpp>
#include <aegis/crypto/chacha20_poly1305.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace aegis::control {

enum class NativeBoundaryRecordDirection : std::uint8_t {
    relay_to_boundary = 1,
    boundary_to_relay = 2
};

struct NativeBoundaryRecord {
    std::uint64_t sequence{};
    crypto::ChaCha20Poly1305Ciphertext encrypted{};
};

class NativeBoundaryRecordChannel final {
public:
    using Direction = NativeBoundaryRecordDirection;

    static constexpr std::size_t max_plaintext = 65536;

    // Conservative provisional per-key record limit.
    static constexpr std::uint64_t record_limit =
        std::uint64_t{1} << 20;

    NativeBoundaryRecordChannel(
        crypto::ChaCha20Poly1305Key&& key,
        Direction direction)
        : key_(std::move(key)),
          direction_(direction)
    {
        active_ =
            (direction == Direction::relay_to_boundary ||
             direction == Direction::boundary_to_relay) &&
            std::any_of(
                key_.data(),
                key_.data() + key_.size(),
                [](std::uint8_t b) { return b != 0; });

        if (!active_) {
            close();
        }
    }

    NativeBoundaryRecordChannel(
        const NativeBoundaryRecordChannel&) = delete;

    NativeBoundaryRecordChannel& operator=(
        const NativeBoundaryRecordChannel&) = delete;

    ~NativeBoundaryRecordChannel()
    {
        close();
    }

    [[nodiscard]]
    bool active() const noexcept
    {
        return active_;
    }

    [[nodiscard]]
    std::uint64_t next_sequence() const noexcept
    {
        return sequence_;
    }

    [[nodiscard]]
    bool seal(
        std::span<const std::uint8_t> plaintext,
        NativeBoundaryRecord& output)
    {
        if (!active_ ||
            mode_ == Mode::receiving ||
            sequence_ >= record_limit ||
            plaintext.empty() ||
            plaintext.size() > max_plaintext) {
            close();
            return false;
        }

        mode_ = Mode::sending;

        NativeBoundaryRecord candidate{};
        candidate.sequence = sequence_;

        const auto nonce = make_nonce(sequence_);
        const auto aad = make_aad(
            sequence_, plaintext.size());

        if (!crypto::chacha20_poly1305_encrypt(
                key_, nonce, plaintext,
                aad, candidate.encrypted)) {
            close();
            return false;
        }

        ++sequence_;
        output = std::move(candidate);
        return true;
    }

    [[nodiscard]]
    bool open(
        const NativeBoundaryRecord& record,
        std::vector<std::uint8_t>& output)
    {
        const auto size =
            record.encrypted.ciphertext.size();

        if (!active_ ||
            mode_ == Mode::sending ||
            sequence_ >= record_limit ||
            record.sequence != sequence_ ||
            size == 0 ||
            size > max_plaintext) {
            close();
            return false;
        }

        mode_ = Mode::receiving;

        const auto nonce = make_nonce(sequence_);
        const auto aad = make_aad(sequence_, size);

        std::vector<std::uint8_t> candidate{};

        if (!crypto::chacha20_poly1305_decrypt(
                key_, nonce,
                record.encrypted.ciphertext,
                aad,
                record.encrypted.tag,
                candidate)) {

            if (!candidate.empty()) {
                OPENSSL_cleanse(
                    candidate.data(), candidate.size());
            }

            close();
            return false;
        }

        ++sequence_;

        if (!output.empty()) {
            OPENSSL_cleanse(
                output.data(), output.size());
        }

        output = std::move(candidate);
        return true;
    }

    void close() noexcept
    {
        OPENSSL_cleanse(key_.data(), key_.size());
        active_ = false;
    }

private:
    enum class Mode {
        unused,
        sending,
        receiving
    };

    [[nodiscard]]
    crypto::ChaCha20Poly1305Nonce make_nonce(
        std::uint64_t sequence) const noexcept
    {
        crypto::ChaCha20Poly1305Nonce nonce{};

        nonce[0] = static_cast<std::uint8_t>(direction_);

        for (unsigned i = 0; i < 8; ++i) {
            nonce[11 - i] =
                static_cast<std::uint8_t>(
                    sequence >> (8 * i));
        }

        return nonce;
    }

    [[nodiscard]]
    std::array<std::uint8_t, 17> make_aad(
        std::uint64_t sequence,
        std::size_t size) const noexcept
    {
        std::array<std::uint8_t, 17> aad{
            'A', 'G', 'R', 1
        };

        aad[4] =
            static_cast<std::uint8_t>(direction_);

        for (unsigned i = 0; i < 8; ++i) {
            aad[12 - i] =
                static_cast<std::uint8_t>(
                    sequence >> (8 * i));
        }

        for (unsigned i = 0; i < 4; ++i) {
            aad[16 - i] =
                static_cast<std::uint8_t>(
                    size >> (8 * i));
        }

        return aad;
    }

    crypto::ChaCha20Poly1305Key key_{};
    Direction direction_{};
    Mode mode_{Mode::unused};

    std::uint64_t sequence_{0};
    bool active_{false};
};

} // namespace aegis::control
