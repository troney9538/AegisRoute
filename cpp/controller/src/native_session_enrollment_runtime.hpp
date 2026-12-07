#pragma once
#include <aegis/control/native_client_pin.hpp>
#include <aegis/control/native_session_enrollment.hpp>
#include <aegis/control/controller_circuit_lifecycle.hpp>
#include <iomanip>
#include <sstream>
#include <iostream>
#include <functional>

namespace aegis::controller {
class NativeSessionEnrollmentRuntime final {
public:
    struct Pending {
        control::NativeCredentialIpcSession owner;
        control::NativePendingSessionReceipt receipt;
    };
    using Allocate = std::function<std::optional<control::ControllerCircuitLifecycle::NativeAllocation>(const Pending&)>;
    void set_allocator(Allocate allocate) { allocate_ = std::move(allocate); }
    NativeSessionEnrollmentRuntime(control::ControllerCircuitLifecycle& lifecycle,
            std::filesystem::path config)
        : lifecycle_(lifecycle), config_(std::move(config)) {}

    [[nodiscard]] bool initialize() {
        pin_ = control::load_native_client_pin(config_);
        return pin_.has_value();
    }
    [[nodiscard]] bool current() const {
        const auto now = control::load_native_client_pin(config_);
        return pin_ && now && now->uid == pin_->uid && now->initiator_id == pin_->initiator_id &&
            control::same_native_credential_keys(now->keys, pin_->keys);
    }
    [[nodiscard]] bool owner_current(const control::NativeCredentialIpcSession& owner) const{
        return current() && pin_ && owner.authorized_uid==pin_->uid && owner.initiator_id==pin_->initiator_id &&
            control::same_native_credential_keys(owner.initiator_keys,pin_->keys);
    }
    [[nodiscard]] bool serve(int fd) {
        using namespace control;
        using namespace credential_ipc_detail;
        Shutdown shutdown{fd};
        try {
            prune();
            if (!pin_ || !current() || !stream_peer(fd, pin_->uid) || pending_.size() >= 128) return false;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            std::array<std::uint8_t, 32> nonce{};
            if (RAND_bytes(nonce.data(), nonce.size()) != 1 || !send_frame(fd, 11, nonce, deadline)) return false;
            std::vector<std::uint8_t> request;
            if (!read_frame(fd, 12, 2 + native_credential_signature_size, deadline, request) ||
                request.size() != 2 + native_credential_signature_size || !require_eof(fd, deadline)) return false;
            const auto direction = static_cast<ExtensionGrantDirection>(request[0]);
            const auto body = native_enrollment_proof_body(pin_->uid, pin_->initiator_id, nonce, direction, request[1]);
            if (body.empty()) return false;
            crypto::HybridSignature signature{};
            std::copy_n(request.begin() + 2, signature.ed25519.size(), signature.ed25519.begin());
            std::copy(request.begin() + 2 + signature.ed25519.size(), request.end(), signature.ml_dsa_65.begin());
            if (!crypto::hybrid_verify(pin_->keys, body, signature) || !current()) return false;
            const auto now = native_credential_time();
            if (now == 0 || std::chrono::steady_clock::now() >= deadline) return false;
            Pending value{};
            // Retry of the same authenticated pending request reuses its receipt.
            for (const auto& [id, entry] : pending_) {
                (void)id;
                if (entry.receipt.direction == direction && entry.receipt.hop_count == request[1] &&
                    entry.receipt.expires_at > now) { value = entry; break; }
            }
            bool created = false;
            const auto local_direction = direction == ExtensionGrantDirection::outbound
                ? CircuitDirection::forward : CircuitDirection::return_path;
            if (value.receipt.session_id.empty()) {
                std::array<unsigned char, 16> random{};
                if (RAND_bytes(random.data(), random.size()) != 1) return false;
                std::ostringstream id; id << "ns-";
                for (auto byte : random) id << std::hex << std::setfill('0') << std::setw(2) << unsigned(byte);
                value.receipt = {id.str(), direction, request[1], now + 120};
                value.owner = {pin_->uid, value.receipt.session_id, pin_->initiator_id, pin_->keys, direction};
                if (!lifecycle_.create(value.receipt.session_id, local_direction)) return false;
                if (!pending_.emplace(value.receipt.session_id, value).second) {
                    (void)lifecycle_.discard_unallocated_pending(value.receipt.session_id, local_direction);
                    return false;
                }
                created = true;
            }
            const auto allocated = allocate_ ? allocate_(value) : std::nullopt;
            std::vector<std::uint8_t> wire{'A','G','S','E',1,
                static_cast<std::uint8_t>(allocated ? 3 : 1),static_cast<std::uint8_t>(direction),request[1]};
            for (int shift = 56; shift >= 0; shift -= 8)
                wire.push_back(static_cast<std::uint8_t>(value.receipt.expires_at >> shift));
            wire.push_back(static_cast<std::uint8_t>(value.receipt.session_id.size()));
            wire.insert(wire.end(), value.receipt.session_id.begin(), value.receipt.session_id.end());
            if (allocated) {
                const auto append = [&](std::uint64_t number) {
                    for (int shift = 56; shift >= 0; shift -= 8)
                        wire.push_back(static_cast<std::uint8_t>(number >> shift));
                };
                append(allocated->selection.inventory_generation);
                for (auto id : allocated->hop_circuit_ids) append(id);
                for(const auto& relay:allocated->selection.route.relay_ids) {
                    wire.push_back(static_cast<std::uint8_t>(relay.size()));
                    wire.insert(wire.end(),relay.begin(),relay.end());
                }
            }
            if (!current() || !send_frame(fd, 13, wire, deadline)) {
                if (created) {
                    if (lifecycle_.discard_unallocated_pending(value.receipt.session_id, local_direction) ||
                        lifecycle_.retire_unactivated_native_allocation(value.receipt.session_id, local_direction))
                        pending_.erase(value.receipt.session_id);
                }
                return false;
            }
            std::cout << "NATIVE_SESSION_ENROLLED uid=" << pin_->uid
                      << " session=" << value.receipt.session_id
                      << " status=" << (allocated ? "ROUTE_ALLOCATED" : "PENDING_ROUTE")
                      << " credentials_issued=0\n" << std::flush;
            return true;
        } catch (...) { return false; }
    }
private:
    void prune() {
        const auto now = control::native_credential_time();
        const bool valid = current();
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (!valid || now == 0 || it->second.receipt.expires_at <= now) {
                const auto direction = it->second.receipt.direction == control::ExtensionGrantDirection::outbound
                    ? control::CircuitDirection::forward : control::CircuitDirection::return_path;
                if (lifecycle_.discard_unallocated_pending(it->first, direction) ||
                    lifecycle_.retire_unactivated_native_allocation(it->first, direction)) it = pending_.erase(it);
                else ++it;
            } else ++it;
        }
    }
    control::ControllerCircuitLifecycle& lifecycle_;
    std::filesystem::path config_;
    std::optional<control::NativeClientPin> pin_;
    std::map<std::string, Pending> pending_;
    Allocate allocate_;
};
} // namespace aegis::controller
