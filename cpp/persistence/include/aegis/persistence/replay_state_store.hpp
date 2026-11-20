#pragma once

#include <cstdint>
#include <string_view>

namespace aegis::persistence {

// Result of a replay-state acceptance attempt.
//
// accepted:
//   The sequence was strictly increasing and its new high-water
//   mark was committed durably before success was returned.
//
// rejected:
//   Invalid input, a duplicate sequence, or an older sequence.
//
// storage_error:
//   The persistent state could not be reliably read or updated.
//   Callers must fail closed.
enum class ReplayAcceptanceResult {
    accepted,
    rejected,
    storage_error
};

// Abstract persistent replay-state storage.
//
// Implementations must:
//
// 1. Scope replay state by reporter ID and reporting epoch.
//
// 2. Reject empty identities and zero sequence numbers.
//
// 3. Atomically compare the incoming sequence against the
//    previously committed high-water mark.
//
// 4. Accept only strictly increasing sequence numbers.
//
// 5. Commit the new high-water mark before returning accepted.
//
// 6. Prevent concurrent operations from accepting the same
//    sequence number.
//
// 7. Return storage_error if durable state cannot be reliably
//    read, updated, or committed.
//
// 8. Preserve committed replay state across ordinary process
//    restarts and supported crash-recovery scenarios.
//
// This interface does not authorize reporters or epochs,
// verify signatures, or validate timestamps.
//
// Those checks must precede replay-state acceptance.
//
// Database rollback protection and trusted recovery procedures
// require additional architecture beyond this interface.
class ReplayStateStore {
public:
    virtual ~ReplayStateStore() = default;

    [[nodiscard]]
    virtual ReplayAcceptanceResult accept(
        std::string_view reporter_id,
        std::string_view reporting_epoch,
        std::uint64_t sequence_number
    ) = 0;
};

} // namespace aegis::persistence
