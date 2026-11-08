#include <aegis/common/types.hpp>
#include <aegis/common/version.hpp>

#include <cstdint>
#include <iostream>
#include <type_traits>

int main()
{
    using aegis::common::CircuitId;
    using aegis::common::SequenceNumber;

    static_assert(std::is_same_v<CircuitId, std::uint64_t>);
    static_assert(std::is_same_v<SequenceNumber, std::uint64_t>);

    constexpr CircuitId circuit_id{42};
    constexpr SequenceNumber sequence_number{1};

    std::cout
        << aegis::common::project_name
        << " "
        << aegis::common::project_version
        << '\n';

    std::cout
        << "Circuit ID: " << circuit_id
        << '\n';

    std::cout
        << "Sequence Number: " << sequence_number
        << '\n';

    return 0;
}
