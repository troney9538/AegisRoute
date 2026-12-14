#include <aegis/control/relay_inventory_frame_v1.hpp>
#include <aegis/control/signed_relay_inventory_v1.hpp>

#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace {

using namespace aegis::control;
using namespace aegis::crypto;

bool load_keys(const char* path, Ed25519PrivateKey& ed, MlDsa65PrivateKey& ml)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct File {
        int fd;
        ~File() { ::close(fd); }
    } file{fd};

    struct stat info{};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != ::geteuid() || info.st_nlink != 1 ||
        (info.st_mode & (S_IRWXG | S_IRWXO)) != 0 ||
        info.st_size != static_cast<off_t>(ed.size() + ml.size()))
        return false;

    const auto read_key = [fd](auto& key) {
        std::size_t offset{};
        while (offset < key.size()) {
            const auto count = ::read(fd, key.data() + offset, key.size() - offset);
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                return false;
            offset += static_cast<std::size_t>(count);
        }
        return true;
    };

    return read_key(ed) && read_key(ml);
}

bool normalize_address(std::string& address, int family)
{
    if (address == "-") {
        address.clear();
        return true;
    }
    in6_addr binary{};
    return address.find('\0') == std::string::npos &&
        ::inet_pton(family, address.c_str(), &binary) == 1;
}

bool read_manifest(const char* path, RelayInventorySnapshot& snapshot)
{
    constexpr std::size_t max_manifest_bytes = 600 * 1024;
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;

    std::string text(max_manifest_bytes + 1, '\0');
    file.read(text.data(), text.size());
    if (!file.eof() || file.bad() || file.gcount() == 0)
        return false;
    text.resize(static_cast<std::size_t>(file.gcount()));

    std::istringstream input(std::move(text));
    std::string line;
    if (!std::getline(input, line))
        return false;
    if (!line.empty() && line.back() == '\r')
        line.pop_back();

    const auto parsed = std::from_chars(
        line.data(), line.data() + line.size(), snapshot.generation);
    if (parsed.ec != std::errc{} || parsed.ptr != line.data() + line.size() ||
        snapshot.generation == 0)
        return false;

    while (std::getline(input, line)) {
        std::istringstream row(line);
        RelayRecord relay{};
        std::string domain, state, extra;
        if (!(row >> relay.relay_id >> relay.instance_id >> domain >> state >>
              relay.ipv4_address >> relay.ipv6_address) ||
            (row >> extra) || snapshot.relays.size() >= 1024 ||
            domain.size() != 1 || domain.front() < 'A' || domain.front() > 'F' ||
            !normalize_address(relay.ipv4_address, AF_INET) ||
            !normalize_address(relay.ipv6_address, AF_INET6))
            return false;

        relay.domain = static_cast<RelayDomain>(domain.front());
        if (state == "pending")
            relay.state = RelayAdministrativeState::pending;
        else if (state == "enabled")
            relay.state = RelayAdministrativeState::enabled;
        else if (state == "quarantined")
            relay.state = RelayAdministrativeState::quarantined;
        else if (state == "disabled")
            relay.state = RelayAdministrativeState::disabled;
        else
            return false;

        snapshot.relays.push_back(std::move(relay));
    }

    RelayInventorySync validation{};
    return input.eof() &&
        validation.apply(snapshot, true) == InventoryApplyResult::applied;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 3) {
        std::cerr << "Usage: aegis-sign-inventory MANIFEST PRIVATE_KEY_FILE > FRAME\n";
        return EXIT_FAILURE;
    }

    RelayInventorySnapshot snapshot{};
    std::vector<std::uint8_t> payload{};
    RelayInventoryLengthV1 length{};
    if (!read_manifest(argv[1], snapshot) ||
        !encode_relay_inventory_v1(snapshot, payload) ||
        !encode_relay_inventory_length_v1(payload.size(), length)) {
        std::cerr << "Invalid inventory manifest\n";
        return EXIT_FAILURE;
    }

    Ed25519PrivateKey ed{};
    MlDsa65PrivateKey ml{};
    HybridSignature signature{};
    if (!load_keys(argv[2], ed, ml) || !hybrid_sign(ed, ml, payload, signature)) {
        std::cerr << "Could not load inventory signing keys or sign snapshot\n";
        return EXIT_FAILURE;
    }

    const auto write = [](const auto& bytes) {
        std::cout.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    write(length);
    write(signature.ed25519);
    write(signature.ml_dsa_65);
    write(payload);
    std::cout.flush();
    return std::cout ? EXIT_SUCCESS : EXIT_FAILURE;
}
