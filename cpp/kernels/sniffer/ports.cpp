#include "kernels/sniffer/sniffer.hpp"

#include <algorithm>

namespace diting::sniffer {

bool is_sniff_port(uint16_t port) noexcept {
    return std::find(kSniPorts.begin(), kSniPorts.end(), port) != kSniPorts.end();
}

}  // namespace diting::sniffer
