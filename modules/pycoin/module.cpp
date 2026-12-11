#include "module.h"
#include <pybridge.h>
#include <span>
#include <string>

namespace bitcoinfuzz {
namespace module {

Pycoin::Pycoin(void) : BaseModule("Pycoin") {}

std::optional<std::string>
Pycoin::bip32_master_keygen(std::span<const uint8_t> buffer) const {
  return CallPython("pycoin", "bip32_master_keygen", buffer);
}

std::optional<std::string>
Pycoin::bip32_deserialize_extended_key(std::span<const uint8_t> buffer) const {
  return CallPython("pycoin", "bip32_deserialize_extended_key", buffer);
}

std::optional<std::string> Pycoin::address_parse(std::string str) const {
  return CallPython(
      "pycoin", "address_parse",
      std::span(reinterpret_cast<const uint8_t *>(str.data()), str.size()));
}

} // namespace module
} // namespace bitcoinfuzz
