// ============================================================================
// PeDetect MVP - MD5 / SHA1 / SHA256 / CRC32 (bamsiz implementasyon)
// ============================================================================
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace pedetect {

std::string md5Hex(const uint8_t* data, size_t len);
std::string sha1Hex(const uint8_t* data, size_t len);
std::string sha256Hex(const uint8_t* data, size_t len);
uint32_t    crc32(const uint8_t* data, size_t len);
uint32_t    crc32(const uint8_t* data, size_t len, uint32_t prevCrc);

} // namespace pedetect
