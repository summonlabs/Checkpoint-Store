#ifndef CHECKPOINTSTORE_PERSISTENCE_HPP
#define CHECKPOINTSTORE_PERSISTENCE_HPP

#include <checkpointstore/base/byte.hpp>

#include <cstdint>
#include <filesystem>
#include <string>

namespace checkpointstore::detail {

// Writes a new file and flushes it to the device. Leaves nothing on failure.
void write_durable_file(const std::filesystem::path& path, ByteView data);

// Puts `from` in the place of `to` in a single step. On failure `to` is as it
// was and `from` is removed.
void replace_file(const std::filesystem::path& from, const std::filesystem::path& to);

// Tells the temporary files of concurrent processes apart.
[[nodiscard]] std::uint64_t process_number();

// Atomically writes a file: temp file in the same directory -> flush -> close
// -> rename over the target.
void atomic_write_file(const std::filesystem::path& path, ByteView data);

// Reads a file; throws on an unreadable or oversized file.
std::string read_file(const std::filesystem::path& path);

}  // namespace checkpointstore::detail

#endif
