#include <checkpointstore/store.hpp>
#include <checkpointstore/storage/local_backend.hpp>
#ifdef CHECKPOINTSTORE_SYNTHETIC_BACKENDS
#include <checkpointstore/storage/synthetic_backend.hpp>
#endif
#include <checkpointstore/crypto/hash.hpp>
#include <checkpointstore/explain.hpp>
#include <checkpointstore/base/error.hpp>
#include <checkpointstore/tier.hpp>
#include <checkpointstore/replication.hpp>

#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <vector>
using namespace checkpointstore;

namespace {

struct Cli {
    std::filesystem::path root;
    std::filesystem::path state_path;
    std::filesystem::path store_root;
    WorkerBootId boot{1};
    std::uint64_t chunk_size = 64 * 1024;

    std::unique_ptr<CheckpointStore> make() {
        StoreOptions o;
        o.state_path = state_path;
        o.boot_id = boot;
        o.chunk_size = chunk_size;
        auto s = std::make_unique<CheckpointStore>(std::move(o));
        s->register_backend(StorageBackendId(1), std::make_shared<LocalBackend>(store_root, StorageBackendId(1)));
        if (std::filesystem::exists(state_path)) {
            s->load_state();
        }
        return s;
    }
};

// Reads a decimal number, or an id in the form this tool prints: 16 hex digits.
std::uint64_t parse_u64(const std::string& s) {
    std::uint64_t v = 0;
    const char* end = s.data() + s.size();
    const auto res = std::from_chars(s.data(), end, v, s.size() == 16 ? 16 : 10);
    if (res.ec != std::errc{} || res.ptr != end) {
        throw_error(ErrorCode::kInvalidArgument, "not a number: '" + s + "'");
    }
    return v;
}
CheckpointId parse_id(const std::string& s) { return CheckpointId(parse_u64(s)); }
CheckpointFamilyId parse_family(const std::string& s) { return CheckpointFamilyId(parse_u64(s)); }
WorkerBootId parse_boot(const std::string& s) { return WorkerBootId(parse_u64(s)); }

std::string opt(const std::vector<std::string>& args, const std::string& name, const std::string& def = "") {
    for (std::size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == name) return args[i + 1];
    }
    return def;
}
bool has(const std::vector<std::string>& args, const std::string& name) {
    for (const auto& a : args) if (a == name) return true;
    return false;
}

void print_checkpoint(const CheckpointDescriptor& d, const CheckpointManifest& m,
                      const std::vector<ChunkDescriptor>& chunks,
                      const std::vector<ReplicaDescriptor>& reps) {
    std::uint64_t logical = d.logical_size;
    std::uint64_t unique = 0;
    std::set<crypto::Sha256Digest> seen;  // equal chunks are stored once.
    for (const auto& c : chunks) if (seen.insert(c.digest).second) unique += c.physical_size;
    std::cout << "id=" << to_hex_string(d.id) << "\n"
              << "family=" << to_hex_string(d.family_id) << "\n"
              << "generation=" << d.generation.value() << "\n"
              << "kind=" << to_string(d.kind) << "\n"
              << "digest=" << crypto::hex(m.checkpoint_digest) << "\n"
              << "manifest=" << to_hex_string(m.id) << "\n"
              << "chunks=" << m.chunks.size() << "\n"
              << "logical_bytes=" << logical << "\n"
              << "physical_bytes=" << unique << "\n"
              << "dedup_bytes=" << (logical >= unique ? logical - unique : 0) << "\n"
              << "retention=" << to_string(d.retention) << "\n"
              << "durability=" << to_string(d.durability) << "\n"
              << "provenance=" << to_string(d.provenance) << "\n"
              << "replicas=" << reps.size() << "\n"
              << "authority_boot=" << d.producer_boot.value() << "\n";
}

Bytes deterministic_data(char fill, std::uint64_t size) {
    Bytes b(static_cast<std::size_t>(size));
    for (auto& x : b) x = static_cast<Byte>(fill);
    return b;
}

// A store of its own for a demonstration; the store at --root is not involved.
struct Scratch {
    std::filesystem::path root;
    explicit Scratch(const char* name)
        : root(std::filesystem::temp_directory_path() /
               (std::string("checkpoint-store-") + name + "-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {}
    ~Scratch() { std::error_code ec; std::filesystem::remove_all(root, ec); }
    StoreOptions options(std::uint64_t chunk_size) const {
        StoreOptions o;
        o.state_path = root / "state";
        o.boot_id = WorkerBootId(1);
        o.chunk_size = chunk_size;
        return o;
    }
};

int run(const std::vector<std::string>& args) {
    Cli cli;
    cli.root = std::filesystem::current_path() / "checkpoint-store-data";
    std::string command = args.empty() ? "" : args[0];
    std::vector<std::string> rest(args.begin() + (args.empty() ? 0 : 1), args.end());
    // Parse --root / --boot / --chunk-size.
    if (has(rest, "--root")) cli.root = std::filesystem::path(opt(rest, "--root"));
    if (has(rest, "--boot")) cli.boot = parse_boot(opt(rest, "--boot"));
    if (has(rest, "--chunk-size")) cli.chunk_size = parse_u64(opt(rest, "--chunk-size"));
    cli.state_path = cli.root / "metadata" / "checkpoint-store.state";
    cli.store_root = cli.root / "store";
    std::filesystem::create_directories(cli.store_root);

    auto s = cli.make();

    if (command == "family-create") {
        OwnerId owner(parse_u64(opt(rest, "--owner", "1")));
        auto fam = s->create_family(owner);
        std::cout << "family=" << to_hex_string(fam) << "\n";
        s->save_state();
        return 0;
    }
    // publish stores the content of a file, checkpoint-create generated content.
    if (command == "checkpoint-create" || command == "publish") {
        auto fam = parse_family(opt(rest, "--family"));
        Bytes data;
        if (command == "publish") {
            std::ifstream in(std::filesystem::path(opt(rest, "--in")), std::ios::binary);
            if (!in) throw_error(ErrorCode::kNotFound, "publish needs --in with a readable file");
            const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (in.bad()) throw_error(ErrorCode::kIo, "the file could not be read");
            data = make_bytes(raw);
        } else {
            const std::string fill = opt(rest, "--fill", "A");
            data = deterministic_data(fill.empty() ? 'A' : fill[0], parse_u64(opt(rest, "--size", "1048576")));
        }
        auto d = s->make_full_descriptor(fam, OwnerId(parse_u64(opt(rest, "--owner", "1"))), data.size());
        auto pub = s->publish(d, ByteView(data.data(), data.size()));
        std::cout << "published id=" << to_hex_string(pub.descriptor.id) << "\n";
        print_checkpoint(pub.descriptor, pub.manifest, pub.chunks, s->get_replicas(pub.descriptor.id));
        std::cout << "dedup_hits=" << pub.dedup_hits << " dedup_misses=" << pub.dedup_misses << "\n";
        s->save_state();
        return 0;
    }
    if (command == "checkpoint-show") {
        auto id = parse_id(opt(rest, "--id"));
        auto d = s->get_checkpoint(id);
        auto m = s->get_manifest(id);
        auto ch = s->get_chunks(id);
        print_checkpoint(d, m, ch, s->get_replicas(id));
        return 0;
    }
    if (command == "verify") {
        auto id = parse_id(opt(rest, "--id"));
        auto iv = s->verify_checkpoint(id);
        std::cout << "integrity=" << to_string(iv) << "\n";
        return iv == IntegrityState::kVerified ? 0 : 1;
    }
    if (command == "restore") {
        auto id = parse_id(opt(rest, "--id"));
        auto rc = s->restore(RestoreId(parse_u64(opt(rest, "--restore-id", "1"))), id);
        std::cout << "bytes=" << rc.bytes.size() << " integrity=" << to_string(rc.integrity)
                  << " source_replica=" << rc.evidence.source_replica.value()
                  << " duration_ms=" << rc.evidence.duration.count() << "\n";
        if (has(rest, "--out")) {
            std::ofstream out(std::filesystem::path(opt(rest, "--out")), std::ios::binary);
            out.write(reinterpret_cast<const char*>(rc.bytes.data()), (std::streamsize)rc.bytes.size());
            out.close();
            if (!out) throw_error(ErrorCode::kIo, "the restored bytes could not be written");
            std::cout << "wrote=" << opt(rest, "--out") << "\n";
        }
        return 0;
    }
    if (command == "manifest") {
        auto id = parse_id(opt(rest, "--id"));
        auto m = s->get_manifest(id);
        std::cout << "manifest=" << to_hex_string(m.id) << " generation=" << m.generation.value()
                  << " chunks=" << m.chunks.size() << " logical_size=" << m.logical_size
                  << " digest=" << crypto::hex(m.semantic_digest) << "\n";
        for (const auto& e : m.chunks) {
            std::cout << "  chunk=" << to_hex_string(e.chunk_id.value()) << " offset=" << e.logical_offset << "\n";
        }
        return 0;
    }
    if (command == "chunks") {
        auto id = parse_id(opt(rest, "--id"));
        auto ch = s->get_chunks(id);
        std::cout << "chunks=" << ch.size() << "\n";
        for (const auto& c : ch) {
            std::cout << "  id=" << to_hex_string(c.id.value()) << " offset=" << c.logical_offset
                      << " size=" << c.logical_size << " digest=" << crypto::hex(c.digest)
                      << " integrity=" << to_string(c.integrity) << "\n";
        }
        return 0;
    }
    if (command == "replicas") {
        auto id = parse_id(opt(rest, "--id"));
        auto reps = s->get_replicas(id);
        std::cout << "replicas=" << reps.size() << "\n";
        for (const auto& r : reps) {
            std::cout << "  replica=" << to_hex_string(r.id.value()) << " backend=" << r.backend_id.value()
                      << " tier=" << to_string(r.tier) << " integrity=" << to_string(r.integrity)
                      << " role=" << to_string(r.role) << " provenance=" << to_string(r.provenance) << "\n";
        }
        return 0;
    }
    if (command == "retain") {
        auto fam = parse_family(opt(rest, "--family"));
        RetentionPolicy p;
        // One policy for each family, unless another id is asked for.
        p.id = RetentionPolicyId(has(rest, "--id") ? parse_u64(opt(rest, "--id")) : fam.value());
        p.family_id = fam;
        p.retention_class = RetentionClass::kKeepLatestN;
        p.latest_n = parse_u64(opt(rest, "--latest", "5"));
        s->set_retention_policy(p);
        std::cout << "retain family=" << to_hex_string(fam) << " latest_n=" << p.latest_n << "\n";
        s->save_state();
        return 0;
    }
    if (command == "retire") {
        auto id = parse_id(opt(rest, "--id"));
        s->retire(id);
        std::cout << "retired=" << to_hex_string(id) << "\n";
        s->save_state();
        return 0;
    }
    if (command == "gc-plan") {
        auto plan = s->gc_plan();
        std::cout << "gc_epoch=" << plan.epoch.value() << " generation=" << plan.generation.value()
                  << " marked_bytes=" << plan.marked_bytes << "\n";
        return 0;
    }
    if (command == "gc-run") {
        auto plan = s->gc_plan();
        auto res = s->gc_run();
        std::cout << "gc_epoch=" << res.epoch.value() << " generation=" << res.generation.value()
                  << " reclaimed_blobs=" << res.reclaimed_blobs.size()
                  << " reclaimed_bytes=" << res.reclaimed_bytes
                  << " dereferenced=" << res.dereferenced_blobs << "\n";
        s->save_state();
        return 0;
    }
    if (command == "explain") {
        auto id = parse_id(opt(rest, "--id"));
        auto d = s->get_checkpoint(id);
        std::cout << explain_checkpoint(d) << "\n";
        std::cout << s->explain_integrity(id) << "\n";
        return 0;
    }
    if (command == "save") {
        s->save_state();
        std::cout << "saved=" << cli.state_path.string() << "\n";
        return 0;
    }
    if (command == "recover") {
        // A coordinator restart: clear the authority of the previous
        // incarnation, start a new epoch and verify what is stored again.
        s->reset_authority();
        s->set_coordinator_epoch(s->coordinator_epoch().next());
        std::cout << "recovered state=" << cli.state_path.string()
                  << " epoch=" << s->coordinator_epoch().value() << "\n";
        bool all_verified = true;
        for (auto id : s->list_checkpoints()) {
            if (s->lifecycle(id) == CheckpointLifecycle::kDeleted) continue;
            auto iv = s->verify_checkpoint(id);
            all_verified = all_verified && iv == IntegrityState::kVerified;
            std::cout << "  checkpoint=" << to_hex_string(id.value()) << " integrity=" << to_string(iv) << "\n";
        }
        s->save_state();
        return all_verified ? 0 : 1;
    }
    if (command == "simulate") {
#ifdef CHECKPOINTSTORE_SYNTHETIC_BACKENDS
        // An object tier in memory; the user's own store is not involved.
        Scratch scratch("simulate");
        CheckpointStore sim(scratch.options(cli.chunk_size));
        auto tier = std::make_shared<SyntheticBackend>(StorageTierClass::kObjectStorageClass, StorageTierId(2),
                                                       StorageBackendId(1), "object-tier", StorageNodeId(2),
                                                       VolumeId(2), std::size_t{1} << 20);
        sim.register_backend(StorageBackendId(1), tier);
        auto fam = sim.create_family(OwnerId(1));
        Bytes data = deterministic_data('S', 256 * 1024);
        auto d = sim.make_full_descriptor(fam, OwnerId(1), data.size());
        auto pub = sim.publish(d, ByteView(data.data(), data.size()));
        std::cout << "simulated publish id=" << to_hex_string(pub.descriptor.id) << " provenance="
                  << to_string(sim.get_replicas(d.id).front().provenance) << "\n";
        auto cap = sim.capacity_report();
        std::cout << "capacity: total=" << cap.total_bytes << " free=" << cap.free_bytes
                  << " provenance=" << to_string(cap.provenance) << " freshness=" << to_string(cap.freshness) << "\n";
        tier->set_available(false);
        try {
            (void)sim.restore(RestoreId(1), d.id);
            std::cout << "outage: restored from an unavailable tier\n";
            return 1;
        } catch (const CheckpointStoreError& e) {
            std::cout << "outage: restore refused with " << to_string(e.code()) << "\n";
        }
        tier->set_available(true);
        const bool back = sim.restore(RestoreId(2), d.id).bytes == data;
        std::cout << "after the outage: content_match=" << (back ? "yes" : "no") << "\n";
        return back ? 0 : 1;
#else
        std::cout << "simulate needs a build with the synthetic backends\n";
        return 1;
#endif
    }
    if (command == "benchmark") {
        Scratch scratch("benchmark");
        CheckpointStore bench(scratch.options(cli.chunk_size));
        bench.register_backend(StorageBackendId(1), std::make_shared<LocalBackend>(scratch.root / "store", StorageBackendId(1)));
        auto fam = bench.create_family(OwnerId(1));
        std::uint64_t size = parse_u64(opt(rest, "--size", "16777216"));
        Bytes data(static_cast<std::size_t>(size));
        std::uint64_t x = 0x9E3779B97F4A7C15ull;  // no two chunks alike: every byte is written.
        for (auto& b : data) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b = static_cast<Byte>(x & 0xFF); }
        auto t0 = std::chrono::steady_clock::now();
        auto d = bench.make_full_descriptor(fam, OwnerId(1), data.size());
        auto pub = bench.publish(d, ByteView(data.data(), data.size()));
        auto t1 = std::chrono::steady_clock::now();
        auto rc = bench.restore(RestoreId(7), d.id);
        auto t2 = std::chrono::steady_clock::now();
        const auto ms = [](auto from, auto to) {
            return std::chrono::duration_cast<std::chrono::milliseconds>(to - from).count();
        };
        std::cout << "pub_ms=" << ms(t0, t1) << " written_bytes=" << pub.unique_physical_bytes << "\n"
                  << "restore_ms=" << ms(t1, t2) << " bytes=" << rc.bytes.size() << " size=" << size
                  << " chunk_size=" << cli.chunk_size << "\n";
        return rc.bytes == data ? 0 : 1;
    }

    std::cout << "usage: checkpoint-store <command> [--root DIR] [--boot N] ...\n"
              << "commands: family-create checkpoint-create checkpoint-show publish verify restore manifest chunks "
                 "replicas retain retire gc-plan gc-run explain save recover simulate benchmark\n";
    return 2;
}
}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.push_back(argv[i]);
    try {
        return run(args);
    } catch (const CheckpointStoreError& e) {
        std::cerr << "error[" << to_string(e.code()) << "]: " << e.what() << "\n";
        return 1;
    } catch (const std::exception& e) {  // for example a size this machine cannot hold.
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}