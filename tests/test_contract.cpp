// Regression tests for the documented contract: exact references and accounting,
// retention, sweeping, recovery, the backends and the coordinator's authority.
// Run one case with: test_contract --only <case>
#include "test_util.hpp"

#ifdef _WIN32
// The coordinator tool's request handling, driven without its socket loop.
#define main checkpoint_store_coordinator_main
#include "../tools/coordinator.cpp"
#undef main
#endif

#include <checkpointstore/base/error.hpp>
#include <checkpointstore/crypto/hash.hpp>
#include <checkpointstore/protocol/protocol.hpp>
#include <checkpointstore/storage/local_backend.hpp>
#include <checkpointstore/store.hpp>
#ifdef CHECKPOINTSTORE_SYNTHETIC_BACKENDS
#  include <checkpointstore/storage/synthetic_backend.hpp>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <thread>
#include <vector>

using namespace checkpointstore;
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kChunk = 4096;

// Content of whole chunks, one letter for each.
Bytes chunks(const std::string& letters) {
    Bytes b;
    for (const char c : letters) {
        b.insert(b.end(), kChunk, static_cast<Byte>(c));
    }
    return b;
}

template <typename F>
ErrorCode code_of(F&& f) {
    try {
        f();
    } catch (const CheckpointStoreError& e) {
        return e.code();
    }
    return ErrorCode::kNone;
}

// A directory of its own for one case.
struct Dir {
    fs::path path;
    explicit Dir(const std::string& name) : path(fs::temp_directory_path() / ("cps_contract_" + name)) {
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~Dir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

// The local backend with faults that a test can switch on.
class FaultyBackend : public IBackend {
public:
    explicit FaultyBackend(const fs::path& root) : inner(root, StorageBackendId(1)), shown(inner.descriptor()) {}

    const BackendDescriptor& descriptor() const override { return shown; }
    const BackendCapabilities& capabilities() const override { return inner.capabilities(); }
    TierMetadata query_capacity() override { return inner.query_capacity(); }
    void put_temp(BackendKey key, ByteView data) override { inner.put_temp(key, data); }
    void commit(BackendKey key) override {
        if (commits_left == 0) {
            throw CheckpointStoreError(ErrorCode::kIo, "injected");
        }
        --commits_left;
        inner.commit(key);
    }
    void commit(BackendKey temp_key, BackendKey final_key) override { inner.commit(temp_key, final_key); }
    Bytes read(BackendKey key) override {
        if (down) {
            throw CheckpointStoreError(ErrorCode::kBackendUnavailable, "injected");
        }
        return inner.read(key);
    }
    bool exists(BackendKey key) override { return inner.exists(key); }
    bool remove(BackendKey key) override { return !refuse_remove && inner.remove(key); }
    std::uint64_t stat(BackendKey key) override { return inner.stat(key); }
    void flush() override { inner.flush(); }
    std::vector<BackendKey> list_controlled() override { return inner.list_controlled(); }
    IntegrityState verify(BackendKey key, const crypto::Sha256Digest& expected) override {
        return down ? IntegrityState::kUnknown : inner.verify(key, expected);
    }
    bool health() override { return !down; }
    void close() override { inner.close(); }

    LocalBackend inner;
    BackendDescriptor shown;
    std::uint64_t commits_left = std::numeric_limits<std::uint64_t>::max();
    bool refuse_remove = false;
    bool down = false;
};

struct Env {
    Dir dir;
    StoreOptions options;
    std::shared_ptr<FaultyBackend> disk;
    CheckpointStore store;
    CheckpointFamilyId family;

    explicit Env(const std::string& name)
        : dir(name), options(make_options(dir.path)), disk(std::make_shared<FaultyBackend>(dir.path / "store")),
          store(options) {
        store.register_backend(StorageBackendId(1), disk);
        family = store.create_family(OwnerId(1));
    }
    static StoreOptions make_options(const fs::path& root) {
        StoreOptions o;
        o.state_path = root / "metadata" / "state";
        o.boot_id = WorkerBootId(1);
        o.chunk_size = kChunk;
        return o;
    }
    CheckpointId publish(const std::string& letters) {
        const Bytes data = chunks(letters);
        const auto d = store.make_full_descriptor(family, OwnerId(1), data.size());
        return store.publish(d, ByteView(data.data(), data.size())).descriptor.id;
    }
    // Publishes with links that `edit` puts into the descriptor.
    template <typename F>
    CheckpointId publish_linked(const std::string& letters, F&& edit) {
        const Bytes data = chunks(letters);
        auto d = store.make_full_descriptor(family, OwnerId(1), data.size());
        edit(d);
        return store.publish(d, ByteView(data.data(), data.size())).descriptor.id;
    }
    void keep_latest(std::uint64_t n, std::uint64_t policy_id = 1) {
        RetentionPolicy p;
        p.id = RetentionPolicyId(policy_id);
        p.family_id = family;
        p.latest_n = n;
        store.set_retention_policy(p);
    }
    std::uint64_t references(char letter) const { return store.dedup_table().refcount(digest(letter)); }
    static crypto::Sha256Digest digest(char letter) {
        const Bytes c = chunks(std::string(1, letter));
        return crypto::sha256(ByteView(c.data(), c.size()));
    }
    static BackendKey key(char letter) {
        const std::string h = crypto::hex(digest(letter));
        return BackendKey{"blobs/" + h.substr(0, 2) + "/" + h};
    }
    fs::path file(char letter) const { return dir.path / "store" / fs::path(key(letter).value); }
};

std::size_t files_in(const fs::path& dir) {
    std::size_t n = 0;
    std::error_code ec;
    for (const auto& e : fs::recursive_directory_iterator(dir, ec)) {
        n += e.is_regular_file() ? 1u : 0u;
    }
    return n;
}

Bytes slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return make_bytes(std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
}

void spit(const fs::path& p, const Bytes& b) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

void put_le(Bytes& b, std::size_t at, std::uint32_t v) {
    for (std::size_t i = 0; i < 4; ++i) {
        b[at + i] = static_cast<Byte>((v >> (8 * i)) & 0xFF);
    }
}

// The state file: magic, version and length (12 bytes), body, crc32, sha256.
constexpr std::size_t kFrameHead = 12;
constexpr std::size_t kFrameTail = 36;

Bytes body_of(const fs::path& state) {
    const Bytes all = slurp(state);
    return Bytes(all.begin() + kFrameHead, all.end() - kFrameTail);
}

// Puts a changed body into the file, with a length and checksums that match it.
void write_body(const fs::path& state, const Bytes& body) {
    Bytes all = slurp(state);
    all.resize(kFrameHead);
    put_le(all, 8, static_cast<std::uint32_t>(body.size()));
    all.insert(all.end(), body.begin(), body.end());
    const std::size_t crc_at = all.size();
    all.resize(crc_at + 4);
    put_le(all, crc_at, crypto::crc32(ByteView(body.data(), body.size())));
    const auto sha = crypto::sha256(ByteView(body.data(), body.size()));
    for (const auto b : sha) {
        all.push_back(static_cast<Byte>(b));
    }
    spit(state, all);
}

// In a state with one family: where its checkpoint ids start, and where the
// first of `n` checkpoint records does.
constexpr std::size_t kFamilyIds = 104;
constexpr std::size_t first_record(std::size_t n) { return kFamilyIds + 8 * n + 4; }

// --------------------------------------------------------------- publication
void rewritten_blob_counts_reference() {
    Env e("rewritten");
    e.publish("A");
    fs::remove(e.file('A'));
    const auto second = e.publish("A");
    CHECK_EQ(e.references('A'), 2u);
    CHECK(e.store.verify_checkpoint(second) == IntegrityState::kVerified);
}

void failed_publish_releases_references() {
    Env e("rollback_shared");
    const auto first = e.publish("A");
    e.disk->commits_left = 0;
    CHECK(code_of([&] { e.publish("AAB"); }) == ErrorCode::kIo);
    CHECK_EQ(e.references('A'), 1u);
    CHECK_EQ(e.references('B'), 0u);
    CHECK(e.store.verify_checkpoint(first) == IntegrityState::kVerified);
}

void failed_publish_leaves_nothing() {
    Env e("rollback_new");
    e.disk->commits_left = 1;
    CHECK(code_of([&] { e.publish("BBC"); }) == ErrorCode::kIo);
    CHECK_EQ(e.store.dedup_table().size(), 0u);
    CHECK(!e.disk->exists(Env::key('B')));
    e.disk->commits_left = 10;
    e.publish("D");
    const auto a = e.store.accounting();
    CHECK_EQ(a.blob_count, 1u);
    CHECK_EQ(a.placement_count, 1u);
}

void descriptor_size_must_match() {
    Env e("size");
    const Bytes data = chunks("A");
    const auto d = e.store.make_full_descriptor(e.family, OwnerId(1), data.size() * 3);
    CHECK(code_of([&] { e.store.publish(d, ByteView(data.data(), data.size())); }) == ErrorCode::kInvalidArgument);
    CHECK(!e.store.exists(d.id));
}

void replica_describes_its_backend() {
    Env e("tier");
    e.disk->shown.provenance = Provenance::kSynthetic;
    e.disk->shown.tier_class = StorageTierClass::kObjectStorageClass;
    const auto id = e.publish("A");
    const auto r = e.store.get_replicas(id);
    CHECK_EQ(r.size(), 1u);
    CHECK(!r.empty() && r[0].provenance == Provenance::kSynthetic);
    CHECK(!r.empty() && r[0].tier == StorageTierClass::kObjectStorageClass);
    CHECK(!r.empty() && r[0].source_kind == ReplicaSourceKind::kSyntheticObject);
}

void manifest_digest_covers_ancestry() {
    Env a("digest_a");
    Env b("digest_b");
    const auto parent_a = a.publish("A");
    (void)b.publish("A");
    const auto with = a.publish_linked("B", [&](CheckpointDescriptor& d) {
        d.parent_checkpoint = parent_a;
        d.lineage = {parent_a};
    });
    const auto without = b.publish("B");
    CHECK_EQ(with.value(), without.value());
    CHECK(!crypto::equal(a.store.get_manifest(with).semantic_digest, b.store.get_manifest(without).semantic_digest));
}

// ---------------------------------------------------------------- accounting
void references_are_counted() {
    Env e("references");
    e.publish("AB");
    e.publish("AA");
    const auto a = e.store.accounting();
    CHECK_EQ(a.blob_count, 2u);
    CHECK_EQ(a.blob_references, 4u);
}

void swept_checkpoints_are_not_counted() {
    Env e("swept");
    const auto old = e.publish("ABC");
    e.publish("D");
    e.store.retire(old);
    (void)e.store.gc_plan();
    CHECK_EQ(e.store.gc_run().reclaimed_blobs.size(), 3u);
    const auto a = e.store.accounting();
    CHECK_EQ(a.committed_checkpoint_count, 1u);
    CHECK_EQ(a.logical_bytes, kChunk);
    CHECK_EQ(a.unique_physical_bytes, kChunk);
    CHECK_EQ(a.deduplicated_bytes, 0u);
    CHECK_EQ(a.blob_references, 1u);
}

// ----------------------------------------------------------------- retention
void default_latest_n_applies() {
    Env e("default_n");
    for (const char* c : {"A", "B", "C", "D", "E"}) {
        e.publish(c);
    }
    CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 0u);
    e.publish("F");
    CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 1u);
}

void strictest_policy_applies() {
    for (const bool strict_first : {true, false}) {
        Env e(strict_first ? "strict_first" : "strict_last");
        e.keep_latest(strict_first ? 3 : 1, 1);
        e.keep_latest(strict_first ? 1 : 3, 2);
        for (const char* c : {"A", "B", "C"}) {
            e.publish(c);
        }
        CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 0u);
    }
}

void policy_class_protects(RetentionClass c, std::chrono::seconds ttl, const char* name) {
    Env e(name);
    RetentionPolicy p;
    p.id = RetentionPolicyId(1);
    p.family_id = e.family;
    p.retention_class = c;
    p.latest_n = 1;
    p.ttl = ttl;
    e.store.set_retention_policy(p);
    for (const char* s : {"A", "B", "C"}) {
        e.publish(s);
    }
    CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 0u);
}

void pinned_policy_protects() { policy_class_protects(RetentionClass::kPinned, std::chrono::seconds(0), "pinned"); }
void ttl_policy_protects() { policy_class_protects(RetentionClass::kTtl, std::chrono::hours(1), "ttl"); }

void long_ttl_does_not_overflow() {
    policy_class_protects(RetentionClass::kTtl, std::chrono::seconds(std::numeric_limits<std::int64_t>::max() / 2),
                          "long_ttl");
    Env e("long_ttl_own");
    RetentionPolicy p;
    p.id = RetentionPolicyId(1);
    p.family_id = e.family;
    p.latest_n = 1;
    p.ttl = std::chrono::seconds(20'000'000'000);  // longer than nanoseconds can count.
    e.store.set_retention_policy(p);
    for (const char* s : {"A", "B"}) {
        e.publish_linked(s, [](CheckpointDescriptor& d) { d.retention = RetentionClass::kTtl; });
    }
    CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 0u);
}

void latest_n_counts_live_checkpoints() {
    Env e("live");
    e.keep_latest(2);
    e.publish("A");
    e.publish("B");
    const auto newest = e.publish("C");
    e.store.retire(newest);
    const auto eligible = e.store.gc_eligible_checkpoints();
    CHECK_EQ(eligible.size(), 1u);
    CHECK(!eligible.empty() && eligible[0] == newest);
}

void parent_and_references_are_protected() {
    Env e("parent");
    e.keep_latest(1);
    const auto parent = e.publish("A");
    const auto base = e.publish("B");
    const auto needed = e.publish("C");
    e.publish_linked("D", [&](CheckpointDescriptor& d) {
        d.parent_checkpoint = parent;
        d.base_checkpoint = base;
        d.references = {needed};
    });
    CHECK_EQ(e.store.gc_eligible_checkpoints().size(), 0u);
}

void policy_change_is_a_new_generation() {
    Env e("policy_generation");
    RetentionPolicy p;
    p.id = RetentionPolicyId(1);
    p.family_id = e.family;
    p.latest_n = 2;
    CHECK_EQ(e.store.set_retention_policy(p).generation.value(), 1u);
    CHECK_EQ(e.store.set_retention_policy(p).generation.value(), 2u);
    p.family_id = CheckpointFamilyId(77);
    CHECK(code_of([&] { e.store.set_retention_policy(p); }) == ErrorCode::kNotFound);
}

// ------------------------------------------------------------------ sweeping
void sweep_without_plan_reclaims() {
    Env e("unplanned");
    e.keep_latest(1);
    e.publish("A");
    e.publish("B");
    CHECK_EQ(e.store.gc_run().reclaimed_blobs.size(), 1u);
    CHECK(!fs::exists(e.file('A')));
    CHECK(fs::exists(e.file('B')));
}

void failed_removal_is_retried() {
    Env e("retry");
    e.keep_latest(1);
    e.publish("A");
    e.publish("B");
    e.disk->refuse_remove = true;
    (void)e.store.gc_plan();
    CHECK_EQ(e.store.gc_run().reclaimed_blobs.size(), 0u);
    CHECK_EQ(e.store.accounting().blob_count, 2u);
    e.disk->refuse_remove = false;
    (void)e.store.gc_plan();
    CHECK_EQ(e.store.gc_run().reclaimed_blobs.size(), 1u);
    CHECK(!fs::exists(e.file('A')));
}

void shared_blob_is_removed_once() {
    Env e("removed_once");
    const auto a = e.publish("ABC");
    const auto b = e.publish("ABC");
    e.store.retire(a);
    e.store.retire(b);
    (void)e.store.gc_plan();
    const auto r = e.store.gc_run();
    CHECK_EQ(r.reclaimed_blobs.size(), 3u);
    CHECK_EQ(r.dereferenced_blobs, 3u);
    CHECK(r.notes.empty());
}

// ------------------------------------------------------- restore and verify
void swept_checkpoint_has_no_plan() {
    Env e("no_plan");
    const auto id = e.publish("A");
    e.store.retire(id);
    (void)e.store.gc_plan();
    (void)e.store.gc_run();
    CHECK(e.store.lifecycle(id) == CheckpointLifecycle::kDeleted);
    CHECK(code_of([&] { (void)e.store.plan_restore(id); }) == ErrorCode::kNotFound);
    CHECK(code_of([&] { (void)e.store.verify_checkpoint(id); }) == ErrorCode::kNotFound);
}

void plan_ends_with_its_target() {
    Env e("plan");
    const auto parent = e.publish("A");
    const auto id = e.publish_linked("B", [&](CheckpointDescriptor& d) { d.lineage = {parent}; });
    const auto plan = e.store.plan_restore(id);
    CHECK_EQ(plan.ordered_ancestry.size(), 2u);
    CHECK(e.store.list_checkpoints() == (std::vector<CheckpointId>{parent, id}));
    CHECK(!plan.ordered_ancestry.empty() && plan.ordered_ancestry.back() == id);
}

void outage_is_not_corruption() {
    Env e("outage");
    const auto id = e.publish("AB");
    e.disk->down = true;
    CHECK(code_of([&] { (void)e.store.restore(RestoreId(1), id); }) == ErrorCode::kBackendUnavailable);
    CHECK(e.store.get_replicas(id).at(0).integrity != IntegrityState::kCorrupt);
    CHECK(e.store.verify_checkpoint(id) == IntegrityState::kUnknown);
    e.disk->down = false;
    CHECK(e.store.restore(RestoreId(2), id).bytes == chunks("AB"));
}

void restore_reports_its_steps() {
    Env e("steps");
    const auto id = e.publish("ABA");
    const auto r = e.store.restore(RestoreId(1), id);
    CHECK_EQ(r.steps.size(), 3u);
    CHECK(!r.steps.empty() && r.steps[0].checkpoint_id == id);
    CHECK(!r.steps.empty() && r.steps[0].integrity == IntegrityState::kVerified);
    CHECK(!r.evidence.fallback_source.has_value());
}

void missing_chunk_is_missing() {
    Env e("missing");
    const auto id = e.publish("AB");
    fs::remove(e.file('B'));
    CHECK(e.store.verify_checkpoint(id) == IntegrityState::kMissing);
    CHECK(code_of([&] { (void)e.store.restore(RestoreId(1), id); }) == ErrorCode::kMissing);
}

void replica_state_follows_verification() {
    Env e("replica_state");
    const auto id = e.publish("A");
    const Bytes good = slurp(e.file('A'));
    spit(e.file('A'), chunks("Z"));
    CHECK(e.store.verify_checkpoint(id) == IntegrityState::kCorrupt);
    CHECK(e.store.get_replicas(id).at(0).integrity == IntegrityState::kCorrupt);
    spit(e.file('A'), good);
    CHECK(e.store.verify_checkpoint(id) == IntegrityState::kVerified);
    CHECK(e.store.get_replicas(id).at(0).integrity == IntegrityState::kVerified);
}

void reset_requires_revalidation() {
    Env e("reset");
    const auto id = e.publish("A");
    e.store.reset_authority();
    CHECK(e.store.get_replicas(id).at(0).integrity != IntegrityState::kVerified);
    CHECK(e.store.verify_checkpoint(id) == IntegrityState::kVerified);
    CHECK(e.store.get_replicas(id).at(0).integrity == IntegrityState::kVerified);
}

// ------------------------------------------------------------------ recovery
void families_continue_after_load() {
    Env e("families");
    e.publish("A");
    const auto empty = e.store.create_family(OwnerId(2));
    e.store.save_state();
    CheckpointStore next(e.options);
    next.register_backend(StorageBackendId(1), e.disk);
    next.load_state();
    const auto fresh = next.create_family(OwnerId(3));
    CHECK(fresh != e.family);
    CHECK(fresh != empty);
    CHECK_EQ(next.make_full_descriptor(e.family, OwnerId(1), 1).generation.value(), 2u);
    CHECK_EQ(next.make_full_descriptor(empty, OwnerId(1), 1).generation.value(), 1u);
}

void refused_state_changes_nothing() {
    Env e("refused");
    const auto id = e.publish("AB");
    e.store.save_state();
    Bytes body = body_of(e.options.state_path);
    body.resize(body.size() - 1);
    write_body(e.options.state_path, body);
    CHECK(code_of([&] { e.store.load_state(); }) != ErrorCode::kNone);
    CHECK(e.store.exists(id));
    CHECK_EQ(e.references('A'), 1u);
    CHECK_EQ(e.store.accounting().blob_count, 2u);
}

void state_loads_into_a_store_in_use() {
    Env e("reload");
    const auto id = e.publish("AAB");
    e.store.save_state();
    CHECK(code_of([&] { e.store.load_state(); }) == ErrorCode::kNone);
    CHECK_EQ(e.references('A'), 2u);
    CHECK(e.store.restore(RestoreId(1), id).bytes == chunks("AAB"));
}

void undefined_enumeration_is_refused() {
    Env e("enumeration");
    e.publish("A");
    e.store.save_state();
    Bytes body = body_of(e.options.state_path);
    const std::size_t kind = first_record(1) + 24;
    CHECK(body[kind] == static_cast<Byte>(CheckpointKind::kFull));
    body[kind] = Byte{0xEE};
    write_body(e.options.state_path, body);
    CheckpointStore next(e.options);
    CHECK(code_of([&] { next.load_state(); }) == ErrorCode::kMalformed);
}

void generation_regression_is_refused() {
    Env e("regression");
    e.publish("A");
    e.publish("B");
    e.store.save_state();
    Bytes body = body_of(e.options.state_path);
    std::swap_ranges(body.begin() + kFamilyIds, body.begin() + kFamilyIds + 8, body.begin() + kFamilyIds + 8);
    write_body(e.options.state_path, body);
    CheckpointStore next(e.options);
    CHECK(code_of([&] { next.load_state(); }) == ErrorCode::kMalformed);
}

void sweep_after_load_reclaims() {
    Env e("load_sweep");
    e.keep_latest(1);
    e.publish("A");
    e.publish("B");
    (void)e.store.gc_plan();
    e.store.save_state();
    CheckpointStore next(e.options);
    next.register_backend(StorageBackendId(1), e.disk);
    next.load_state();
    CHECK_EQ(next.gc_run().reclaimed_blobs.size(), 1u);
    CHECK(!fs::exists(e.file('A')));
}

void failed_save_leaves_no_file() {
    Env e("failed_save");
    e.publish("A");
    fs::create_directories(e.options.state_path / "occupied");
    CHECK(code_of([&] { e.store.save_state(); }) == ErrorCode::kIo);
    CHECK_EQ(files_in(e.options.state_path.parent_path()), 0u);
}

void concurrent_saves_stay_loadable() {
    Env e("saves");
    const auto id = e.publish("AB");
    CheckpointStore other(e.options);
    other.register_backend(StorageBackendId(1), e.disk);
    e.store.save_state();
    other.load_state();
    std::atomic<int> failures{0};
    const auto work = [&](CheckpointStore& s) {
        for (int i = 0; i < 40; ++i) {
            try {
                s.save_state();
            } catch (const std::exception&) {
                ++failures;
            }
        }
    };
    std::thread a([&] { work(e.store); });
    std::thread b([&] { work(other); });
    a.join();
    b.join();
    CHECK_EQ(failures.load(), 0);
    CheckpointStore next(e.options);
    CHECK(code_of([&] { next.load_state(); }) == ErrorCode::kNone);
    CHECK(next.exists(id));
}

// ------------------------------------------------------------- local backend
void keys_stay_inside_the_root() {
    Dir d("keys");
    LocalBackend b(d.path / "root");
    const Bytes data = chunks("A");
    for (const char* key : {"a\\..\\..\\outside", "blobs/nul.txt", "blobs/COM1.bin", "blobs/a?b", "blobs/a\nb"}) {
        CHECK_MSG(code_of([&] {
                      b.put_temp(BackendKey{key}, ByteView(data.data(), data.size()));
                      b.commit(BackendKey{key});
                  }) == ErrorCode::kInvalidArgument,
                  key);
    }
    CHECK(!fs::exists(d.path / "outside"));
}

void staged_object_reaches_its_final_key() {
    Dir d("two_phase");
    LocalBackend b(d.path / "root");
    const Bytes one = chunks("A");
    const Bytes two = chunks("B");
    b.put_temp(BackendKey{"blobs/final"}, ByteView(one.data(), one.size()));
    b.commit(BackendKey{"blobs/final"});
    b.put_temp(BackendKey{"blobs/staged"}, ByteView(two.data(), two.size()));
    b.commit(BackendKey{"blobs/staged"}, BackendKey{"blobs/final"});
    CHECK(b.read(BackendKey{"blobs/final"}) == two);
    CHECK(!b.exists(BackendKey{"blobs/staged"}));
    // Nothing staged: the object that is there stays.
    CHECK(code_of([&] { b.commit(BackendKey{"blobs/none"}, BackendKey{"blobs/final"}); }) == ErrorCode::kTransaction);
    CHECK(b.read(BackendKey{"blobs/final"}) == two);
}

void replaced_staging_is_removed() {
    Dir d("staging");
    LocalBackend b(d.path / "root");
    const Bytes data = chunks("A");
    b.put_temp(BackendKey{"blobs/x"}, ByteView(data.data(), data.size()));
    b.put_temp(BackendKey{"blobs/x"}, ByteView(data.data(), data.size()));
    b.commit(BackendKey{"blobs/x"});
    CHECK_EQ(files_in(d.path / "root" / "temp"), 0u);
}

void commit_waits_for_a_reader() {
    Dir d("reader");
    LocalBackend b(d.path / "root");
    const Bytes one = chunks("A");
    const Bytes two = chunks("B");
    b.put_temp(BackendKey{"blobs/x"}, ByteView(one.data(), one.size()));
    b.commit(BackendKey{"blobs/x"});
    std::ifstream reader(d.path / "root" / "blobs" / "x", std::ios::binary);
    CHECK(reader.good());
    std::thread closes([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        reader.close();
    });
    b.put_temp(BackendKey{"blobs/x"}, ByteView(two.data(), two.size()));
    const auto result = code_of([&] { b.commit(BackendKey{"blobs/x"}); });
    closes.join();
    CHECK(result == ErrorCode::kNone);
    CHECK(b.exists(BackendKey{"blobs/x"}) && b.read(BackendKey{"blobs/x"}) == two);
}

void root_must_be_a_directory() {
    Dir d("root_file");
    spit(d.path / "root", chunks("A"));
    CHECK(code_of([&] { LocalBackend b(d.path / "root"); }) == ErrorCode::kIo);
}

void oversize_frame_is_not_built() {
    const Bytes payload(protocol::kMaxPayloadBytes + std::size_t{1});
    CHECK(code_of([&] {
              (void)protocol::encode_frame(protocol::MessageKind::kAck, ByteView(payload.data(), payload.size()));
          }) == ErrorCode::kOverflow);
}

// --------------------------------------------------------- synthetic backend
#ifdef CHECKPOINTSTORE_SYNTHETIC_BACKENDS
SyntheticBackend object_tier(std::size_t capacity) {
    return SyntheticBackend(StorageTierClass::kObjectStorageClass, StorageTierId(2), StorageBackendId(2), "object",
                            StorageNodeId(2), VolumeId(2), capacity);
}

void synthetic_capacity_is_enforced() {
    auto b = object_tier(kChunk + 100);
    const Bytes data = chunks("A");
    b.put_temp(BackendKey{"blobs/a"}, ByteView(data.data(), data.size()));
    b.commit(BackendKey{"blobs/a"});
    CHECK_EQ(b.query_capacity().free_bytes, 100u);
    CHECK(code_of([&] {
              b.put_temp(BackendKey{"blobs/b"}, ByteView(data.data(), data.size()));
              b.commit(BackendKey{"blobs/b"});
          }) == ErrorCode::kCapacityExceeded);
    CHECK(!b.exists(BackendKey{"blobs/b"}));
    b.set_capacity(10);
    CHECK_EQ(b.query_capacity().free_bytes, 0u);
}

void synthetic_two_phase_commit() {
    auto b = object_tier(1 << 20);
    const Bytes data = chunks("A");
    b.put_temp(BackendKey{"blobs/staged"}, ByteView(data.data(), data.size()));
    CHECK(code_of([&] { b.commit(BackendKey{"blobs/staged"}, BackendKey{"blobs/final"}); }) == ErrorCode::kNone);
    CHECK(b.exists(BackendKey{"blobs/final"}) && b.read(BackendKey{"blobs/final"}) == data);
}

void synthetic_damage_shows_in_reads() {
    auto b = object_tier(1 << 20);
    CHECK(!b.capabilities().persistent());
    const Bytes data = chunks("A");
    b.put_temp(BackendKey{"blobs/a"}, ByteView(data.data(), data.size()));
    b.commit(BackendKey{"blobs/a"});
    b.set_corrupt(BackendKey{"blobs/a"});
    CHECK(b.read(BackendKey{"blobs/a"}) != data);
}
#endif

// --------------------------------------------------------------- coordinator
#ifdef _WIN32
struct Service {
    using MK = protocol::MessageKind;
    Coordinator c;
    explicit Service(const fs::path& root) : c(root, kChunk) {}
    Bytes call(MK kind, const Bytes& payload) { return c.dispatch(kind, ByteView(payload.data(), payload.size())); }
    void join(std::uint64_t boot) { call(MK::kRegisterBackend, proto_ops::encode_register(boot, "w")); }
    std::uint64_t family() { return first(call(MK::kCreateFamily, proto_ops::encode_u64(1))); }
    std::uint64_t publish(std::uint64_t boot, std::uint64_t fam, char fill) {
        return first(call(MK::kPublish, proto_ops::encode_publish({boot, c.epoch(), 1}, fam, fill, kChunk)));
    }
    Bytes numbers(const std::vector<std::uint64_t>& values) {
        BinWriter w;
        for (const auto v : values) {
            w.u64(v);
        }
        return w.data();
    }
    static std::uint64_t first(const Bytes& reply) { return BinReader(ByteView(reply.data(), reply.size())).u64(); }
};

void restart_continues_the_epoch() {
    Dir d("epoch");
    std::uint64_t before = 0;
    {
        Service s(d.path);
        s.join(10);
        s.call(Service::MK::kAdvanceEpoch, Bytes{});
        s.call(Service::MK::kSave, Bytes{});
        before = s.c.epoch();
    }
    std::uint64_t restarted = 0;
    {
        Service s(d.path);
        restarted = s.c.epoch();
    }
    CHECK(restarted > before);
    Service again(d.path);
    CHECK(again.c.epoch() > restarted);
}

void revoked_boot_cannot_restore() {
    Dir d("revoked");
    Service s(d.path);
    s.join(10);
    const auto id = s.publish(10, s.family(), 'A');
    s.call(Service::MK::kAdvanceEpoch, Bytes{});
    // The revoked boot learns the new epoch, but it does not get in with it.
    s.join(10);
    CHECK(code_of([&] { s.call(Service::MK::kRestore, proto_ops::encode_restore({10, s.c.epoch(), 1}, id)); }) ==
          ErrorCode::kStaleAuthority);
    s.join(11);
    CHECK(code_of([&] { s.call(Service::MK::kRestore, proto_ops::encode_restore({11, s.c.epoch(), 1}, id)); }) ==
          ErrorCode::kNone);
}

void retention_needs_authority() {
    Dir d("retain_authority");
    Service s(d.path);
    s.join(10);
    const auto fam = s.family();
    CHECK(code_of([&] { s.call(Service::MK::kRetain, s.numbers({9, s.c.epoch(), 1, fam, 1})); }) ==
          ErrorCode::kStaleAuthority);
    CHECK(code_of([&] { s.call(Service::MK::kRetain, s.numbers({fam, 1})); }) != ErrorCode::kNone);
}

void each_family_keeps_its_policy() {
    Dir d("retain_family");
    Service s(d.path);
    s.join(10);
    const auto one = s.family();
    const auto two = s.family();
    const auto oldest = s.publish(10, one, 'A');
    s.publish(10, one, 'B');
    s.publish(10, one, 'C');
    const auto swept = s.publish(10, two, 'D');
    s.publish(10, two, 'E');
    s.call(Service::MK::kRetain, s.numbers({10, s.c.epoch(), 1, one, 3}));
    s.call(Service::MK::kRetain, s.numbers({10, s.c.epoch(), 1, two, 1}));
    s.call(Service::MK::kGcRun, proto_ops::encode_restore({10, s.c.epoch(), 1}, 0));
    const auto restores = [&](std::uint64_t id) {
        return code_of([&] { s.call(Service::MK::kRestore, proto_ops::encode_restore({10, s.c.epoch(), 1}, id)); });
    };
    CHECK(restores(oldest) == ErrorCode::kNone);
    CHECK(restores(swept) == ErrorCode::kNotFound);
}

void publish_size_is_bounded() {
    Dir d("publish_size");
    Service s(d.path);
    s.join(10);
    const auto fam = s.family();
    CHECK(code_of([&] {
              s.call(Service::MK::kPublish, proto_ops::encode_publish({10, s.c.epoch(), 1}, fam, 'A', 1ull << 60));
          }) == ErrorCode::kInvalidArgument);
}
#endif

struct Case {
    const char* name;
    void (*run)();
};

#define CASE(name) Case{#name, name}
const Case kCases[] = {
    CASE(rewritten_blob_counts_reference),
    CASE(failed_publish_releases_references),
    CASE(failed_publish_leaves_nothing),
    CASE(descriptor_size_must_match),
    CASE(replica_describes_its_backend),
    CASE(manifest_digest_covers_ancestry),
    CASE(references_are_counted),
    CASE(swept_checkpoints_are_not_counted),
    CASE(default_latest_n_applies),
    CASE(strictest_policy_applies),
    CASE(pinned_policy_protects),
    CASE(ttl_policy_protects),
    CASE(long_ttl_does_not_overflow),
    CASE(latest_n_counts_live_checkpoints),
    CASE(parent_and_references_are_protected),
    CASE(policy_change_is_a_new_generation),
    CASE(sweep_without_plan_reclaims),
    CASE(failed_removal_is_retried),
    CASE(shared_blob_is_removed_once),
    CASE(swept_checkpoint_has_no_plan),
    CASE(plan_ends_with_its_target),
    CASE(outage_is_not_corruption),
    CASE(restore_reports_its_steps),
    CASE(missing_chunk_is_missing),
    CASE(replica_state_follows_verification),
    CASE(reset_requires_revalidation),
    CASE(families_continue_after_load),
    CASE(refused_state_changes_nothing),
    CASE(state_loads_into_a_store_in_use),
    CASE(undefined_enumeration_is_refused),
    CASE(generation_regression_is_refused),
    CASE(sweep_after_load_reclaims),
    CASE(failed_save_leaves_no_file),
    CASE(concurrent_saves_stay_loadable),
    CASE(keys_stay_inside_the_root),
    CASE(staged_object_reaches_its_final_key),
    CASE(replaced_staging_is_removed),
    CASE(commit_waits_for_a_reader),
    CASE(root_must_be_a_directory),
    CASE(oversize_frame_is_not_built),
#ifdef CHECKPOINTSTORE_SYNTHETIC_BACKENDS
    CASE(synthetic_capacity_is_enforced),
    CASE(synthetic_two_phase_commit),
    CASE(synthetic_damage_shows_in_reads),
#endif
#ifdef _WIN32
    CASE(restart_continues_the_epoch),
    CASE(revoked_boot_cannot_restore),
    CASE(retention_needs_authority),
    CASE(each_family_keeps_its_policy),
    CASE(publish_size_is_bounded),
#endif
};

}  // namespace

int main(int argc, char** argv) {
    const std::string only = argc == 3 && std::string(argv[1]) == "--only" ? argv[2] : "";
    std::size_t ran = 0;
    for (const auto& c : kCases) {
        if (!only.empty() && only != c.name) {
            continue;
        }
        ++ran;
        const int before = cpstest::failures();
        try {
            c.run();
        } catch (const std::exception& e) {
            cpstest::check(false, e.what(), c.name, 0);
        }
        if (cpstest::failures() != before) {
            std::cout << "case failed: " << c.name << "\n";
        }
    }
    CHECK(ran > 0);
    std::cout << ran << " cases\n";
    return cpstest::finish("test_contract");
}
