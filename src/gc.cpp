#include <checkpointstore/store.hpp>

#include "impl.hpp"

#include <checkpointstore/base/error.hpp>
#include <checkpointstore/crypto/hash.hpp>

#include <algorithm>
#include <set>
#include <string>

namespace checkpointstore {

namespace {

// The blobs referenced by any retained checkpoint.
std::set<BlobId> compute_reachable(const CheckpointStore::Impl& impl,
                                   const std::set<CheckpointId>& retained) {
    std::set<BlobId> reachable;
    for (const auto& cid : retained) {
        const auto it = impl.checkpoints.find(cid);
        if (it == impl.checkpoints.end()) {
            continue;
        }
        for (const auto& cd : it->second.chunks) {
            reachable.insert(cd.blob_id);
        }
    }
    return reachable;
}

BackendKey blob_key_of(const BlobDescriptor& b) {
    return BackendKey{"blobs/" + crypto::hex(b.digest).substr(0, 2) + "/" + crypto::hex(b.digest)};
}

}  // namespace

void CheckpointStore::plan_gc_unlocked() {
    // Retained = checkpoints protected from GC. Deleted/swept checkpoints are
    // never treated as retaining blobs, so a blob re-referenced only by a
    // deleted checkpoint is still reclaimable.
    const auto reachable = compute_reachable(*impl_, detail::compute_protected_set(*impl_));

    impl_->gc.epoch = GcEpochId(impl_->next_id_counter++);
    impl_->gc.generation = impl_->gc.generation.next();
    impl_->gc.phase = GcPhase::kMarking;
    impl_->gc.reachable_blobs.assign(reachable.begin(), reachable.end());
    impl_->gc.marked_bytes = 0;
    for (const auto b : reachable) {
        auto bit = impl_->blobs.find(b);
        if (bit != impl_->blobs.end()) {
            impl_->gc.marked_bytes += bit->second.physical_size;
        }
    }
    impl_->gc.reclaimable_blobs.clear();
    for (const auto& [bid, bd] : impl_->blobs) {
        if (!reachable.count(bid)) {
            impl_->gc.reclaimable_blobs.push_back(bid);
        }
    }
    impl_->gc.freshness = Freshness::kCurrent;
}

GcRunResult CheckpointStore::gc_plan() {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    plan_gc_unlocked();
    GcRunResult plan;
    plan.epoch = impl_->gc.epoch;
    plan.generation = impl_->gc.generation;
    plan.marked_bytes = impl_->gc.marked_bytes;
    return plan;
}

GcRunResult CheckpointStore::gc_run() {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    // A sweep always follows a plan of this incarnation; one from before a
    // restart, or one already carried out, does not count.
    if (impl_->gc.phase != GcPhase::kMarking) {
        plan_gc_unlocked();
    }
    const auto eligible = gc_eligible_checkpoints_unlocked();

    GcRunResult result;
    result.epoch = impl_->gc.epoch;
    result.generation = impl_->gc.generation;
    result.marked_bytes = impl_->gc.marked_bytes;
    // Recompute reachable at delete time; retained = protected checkpoints
    // (deleted/swept checkpoints never retain blobs), so a stale snapshot can
    // never delete a blob that was re-referenced after the plan.
    const auto reachable = compute_reachable(*impl_, detail::compute_protected_set(*impl_));

    // Sweep eligible checkpoints: release their chunk references.
    std::set<BlobId> dereferenced;
    for (const auto& cid : eligible) {
        auto it = impl_->checkpoints.find(cid);
        if (it == impl_->checkpoints.end()) {
            continue;
        }
        for (const auto& cd : it->second.chunks) {
            // Release one reference for this swept checkpoint.
            if (!dedup_.release_reference(cd.digest)) {
                // Refcount disagreement: defer (conservative).
                result.notes.push_back("refcount disagreement deferred for " +
                                       crypto::hex(cd.digest));
                continue;
            }
            dereferenced.insert(cd.blob_id);
            const auto bit = impl_->blobs.find(cd.blob_id);
            if (bit != impl_->blobs.end()) {
                bit->second.refcount = dedup_.refcount(cd.digest);
            }
        }
        it->second.lifecycle = CheckpointLifecycle::kDeleted;
    }
    result.dereferenced_blobs = dereferenced.size();

    // Now reclaim orphan blobs that are no longer referenced by anything.
    for (const auto& bid : impl_->gc.reclaimable_blobs) {
        if (reachable.count(bid)) {
            result.notes.push_back("deferred: blob reachable in current snapshot");
            continue;
        }
        auto bit = impl_->blobs.find(bid);
        if (bit == impl_->blobs.end()) {
            continue;
        }
        const BlobDescriptor bd = bit->second;
        if (dedup_.refcount(bd.digest) != 0) {
            result.notes.push_back("deferred: refcount not zero");
            continue;
        }
        // Physically remove it once from every backend that holds a replica.
        const BackendKey key = blob_key_of(bd);
        std::set<StorageBackendId> holders;
        for (const auto rid : bd.replicas) {
            const auto rit = impl_->replicas.find(rid);
            if (rit != impl_->replicas.end()) {
                holders.insert(rit->second.backend_id);
            }
        }
        bool all_removed = true;
        for (const auto holder : holders) {
            const auto bbit = impl_->backends.find(holder);
            if (bbit == impl_->backends.end() ||
                (!bbit->second->remove(key) && (!bbit->second->health() || bbit->second->exists(key)))) {
                all_removed = false;
            }
        }
        if (!all_removed) {
            // Keep the record: the next pass finds the blob again.
            result.notes.push_back("partial removal; retry in next pass");
            continue;
        }
        result.reclaimed_blobs.push_back(bid);
        result.reclaimed_bytes += bd.physical_size;
        ++impl_->counters.reclaimed_blobs;
        impl_->counters.reclaimed_bytes += bd.physical_size;
        (void)dedup_.release_until_orphan(bd.digest);
        impl_->blobs.erase(bid);
    }

    impl_->gc.phase = GcPhase::kComplete;
    impl_->gc.reclaimable_blobs.clear();
    impl_->gc.reachable_blobs.clear();
    impl_->gc.reclaimed_bytes = result.reclaimed_bytes;
    recount_unlocked();
    return result;
}

}  // namespace checkpointstore