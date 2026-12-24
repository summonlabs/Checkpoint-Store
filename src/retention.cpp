#include <checkpointstore/store.hpp>

#include "impl.hpp"

#include <checkpointstore/base/error.hpp>

#include <algorithm>
#include <chrono>
#include <map>
#include <set>
#include <vector>

namespace checkpointstore {

namespace {

// What all policies of one family ask for together: the strictest of each kind.
struct FamilyRetention {
    bool pinned = false;
    std::uint64_t latest_n = 0;
    std::chrono::seconds ttl{0};
};

FamilyRetention family_retention(const CheckpointStore::Impl& impl, CheckpointFamilyId family) {
    FamilyRetention r;
    for (const auto& [pid, p] : impl.retention) {
        (void)pid;
        if (p.family_id != family) {
            continue;
        }
        r.pinned = r.pinned || p.policy_protected || p.retention_class == RetentionClass::kPinned ||
                   p.retention_class == RetentionClass::kRestorePoint;
        r.latest_n = std::max(r.latest_n, p.latest_n);
        r.ttl = std::max(r.ttl, p.ttl);
    }
    if (r.latest_n == 0) {
        r.latest_n = impl.default_latest_n;
    }
    return r;
}

// Compared in seconds: a ttl can be longer than the clock's own unit can count.
bool ttl_unexpired(const CheckpointDescriptor& d, std::chrono::seconds ttl) {
    const auto age = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now() - d.created_at);
    return age < ttl;
}

// Returns true if the checkpoint is protected from GC (i.e. must be retained).
bool is_protected(const CheckpointStore::Impl::CheckpointRecord& rec,
                  const FamilyRetention& policy,
                  const std::map<std::uint64_t, std::vector<CheckpointId>>& family_by_gen,
                  bool has_active_restore) {
    if (rec.lifecycle == CheckpointLifecycle::kDeleted) {
        return false;  // nothing is left to protect.
    }
    // Hard protections apply regardless of lifecycle: these can never be
    // overridden by an explicit retire.
    if (rec.replica_set.durability_state == ReplicaDurabilityState::kUnderReplicated) {
        return true;
    }
    if (has_active_restore) {
        return true;
    }
    if (rec.descriptor.retention == RetentionClass::kPinned ||
        rec.descriptor.retention == RetentionClass::kRestorePoint) {
        return true;
    }
    if (policy.pinned) {
        return true;
    }
    // An explicit retire overrides automatic retention (latest-N, TTL) so the
    // checkpoint becomes a GC candidate. Hard protections above still apply.
    const bool retired = rec.lifecycle == CheckpointLifecycle::kRetired ||
                         rec.lifecycle == CheckpointLifecycle::kGcEligible ||
                         rec.lifecycle == CheckpointLifecycle::kDeleted;
    if (retired) {
        return false;
    }

    // KEEP_LATEST_N is per family, ordered by generation (latest = last).
    if (rec.descriptor.retention == RetentionClass::kKeepLatestN) {
        const auto fam = rec.descriptor.family_id.value();
        auto git = family_by_gen.find(fam);
        if (git == family_by_gen.end()) {
            return true;  // conservative: no family data -> protect
        }
        const auto& ids = git->second;
        const std::uint64_t latest_n = policy.latest_n;
        if (ids.size() <= latest_n) {
            return true;
        }
        // ids is sorted by generation ascending. Protected if it is among the
        // last latest_n entries.
        const std::uint64_t slot = static_cast<std::uint64_t>(
            std::find(ids.begin(), ids.end(), rec.descriptor.id) - ids.begin());
        if (latest_n >= ids.size() - slot) {
            return true;  // within the retained latest-N
        }
    }

    // TTL protects an unexpired checkpoint, whatever else the family keeps.
    if (policy.ttl.count() > 0) {
        if (ttl_unexpired(rec.descriptor, policy.ttl)) {
            return true;
        }
    } else if (rec.descriptor.retention == RetentionClass::kTtl) {
        return true;  // no TTL configured -> conservative protect
    }
    return false;
}

// Builds per-family checkpoint id lists sorted by generation ascending so that
// latest-N can be evaluated in generation order, not id order.
std::map<std::uint64_t, std::vector<CheckpointId>> build_family_generations(
    const CheckpointStore::Impl& impl) {
    std::map<std::uint64_t, std::vector<CheckpointId>> out;
    for (const auto& [fid, fam] : impl.families) {
        (void)fid;
        auto& ids = out[fam.id.value()];
        // Only live checkpoints count: a retired one does not use up a place.
        for (const auto cid : fam.checkpoint_ids) {
            const auto it = impl.checkpoints.find(cid);
            if (it != impl.checkpoints.end() && it->second.lifecycle != CheckpointLifecycle::kRetired &&
                it->second.lifecycle != CheckpointLifecycle::kGcEligible &&
                it->second.lifecycle != CheckpointLifecycle::kDeleted &&
                it->second.lifecycle != CheckpointLifecycle::kFailed) {
                ids.push_back(cid);
            }
        }
        std::sort(ids.begin(), ids.end(), [&](CheckpointId a, CheckpointId b) {
            auto ga = impl.checkpoints.find(a);
            auto gb = impl.checkpoints.find(b);
            if (ga == impl.checkpoints.end() || gb == impl.checkpoints.end()) {
                return a.value() < b.value();
            }
            return ga->second.descriptor.generation.value() <
                   gb->second.descriptor.generation.value();
        });
    }
    return out;
}

// Everything a checkpoint names as its ancestry or as a dependency.
std::vector<CheckpointId> ancestors_of(const CheckpointStore::Impl::CheckpointRecord& rec) {
    std::vector<CheckpointId> out = rec.manifest.lineage;
    out.insert(out.end(), rec.descriptor.references.begin(), rec.descriptor.references.end());
    if (rec.manifest.parent) {
        out.push_back(*rec.manifest.parent);
    }
    if (rec.manifest.base) {
        out.push_back(*rec.manifest.base);
    }
    return out;
}

std::set<CheckpointId> compute_protected(const CheckpointStore::Impl& impl) {
    const auto family_by_gen = build_family_generations(impl);
    std::map<CheckpointFamilyId, FamilyRetention> policies;
    for (const auto& [fid, fam] : impl.families) {
        (void)fam;
        policies.emplace(fid, family_retention(impl, fid));
    }
    std::set<CheckpointId> protected_set;
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& [cid, rec] : impl.checkpoints) {
            if (protected_set.count(cid)) {
                continue;
            }
            if (is_protected(rec, policies[rec.descriptor.family_id], family_by_gen, false)) {
                protected_set.insert(cid);
                changed = true;
            }
        }
        // Ancestry protection: any checkpoint that is an ancestor of a protected
        // checkpoint (in its manifest lineage) is itself protected.
        for (const auto& [cid, rec] : impl.checkpoints) {
            if (!protected_set.count(cid)) {
                continue;
            }
            for (const auto& anc : ancestors_of(rec)) {
                const auto ait = impl.checkpoints.find(anc);
                if (ait != impl.checkpoints.end() &&
                    ait->second.lifecycle != CheckpointLifecycle::kDeleted &&
                    protected_set.insert(anc).second) {
                    changed = true;
                }
            }
        }
    }
    return protected_set;
}

}  // namespace

namespace detail {
std::set<CheckpointId> compute_protected_set(const CheckpointStore::Impl& impl) {
    return compute_protected(impl);
}
}  // namespace detail

RetentionPolicy CheckpointStore::set_retention_policy(RetentionPolicy policy) {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    if (impl_->families.count(policy.family_id) == 0) {
        throw_error(ErrorCode::kNotFound, "retention policy for an unknown family");
    }
    const auto old = impl_->retention.find(policy.id);
    policy.generation = old == impl_->retention.end() ? PolicyGeneration(1) : old->second.generation.next();
    impl_->retention[policy.id] = policy;
    recount_unlocked();
    return policy;
}

std::vector<CheckpointId> CheckpointStore::gc_eligible_checkpoints() const {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    return gc_eligible_checkpoints_unlocked();
}

std::vector<CheckpointId> CheckpointStore::gc_eligible_checkpoints_unlocked() const {
    const auto protected_set = detail::compute_protected_set(*impl_);
    std::vector<CheckpointId> eligible;
    for (const auto& [cid, rec] : impl_->checkpoints) {
        if (rec.lifecycle != CheckpointLifecycle::kCommitted &&
            rec.lifecycle != CheckpointLifecycle::kRetired) {
            continue;  // only committed or retired checkpoints are GC candidates
        }
        if (protected_set.count(cid)) {
            continue;
        }
        eligible.push_back(cid);
    }
    std::sort(eligible.begin(), eligible.end());
    return eligible;
}

void CheckpointStore::retire(CheckpointId id) {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    auto it = impl_->checkpoints.find(id);
    if (it == impl_->checkpoints.end()) {
        throw_error(ErrorCode::kNotFound, "checkpoint not found");
    }
    if (it->second.lifecycle != CheckpointLifecycle::kCommitted) {
        throw_error(ErrorCode::kTransaction, "only a committed checkpoint can be retired");
    }
    it->second.lifecycle = CheckpointLifecycle::kRetired;
    recount_unlocked();
}

}  // namespace checkpointstore