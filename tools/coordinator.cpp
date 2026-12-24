#include <checkpointstore/store.hpp>
#include <checkpointstore/storage/local_backend.hpp>
#include <checkpointstore/crypto/hash.hpp>
#include <checkpointstore/base/error.hpp>
#include <checkpointstore/protocol/protocol.hpp>

#include "proto_ops.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace checkpointstore;

namespace {

class Coordinator {
public:
    Coordinator(std::filesystem::path data_root, std::uint64_t chunk_size)
        : data_root_(std::move(data_root)) {
        std::filesystem::create_directories(data_root_ / "store");
        // Persist authority bootstrap: a coordinator epoch and current boot.
        StoreOptions o;
        const auto state_path = data_root_ / "metadata" / "checkpoint-store.state";
        o.state_path = state_path;
        o.boot_id = WorkerBootId(coordinator_boot_);
        o.chunk_size = chunk_size;
        store_ = std::make_unique<CheckpointStore>(std::move(o));
        store_->register_backend(StorageBackendId(1),
                                 std::make_shared<LocalBackend>(data_root_ / "store", StorageBackendId(1)));
        if (std::filesystem::exists(state_path)) {
            // A new incarnation: whatever the previous one handed out is stale,
            // also after the next restart.
            store_->load_state();
            store_->reset_authority();
            epoch_ = store_->coordinator_epoch().next().value();
            store_->set_coordinator_epoch(CoordinatorEpoch(epoch_));
            store_->save_state();
        }
    }

    std::uint64_t epoch() const { return epoch_; }
    std::uint64_t boot() const { return active_boot_; }

    // Publish/retire/gc require the ACTIVE authority boot and the current epoch.
    bool publish_authority_ok(const proto_ops::AuthorityEnvelope& a) {
        if (a.boot != active_boot_ || a.epoch != epoch_) {
            ++stale_rejections_;
            return false;
        }
        return true;
    }
    // Restore requires a REGISTERED worker with the current epoch (generation
    // fencing): a stale epoch can never publish a fresh restored result.
    bool restore_authority_ok(const proto_ops::AuthorityEnvelope& a) {
        if (a.epoch != epoch_) { ++stale_rejections_; return false; }
        if (roster_.count(a.boot) == 0 || revoked_.count(a.boot) != 0) { ++stale_rejections_; return false; }
        return true;
    }

    void advance_epoch() {
        epoch_ += 1;
        // Revoke the current incarnation's authority: it does not regain it by
        // registering again.
        if (active_boot_ != 0) revoked_.insert(active_boot_);
        active_boot_ = 0;
        roster_.clear();  // every worker has to learn the new epoch by registering.
        store_->set_coordinator_epoch(CoordinatorEpoch(epoch_));
        store_->save_state();
        std::cout << "EVIDENCE: epoch advanced to " << epoch_ << "; prior authority revoked\n";
        ++stale_rejections_;
    }

    Bytes dispatch(protocol::MessageKind kind, ByteView payload) {
        using namespace protocol;
        switch (kind) {
                case MessageKind::kRegisterBackend: {
                    auto [boot, root] = proto_ops::decode_register(payload);
                    registered_.push_back(boot);
                    if (revoked_.count(boot) == 0) roster_.insert(boot);
                    if (active_boot_ == 0 && revoked_.count(boot) == 0) {
                        active_boot_ = boot;
                        store_->set_authority_boot(WorkerBootId(boot));
                        store_->reset_authority();   // clear prior live authority
                    }
                    std::cout << "EVIDENCE: registered worker boot=" << boot << " root=" << root
                              << " active=" << active_boot_ << " epoch=" << epoch_ << "\n";
                    return proto_ops::encode_u64(epoch_);
                }
                case MessageKind::kCreateFamily: {
                    auto owner = BinReader(payload).u64();
                    auto fam = store_->create_family(OwnerId(owner));
                    std::cout << "EVIDENCE: created family=" << fam.value() << "\n";
                    return proto_ops::encode_family_reply(fam.value());
                }
                case MessageKind::kPublish: {
                    auto req = proto_ops::decode_publish(payload);
                    if (!publish_authority_ok(req.auth)) {
                        std::cout << "EVIDENCE: STALE publish rejected boot=" << req.auth.boot
                                  << " epoch=" << req.auth.epoch << " gen=" << req.auth.generation << "\n";
                        throw_error(ErrorCode::kStaleAuthority, "stale publish authority");
                    }
                    if (req.size > kMaxPublishBytes) {
                        throw_error(ErrorCode::kInvalidArgument, "requested checkpoint is too large");
                    }
                    Bytes data(static_cast<std::size_t>(req.size));
                    for (auto& b : data) b = Byte(req.fill);
                    auto fam = CheckpointFamilyId(req.family);
                    auto d = store_->make_full_descriptor(fam, OwnerId(1), data.size());
                    auto pub = store_->publish(d, ByteView(data.data(), data.size()));
                    std::cout << "EVIDENCE: committed checkpoint=" << pub.descriptor.id.value()
                              << " gen=" << d.generation.value() << " chunks=" << pub.manifest.chunks.size()
                              << " hits=" << pub.dedup_hits << " misses=" << pub.dedup_misses << "\n";
                    return proto_ops::encode_publish_reply(pub.descriptor.id.value(),
                                                           pub.manifest.chunks.size(), pub.dedup_hits,
                                                           pub.dedup_misses);
                }
                case MessageKind::kVerify: {
                    auto id = CheckpointId(proto_ops::decode_verify_id(payload));
                    auto iv = store_->verify_checkpoint(id);
                    std::cout << "EVIDENCE: verify checkpoint=" << id.value()
                              << " -> " << to_string(iv) << "\n";
                    return proto_ops::encode_u64(static_cast<std::uint64_t>(iv));
                }
                case MessageKind::kRestore: {
                    auto [auth, rid] = proto_ops::decode_restore(payload);
                    if (!restore_authority_ok(auth)) {
                        std::cout << "EVIDENCE: STALE restore rejected boot=" << auth.boot << " epoch=" << auth.epoch << "\n";
                        throw_error(ErrorCode::kStaleAuthority, "stale restore authority");
                    }
                    auto rc = store_->restore(RestoreId(1), CheckpointId(rid));
                    std::cout << "EVIDENCE: restored checkpoint=" << rid
                              << " bytes=" << rc.bytes.size() << " integrity=" << to_string(rc.integrity) << "\n";
                    return proto_ops::encode_restore_reply(static_cast<std::uint64_t>(rc.integrity),
                                                           rc.bytes.size());
                }
                case MessageKind::kRetire: {
                    auto [auth, rid] = proto_ops::decode_restore(payload);
                    if (!publish_authority_ok(auth)) {
                        std::cout << "EVIDENCE: STALE retire rejected boot=" << auth.boot << " epoch=" << auth.epoch << "\n";
                        throw_error(ErrorCode::kStaleAuthority, "stale retire authority");
                    }
                    store_->retire(CheckpointId(rid));
                    std::cout << "EVIDENCE: retired checkpoint=" << rid << "\n";
                    return proto_ops::encode_u64(rid);
                }
                case MessageKind::kGcRun: {
                    auto [auth, z] = proto_ops::decode_restore(payload);
                    (void)z;
                    if (!publish_authority_ok(auth)) {
                        std::cout << "EVIDENCE: STALE gc rejected boot=" << auth.boot << " epoch=" << auth.epoch << "\n";
                        throw_error(ErrorCode::kStaleAuthority, "stale gc authority");
                    }
                    auto plan = store_->gc_plan();
                    auto res = store_->gc_run();
                    std::cout << "EVIDENCE: gc reclaimed=" << res.reclaimed_blobs.size()
                              << " bytes=" << res.reclaimed_bytes << "\n";
                    return proto_ops::encode_u64(res.reclaimed_blobs.size());
                }
                case MessageKind::kRetain: {
                    const auto [auth, fam, latest] = proto_ops::decode_retain(payload);
                    if (!publish_authority_ok(auth)) {
                        std::cout << "EVIDENCE: STALE retain rejected boot=" << auth.boot << " epoch=" << auth.epoch << "\n";
                        throw_error(ErrorCode::kStaleAuthority, "stale retain authority");
                    }
                    RetentionPolicy pol;
                    pol.id = RetentionPolicyId(fam);  // one policy for each family.
                    pol.family_id = CheckpointFamilyId(fam);
                    pol.retention_class = RetentionClass::kKeepLatestN;
                    pol.latest_n = latest;
                    store_->set_retention_policy(pol);
                    std::cout << "EVIDENCE: retention latest_n=" << latest << " for family=" << fam << "\n";
                    return proto_ops::encode_u64(latest);
                }
                case MessageKind::kSave: {
                    store_->save_state();
                    std::cout << "EVIDENCE: state saved\n";
                    return proto_ops::encode_u64(1);
                }
                case MessageKind::kAdvanceEpoch: {
                    advance_epoch();
                    std::cout << "EVIDENCE: epoch advanced to " << epoch_ << "; prior authority stale\n";
                    return proto_ops::encode_u64(epoch_);
                }
                default: {
                    throw_error(ErrorCode::kNotSupported, "unsupported request");
                }
            }
    }

    std::uint64_t stale_rejections() const { return stale_rejections_; }

private:
    std::filesystem::path data_root_;
    std::unique_ptr<CheckpointStore> store_;
    std::uint64_t active_boot_ = 0;
    static constexpr std::uint64_t coordinator_boot_ = 0xEEEE;
    static constexpr std::uint64_t kMaxPublishBytes = 1ull << 30;
    std::uint64_t epoch_ = 1;
    std::uint64_t stale_rejections_ = 0;
    std::vector<std::uint64_t> registered_;
    std::set<std::uint64_t> roster_;
    std::set<std::uint64_t> revoked_;
};

bool read_exact(SOCKET s, std::uint8_t* buf, int len) {
    int got = 0;
    while (got < len) {
        int r = recv(s, reinterpret_cast<char*>(buf + got), len - got, 0);
        if (r <= 0) return false;
        got += r;
    }
    return true;
}
bool send_all(SOCKET s, const std::uint8_t* buf, int len) {
    int sent = 0;
    while (sent < len) {
        int r = send(s, reinterpret_cast<const char*>(buf + sent), len - sent, 0);
        if (r <= 0) return false;
        sent += r;
    }
    return true;
}

}  // namespace

namespace {

// One request, one answer: whatever is wrong with a request is told to its
// sender and leaves the coordinator running.
Bytes answer(Coordinator& coord, ByteView full) {
    ErrorCode code = ErrorCode::kInternal;
    std::string why;
    try {
        const auto frame = protocol::decode_frame(full);
        const auto reply = coord.dispatch(frame.kind, ByteView(frame.payload.data(), frame.payload.size()));
        return protocol::encode_frame(protocol::MessageKind::kAck, ByteView(reply.data(), reply.size()));
    } catch (const CheckpointStoreError& e) {
        code = e.code();
        why = e.what();
    } catch (const std::exception& e) {
        why = e.what();
    }
    std::cout << "EVIDENCE: request error code=" << to_string(code) << " msg=" << why << "\n";
    const auto nack = proto_ops::encode_nack(code, why);
    return protocol::encode_frame(protocol::MessageKind::kNack, ByteView(nack.data(), nack.size()));
}

int serve(std::uint16_t port, const std::filesystem::path& root, std::uint64_t chunk) {
    std::filesystem::create_directories(root);
    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws) != 0) { std::cerr << "WSAStartup failed\n"; return 1; }
    SOCKET listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd == INVALID_SOCKET) { std::cerr << "socket failed\n"; return 1; }
    const int on = 1;  // no other process may take the port over.
    setsockopt(listen_fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&on), sizeof(on));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int addr_len = sizeof(addr);
    if (bind(listen_fd, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR || listen(listen_fd, 8) == SOCKET_ERROR ||
        getsockname(listen_fd, (sockaddr*)&addr, &addr_len) == SOCKET_ERROR) {
        std::cerr << "bind failed " << WSAGetLastError() << "\n"; return 1;
    }
    std::cout << "EVIDENCE: coordinator listening on 127.0.0.1:" << ntohs(addr.sin_port) << " root=" << root.string() << "\n";

    Coordinator coord(root, chunk);
    std::cout << "READY\n" << std::flush;
    for (;;) {
        SOCKET conn = accept(listen_fd, nullptr, nullptr);
        if (conn == INVALID_SOCKET) break;
        // Serve this connection until it closes.
        for (;;) {
            // Required total: magic(4) version(2) kind(1) length(4) + payload + crc(4).
            std::vector<std::uint8_t> buf(11);
            if (!read_exact(conn, buf.data(), 11)) break;
            const std::uint32_t len = (std::uint32_t)buf[7] | ((std::uint32_t)buf[8] << 8) |
                                      ((std::uint32_t)buf[9] << 16) | ((std::uint32_t)buf[10] << 24);
            if (len > protocol::kMaxPayloadBytes) break;
            buf.resize(11 + std::size_t{len} + 4);
            if (!read_exact(conn, buf.data() + 11, (int)(len + 4))) break;
            const Bytes out = answer(coord, ByteView(reinterpret_cast<const Byte*>(buf.data()), buf.size()));
            if (!send_all(conn, reinterpret_cast<const std::uint8_t*>(out.data()), (int)out.size())) break;
        }
        closesocket(conn);
        std::cout << "EVIDENCE: worker connection closed\n" << std::flush;
    }
    closesocket(listen_fd);
    WSACleanup();
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::uint64_t port = 33123;
    std::filesystem::path root = std::filesystem::temp_directory_path() / "cps_coordinator";
    std::uint64_t chunk = 64 * 1024;
    try {
        for (int i = 1; i < argc; ++i) {
            const std::string a = argv[i];
            if (i + 1 >= argc) throw_error(ErrorCode::kInvalidArgument, "missing value for " + a);
            const std::string v = argv[++i];
            if (a == "--port") port = proto_ops::parse_number(v);
            else if (a == "--root") root = v;
            else if (a == "--chunk-size") chunk = proto_ops::parse_number(v);
            else throw_error(ErrorCode::kInvalidArgument, "unknown option " + a);
        }
        if (port > 65535) throw_error(ErrorCode::kInvalidArgument, "port out of range");
        return serve(static_cast<std::uint16_t>(port), root, chunk);
    } catch (const std::exception& e) {
        std::cerr << "coordinator: " << e.what() << "\n";
        return 1;
    }
}
