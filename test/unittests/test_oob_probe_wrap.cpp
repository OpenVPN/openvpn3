//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2026- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// Tests for ProtoContext::ProbeWrap -- wrapping a probe request and
// unwrapping the matching probe reply with each control-channel protection mode
// (tls-auth, tls-crypt, tls-crypt-v2, plaintext), built standalone from a
// ProtoConfig without an established session. Each test wraps as the client, then
// plays the server with the low-level static helpers (ProtoContext::build_* /
// unwrap_*), verifying the framing round-trips and the OOB payload survives.

#include "test_common.hpp"

#include <gtest/gtest.h>

#include <openvpn/common/file.hpp>
#include <openvpn/ssl/sslchoose.hpp>
#include <openvpn/ssl/proto.hpp>
#include <openvpn/ssl/oob_probe.hpp>
#include <openvpn/crypto/ovpnhmac.hpp>
#include <openvpn/crypto/tls_crypt.hpp>
#include <openvpn/crypto/tls_crypt_v2.hpp>

#include "test_oob_config.hpp"

using namespace openvpn;
using openvpn::oob_test::make_oob_config;
using openvpn::oob_test::WrapMode;

namespace {


BufferAllocated make_msg_buffer()
{
    BufferAllocated buf;
    buf.reset(512 /*headroom*/, 2048 /*capacity*/, BufAllocFlags::NO_FLAGS);
    return buf;
}

// client probe request -> server unwrap -> server probe reply -> client unwrap
void run_roundtrip(WrapMode mode) // NOLINT(readability-function-cognitive-complexity) -- a linear round-trip, the count is gtest macro expansion
{
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    // Use the SSL library's own RNG: mbedTLS requires an MbedTLSRandom for the
    // SSL context built below (tls-crypt), and a real RNG is fine here since the
    // tests assert round-trip correctness, not specific random bytes.
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const auto cp = make_oob_config(mode, frame, rng, time);
    const SessionStats::Ptr stats(new SessionStats());

    ProtoContext::ProbeWrap client(cp, stats);
    ProtoContext::ProbeWrap server(cp, stats, /*server=*/true);

    // ---- client wraps a probe request ----
    const oob::ProbeRequest req{
        .request_id = 0x0123456789abcdefULL,
        .timestamp = 0x1122334455667788ULL,
        .flags = 0,
    };

    BufferAllocated probe = make_msg_buffer();
    ASSERT_TRUE(req.write(probe));
    BufferAllocated cwork;
    client.wrap(probe, cwork);

    // ---- server unwraps it ----
    BufferAllocated swork;
    ProtoSessionID src;
    PacketIDControl pid;
    ASSERT_EQ(server.unwrap(probe, swork, src, pid), ProtoContext::UnwrapStatus::OK);
    EXPECT_TRUE(src.match(client.self_psid()));

    const auto got_req_opt = oob::probe_request_find(probe);
    ASSERT_TRUE(got_req_opt);
    const auto &got_req = *got_req_opt; // NOLINT(bugprone-unchecked-optional-access) -- guarded by the ASSERT_TRUE above
    EXPECT_EQ(got_req.request_id, req.request_id);
    EXPECT_EQ(got_req.timestamp, req.timestamp);
    EXPECT_EQ(got_req.flags, req.flags);

    // ---- server wraps a probe reply ----
    const oob::ProbeReply reply{
        .request_id = req.request_id,
        .priority = 3,
        .weight = 7,
        .max_latency_diff = 0,
        .connect_lifetime = 60,
        .flags = 0,
    };

    BufferAllocated rbuf = make_msg_buffer();
    ASSERT_TRUE(reply.write(rbuf));
    BufferAllocated rwork;
    server.wrap(rbuf, rwork);

    // ---- client unwraps the reply ----
    BufferAllocated cwork2;
    ProtoSessionID rsrc;
    PacketIDControl rpid;
    ASSERT_EQ(client.unwrap(rbuf, cwork2, rsrc, rpid), ProtoContext::UnwrapStatus::OK);
    EXPECT_TRUE(rsrc.match(server.self_psid()));

    const auto got_reply_opt = oob::probe_reply_find(rbuf);
    ASSERT_TRUE(got_reply_opt);
    const auto &got_reply = *got_reply_opt; // NOLINT(bugprone-unchecked-optional-access) -- guarded by the ASSERT_TRUE above
    EXPECT_EQ(got_reply.request_id, reply.request_id);
    EXPECT_EQ(got_reply.priority, reply.priority);
    EXPECT_EQ(got_reply.weight, reply.weight);
    EXPECT_EQ(got_reply.connect_lifetime, reply.connect_lifetime);
}

} // namespace

TEST(OobProbeWrap, PlaintextRoundtrip)
{
    run_roundtrip(WrapMode::PLAIN);
}

TEST(OobProbeWrap, TlsAuthRoundtrip)
{
    run_roundtrip(WrapMode::AUTH);
}

TEST(OobProbeWrap, TlsCryptRoundtrip)
{
    run_roundtrip(WrapMode::CRYPT);
}

// tls-crypt-v2: the probe must use the WKc-bearing opcode and carry the wrapped
// client key as a trailer; stripping it, the server (holding the same Kc) unwraps
// the probe body. The reply direction is covered by TlsCryptRoundtrip.
TEST(OobProbeWrap, TlsCryptV2ProbeAppendsWkc)
{
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const auto cp = make_oob_config(WrapMode::CRYPT_V2, frame, rng, time);
    const SessionStats::Ptr stats(new SessionStats());

    ASSERT_TRUE(cp->wkc.defined());
    const size_t wkc_size = cp->wkc.size();

    ProtoContext::ProbeWrap client(cp, stats);

    const oob::ProbeRequest req{.timestamp = 0xdeadbeefcafef00dULL, .flags = 0};

    BufferAllocated probe = make_msg_buffer();
    ASSERT_TRUE(req.write(probe));
    BufferAllocated cwork;
    client.wrap(probe, cwork);

    // opcode is CONTROL_WKC_V2 with key-id 0
    const unsigned char expected_op = ProtoContext::op_compose(ProtoContext::CONTROL_WKC_V2, 0);
    ASSERT_GE(probe.size(), wkc_size);
    EXPECT_EQ(probe.c_data()[0], expected_op);

    // the last wkc_size bytes are exactly the wrapped client key
    EXPECT_EQ(std::memcmp(probe.c_data() + probe.size() - wkc_size, cp->wkc.c_data(), wkc_size), 0);

    // strip the WKc trailer; the server (same Kc) unwraps the remaining probe
    BufferAllocated stripped;
    stripped.reset(0, probe.size(), BufAllocFlags::NO_FLAGS);
    stripped.write(probe.c_data(), probe.size() - wkc_size);

    ProtoContext::ProbeWrap server(cp, stats, /*server=*/true);
    BufferAllocated swork;
    ProtoSessionID src;
    PacketIDControl pid;
    ASSERT_EQ(server.unwrap(stripped, swork, src, pid), ProtoContext::UnwrapStatus::OK);
    EXPECT_TRUE(src.match(client.self_psid()));

    const auto got_req_opt = oob::probe_request_find(stripped);
    ASSERT_TRUE(got_req_opt);
    const auto &got_req = *got_req_opt; // NOLINT(bugprone-unchecked-optional-access) -- guarded by the ASSERT_TRUE above
    EXPECT_EQ(got_req.timestamp, req.timestamp);
}

// A real tls-crypt-v2 server config holds the server key, not the client's Kc, and
// nothing derives that Kc from the WKc yet: answering with it would fail every HMAC
// check, so the server role refuses such a config outright.
TEST(OobProbeWrap, TlsCryptV2ServerConfigIsRefused)
{
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const auto cp = make_oob_config(WrapMode::CRYPT_V2, frame, rng, time);
    const SessionStats::Ptr stats(new SessionStats());

    // turn the client config into the server's: its own key, and no WKc to send
    TLSCryptV2ServerKey server_key;
    server_key.parse(read_text(OOB_KEYDIR "tls-crypt-v2-server.key"));
    server_key.extract_key(cp->tls_crypt_key);
    cp->wkc.clear();

    EXPECT_THROW(ProtoContext::ProbeWrap(cp, stats, /*server=*/true), ProtoContext::proto_option_error);
    // the client role still builds: it is the one holding a WKc to send
    EXPECT_NO_THROW(ProtoContext::ProbeWrap(cp, stats).self_psid());
}

namespace {

// A reply too short to hold the fixed [op][psid][pid][hmac] header must be
// dropped, not parsed: ProbeWrap::unwrap() runs in the prober's asio receive
// handler, where the advance()/read() underflow exception would escape into the
// event loop. Feed every wrap mode a range of truncated datagrams.
void run_truncated_reply_is_dropped(WrapMode m)
{
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const auto cp = make_oob_config(m, frame, rng, time);
    const SessionStats::Ptr stats(new SessionStats());

    ProtoContext::ProbeWrap client(cp, stats);

    // 1 byte (opcode only) up to a partial session id -- all below any header size
    const unsigned char junk[ProtoSessionID::SIZE] = {};
    for (size_t len = 1; len <= sizeof(junk); ++len)
    {
        BufferAllocated recv = make_msg_buffer();
        recv.write(junk, len);

        BufferAllocated work;
        ProtoSessionID src;
        PacketIDControl pid;
        EXPECT_EQ(client.unwrap(recv, work, src, pid), ProtoContext::UnwrapStatus::DROP) << "len=" << len;
    }
}

} // namespace

TEST(OobProbeWrap, PlaintextTruncatedReplyIsDropped)
{
    run_truncated_reply_is_dropped(WrapMode::PLAIN);
}

TEST(OobProbeWrap, TlsAuthTruncatedReplyIsDropped)
{
    run_truncated_reply_is_dropped(WrapMode::AUTH);
}

TEST(OobProbeWrap, TlsCryptTruncatedReplyIsDropped)
{
    run_truncated_reply_is_dropped(WrapMode::CRYPT);
}
