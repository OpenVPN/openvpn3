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

// Tests for ServerProber: drive it against a loopback fake server that answers a
// probe request with a probe reply, and check the prober reports the responding
// remote with its advertised parameters and a measured round-trip time. Uses the
// plaintext control-channel mode so the fake server needs no key material.

#include "test_common.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <chrono>
#include <map>
#include <set>
#include <string>

#include <gtest/gtest.h>

#include <openvpn/io/io.hpp>
#include <openvpn/addr/ip.hpp>
#include <openvpn/log/sessionstats.hpp>
#include <openvpn/frame/frame.hpp>
#include <openvpn/time/time.hpp>
#include <openvpn/transport/protocol.hpp>
#include <openvpn/client/remotelist.hpp>
#include <openvpn/client/serverprober.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/ssl/oob_probe.hpp>

#include "test_oob_config.hpp"

using namespace openvpn;
using namespace std::chrono_literals;

namespace {

// Minimal client/server ProtoConfig with no control-channel keys -> plaintext
// wrapping. ProbeWrap only needs frame/now/rng and a stats object.
ProtoContext::ProtoConfig::Ptr make_plain_config(const Frame::Ptr &frame, const StrongRandomAPI::Ptr &rng, Time &time)
{
    auto cp = ProtoContext::ProtoConfig::Ptr(new ProtoContext::ProtoConfig());
    cp->frame = frame;
    cp->now = &time;
    cp->rng = rng;
    cp->prng = rng;
    return cp;
}

// A loopback UDP server that answers probe requests with a probe reply.
//
// What it announces is scriptable, so several of them can stand in for servers
// that differ -- which is the only way to test the ranking over the real wire
// format, the production server having no way to configure what it announces.
// It can also stay silent, standing in for an address that never answers, and
// with echo_request_id false it answers a different id, as a spoof would.
class FakeProbeServer
{
  public:
    static constexpr std::uint16_t REPLY_PRIORITY = 5;
    static constexpr std::uint16_t REPLY_WEIGHT = 9;
    static constexpr std::uint16_t REPLY_CONNECT_LIFETIME = 42;

    //! What this server announces. Defaults reproduce the original fixed reply.
    struct Reply
    {
        std::uint16_t priority = REPLY_PRIORITY;
        std::uint16_t weight = REPLY_WEIGHT;
        std::uint16_t max_latency_diff = 0;
        std::uint16_t connect_lifetime = REPLY_CONNECT_LIFETIME;
        std::uint16_t flags = 0;
    };

    //! @param port_arg        the port to answer on, or 0 to be given a free one. A
    //!                        remote's addresses all share the port its config names,
    //!                        so covering one over both families takes the same port
    //!                        bound twice.
    //! @param server_role_arg the role this end wraps in. False puts both ends in
    //!                        the client role, which tls-crypt's key directions
    //!                        then refuse to unwrap.
    FakeProbeServer(openvpn_io::io_context &io_ctx, const ProtoContext::ProtoConfig::Ptr &cfg, const SessionStats::Ptr &stats, const bool echo_request_id_arg = true, const bool v6_arg = false, const unsigned short port_arg = 0, const bool server_role_arg = true) // NOLINT(misc-include-cleaner) -- openvpn_io is the asio indirection used across the tree
        : v6(v6_arg), socket(io_ctx), wrap(cfg, stats, server_role_arg), echo_request_id(echo_request_id_arg)
    {
        socket.open(v6 ? openvpn_io::ip::udp::v6() : openvpn_io::ip::udp::v4());
        socket.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::make_address(address()), port_arg));
    }

    //! Loopback address this server answers on, in the form a config wants it.
    const char *address() const
    {
        return v6 ? "::1" : "127.0.0.1";
    }

    unsigned short port() const
    {
        return socket.local_endpoint().port();
    }

    void start()
    {
        do_recv();
    }

    void stop()
    {
        for (auto &t : delayed)
            t->cancel();
        openvpn_io::error_code ec;
        socket.close(ec);
    }

    //! What to announce; change before start().
    Reply reply;

    //! Receive but never answer, as an address that is simply not there.
    bool silent = false;

    //! Answer this long after the request arrives, as a distant server would.
    std::chrono::milliseconds reply_delay{0};

    //! flags of the last probe request received, for the caller to assert on
    std::uint32_t last_request_flags = 0;

    //! How many probe requests arrived, so a test can assert what was sent.
    size_t requests_received = 0;

  private:
    struct RecvCtx
    {
        BufferAllocated buf;
        openvpn_io::ip::udp::endpoint sender;
    };

    void do_recv()
    {
        auto rc = std::make_shared<RecvCtx>();
        rc->buf.reset(0, 1600, BufAllocFlags::NO_FLAGS);
        socket.async_receive_from(rc->buf.mutable_buffer(), rc->sender, [this, rc](const openvpn_io::error_code &error, const size_t n)
                                  {
                                      if (error || !n)
                                      {
                                          return;
                                      }
                                      rc->buf.set_size(n);
                                      respond(rc->buf, rc->sender); });
    }

    void respond(BufferAllocated &buf, const openvpn_io::ip::udp::endpoint &sender)
    {
        BufferAllocated work;
        ProtoSessionID client_psid;
        PacketIDControl pid;
        if (wrap.unwrap(buf, work, client_psid, pid) != ProtoContext::UnwrapStatus::OK)
        {
            return;
        }

        const auto req = oob::probe_request_find(buf);
        if (!req)
        {
            return;
        }
        last_request_flags = req->flags;
        ++requests_received;
        if (silent)
        {
            return;
        }

        const oob::ProbeReply out{
            .request_id = echo_request_id ? req->request_id : ~req->request_id,
            .priority = reply.priority,
            .weight = reply.weight,
            .max_latency_diff = reply.max_latency_diff,
            .connect_lifetime = reply.connect_lifetime,
            .flags = reply.flags,
        };

        BufferAllocated rbuf;
        rbuf.reset(512, 2048, BufAllocFlags::NO_FLAGS);
        if (!out.write(rbuf))
        {
            return;
        }
        BufferAllocated rwork;
        wrap.wrap(rbuf, rwork);

        if (reply_delay <= 0ms)
        {
            openvpn_io::error_code ec;
            socket.send_to(rbuf.const_buffer(), sender, 0, ec);
            return;
        }
        // delayed owns the timer and stop() cancels every one of them, so the
        // handler does not have to hold it alive and nothing here is copied
        auto &timer = delayed.emplace_back(std::make_shared<openvpn_io::steady_timer>(socket.get_executor()));
        timer->expires_after(reply_delay);
        timer->async_wait([this, reply = std::make_shared<BufferAllocated>(std::move(rbuf)), sender](const openvpn_io::error_code &error)
                          {
                              if (error)
                                  return;
                              openvpn_io::error_code ec;
                              socket.send_to(reply->const_buffer(), sender, 0, ec); });
    }

    // declared before the socket: the constructor body opens it by family
    bool v6;

    openvpn_io::ip::udp::socket socket;
    ProtoContext::ProbeWrap wrap;
    bool echo_request_id;
    std::vector<std::shared_ptr<openvpn_io::steady_timer>> delayed;
};

struct Collector : public ServerProber::NotifyCallback
{
    std::vector<ServerProber::Result> results;
    bool done = false;

    void server_probe_done(std::vector<ServerProber::Result> r) override
    {
        results = std::move(r);
        done = true;
    }
};

/**
 * @brief Run @p io_ctx until @p cb reports or @p limit has passed.
 *
 * Pumps rather than calling run(): a fake server that is never probed holds a
 * receive, so the work never runs out. The limit only bounds a failing run.
 *
 * @param io_ctx the context the prober and the fake servers run on
 * @param cb     the callback whose report ends the pumping
 * @param limit  the most wall-clock time to spend
 */
void pump_until_done(openvpn_io::io_context &io_ctx, const Collector &cb, const std::chrono::steady_clock::duration limit)
{
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!cb.done && std::chrono::steady_clock::now() < deadline)
        io_ctx.run_one_for(std::chrono::milliseconds(20));
}

} // namespace

TEST(ServerProber, PlaintextProbeRoundtrip)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // fake server on an ephemeral loopback port
    FakeProbeServer server(io_ctx, make_plain_config(frame, rng, time), stats);
    server.start();
    const unsigned short port = server.port();

    // one already-resolved UDP remote pointing at the fake server
    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(port), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr, // no socket_protect
                                                       stats,
                                                       Time::Duration::milliseconds(300));

    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    ASSERT_EQ(cb.results.size(), 1U);
    const ServerProber::Result &r = cb.results[0];
    EXPECT_EQ(r.remote_index, 0U);
    EXPECT_EQ(r.addr.to_string(), "127.0.0.1");
    EXPECT_EQ(r.port, port);
    EXPECT_EQ(r.reply.priority, FakeProbeServer::REPLY_PRIORITY);
    EXPECT_EQ(r.reply.weight, FakeProbeServer::REPLY_WEIGHT);
    EXPECT_EQ(r.reply.connect_lifetime, FakeProbeServer::REPLY_CONNECT_LIFETIME);
    EXPECT_LE(r.rtt, Time::Duration::seconds(2)); // sane, non-garbage latency
    // the prober measures only, so the server is told it need not hold the state
    EXPECT_EQ(server.last_request_flags, oob::request_flag_probe_only);

    server.stop();
}

// The probe is a control-channel packet, so it is wrapped the way the control
// channel of a real session would be. ProbeWrap is unit-tested on its own; what
// these cover is the prober driving it over a real socket, against a peer that
// unwraps with the mirror of its own key material.
namespace {

// Probe one fake server in @p mode and return what the prober collected.
std::vector<ServerProber::Result> probe_in_mode(const oob_test::WrapMode mode)
{
    openvpn_io::io_context io_ctx(1);
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    // the SSL factory behind tls-crypt wants the library's own RNG: mbedTLS
    // rejects anything that is not an MbedTLSRandom
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer server(io_ctx, oob_test::make_oob_config(mode, frame, rng, time), stats);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       oob_test::make_oob_config(mode, frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300));
    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    EXPECT_TRUE(cb.done) << oob_test::wrap_mode_name(mode);
    EXPECT_EQ(server.requests_received, 1U) << "the probe reached the server, " << oob_test::wrap_mode_name(mode);
    server.stop();
    return cb.results;
}

// Assert a probe round-tripped: the server unwrapped ours, and we unwrapped its
// reply with what it announced intact.
void expect_round_trip(const oob_test::WrapMode mode)
{
    const auto results = probe_in_mode(mode);
    ASSERT_EQ(results.size(), 1U) << oob_test::wrap_mode_name(mode);
    EXPECT_EQ(results.front().reply.priority, FakeProbeServer::REPLY_PRIORITY);
    EXPECT_EQ(results.front().reply.weight, FakeProbeServer::REPLY_WEIGHT);
    EXPECT_EQ(results.front().reply.connect_lifetime, FakeProbeServer::REPLY_CONNECT_LIFETIME);
}

} // namespace

TEST(ServerProber, RoundTripsUnderTlsAuth)
{
    expect_round_trip(oob_test::WrapMode::AUTH);
}

TEST(ServerProber, RoundTripsUnderTlsCrypt)
{
    expect_round_trip(oob_test::WrapMode::CRYPT);
}

// No tls-crypt-v2 round trip here. The client half works -- the probe goes out
// as CONTROL_WKC_V2 with the WKc attached, and ProbeWrap unwraps a reply -- but
// answering one means deriving Kc from that WKc with a TLSCryptV2ServerKey,
// which ProbeWrap does not do. A test that instead handed both ends the same key
// would pass without exercising anything a real server could do.

TEST(ServerProber, RoundTripsUnderPlaintext)
{
    expect_round_trip(oob_test::WrapMode::PLAIN);
}

// A server holding different key material cannot unwrap the probe, so it never
// answers -- and an unprotected reply cannot be passed off as a protected one.
TEST(ServerProber, AProbeIsNotAnsweredAcrossWrapModes)
{
    openvpn_io::io_context io_ctx(1);
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const SessionStats::Ptr stats(new SessionStats());

    // the server speaks plaintext, the prober tls-auth
    FakeProbeServer server(io_ctx, oob_test::make_oob_config(oob_test::WrapMode::PLAIN, frame, rng, time), stats);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       oob_test::make_oob_config(oob_test::WrapMode::AUTH, frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(200));
    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_TRUE(cb.results.empty()) << "a mismatched wrap mode must not produce a result";
    EXPECT_EQ(server.requests_received, 0U) << "the probe must not have reached the request parser";

    server.stop();
}

// The same, by role rather than by mode: tls-crypt assigns its key directions by
// role, so a server wrapping as a client cannot unwrap the probe either. This is
// what the constructor's server flag exists to get right.
TEST(ServerProber, ATlsCryptServerInTheClientRoleIsNotAnswered)
{
    openvpn_io::io_context io_ctx(1);
    const Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    const StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
    Time time = Time::now();
    const SessionStats::Ptr stats(new SessionStats());

    // same key material at both ends, and both wrapping as the client
    FakeProbeServer server(io_ctx,
                           oob_test::make_oob_config(oob_test::WrapMode::CRYPT, frame, rng, time),
                           stats,
                           /*echo_request_id_arg=*/true,
                           /*v6_arg=*/false,
                           /*port_arg=*/0,
                           /*server_role_arg=*/false);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       oob_test::make_oob_config(oob_test::WrapMode::CRYPT, frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(200));
    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_TRUE(cb.results.empty()) << "a server in the wrong role must not produce a result";
    EXPECT_EQ(server.requests_received, 0U) << "the probe must not have reached the request parser";

    server.stop();
}

// A reply that is correctly wrapped and comes from the address we probed, but
// does not echo our request_id, is not an answer to our probe.
TEST(ServerProber, ReplyWithWrongRequestIdIsIgnored)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x55));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer server(io_ctx, make_plain_config(frame, rng, time), stats, false);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300));

    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_EQ(cb.results.size(), 0U);

    server.stop();
}

// No server listening: the probe window elapses and the prober reports nothing.
TEST(ServerProber, NoReplyTimesOutEmpty)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x44));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // 127.0.0.1:1 -- nothing listening
    RemoteList::Ptr rl(new RemoteList("127.0.0.1", "1", Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(200));

    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_EQ(cb.results.size(), 0U);
}

// Nothing resolved -> the callback still fires (immediately), with no results.
TEST(ServerProber, EmptyRemoteListCompletes)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x55));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // resolved list intentionally left empty (no set_ip_addr)
    RemoteList::Ptr rl(new RemoteList("127.0.0.1", "1194", Protocol(Protocol::UDPv4), "test"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(200));

    Collector cb;
    prober->start(&cb);
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_EQ(cb.results.size(), 0U);
}

namespace {

// A server that answers every probe with a runt datagram, i.e. the malformed
// input a hostile or broken peer can put on the wire.
class FakeRuntServer
{
  public:
    explicit FakeRuntServer(openvpn_io::io_context &io_ctx)
        : socket(io_ctx)
    {
        socket.open(openvpn_io::ip::udp::v4());
        socket.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::make_address("127.0.0.1"), 0));
    }

    unsigned short port() const
    {
        return socket.local_endpoint().port();
    }

    void start()
    {
        do_recv();
    }

    void stop()
    {
        openvpn_io::error_code ec;
        socket.close(ec);
    }

  private:
    struct RecvCtx
    {
        BufferAllocated buf;
        openvpn_io::ip::udp::endpoint sender;
    };

    void do_recv()
    {
        auto rc = std::make_shared<RecvCtx>();
        rc->buf.reset(0, 1600, BufAllocFlags::NO_FLAGS);
        socket.async_receive_from(rc->buf.mutable_buffer(), rc->sender, [this, rc](const openvpn_io::error_code &error, const size_t n)
                                  {
                                      if (error || !n)
                                      {
                                          return;
                                      }
                                      // 3 bytes: an opcode and not much else
                                      static const unsigned char runt[3] = {0x60, 0x01, 0x02};
                                      openvpn_io::error_code ec;
                                      socket.send_to(openvpn_io::buffer(runt, sizeof(runt)), rc->sender, 0, ec); });
    }

    openvpn_io::ip::udp::socket socket;
};

} // namespace

// A truncated reply must be dropped without disturbing the probe: the window
// still closes normally and the prober reports no responder. Before the header
// length check this threw out of the asio receive handler.
TEST(ServerProber, TruncatedReplyIsDropped)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x66));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeRuntServer server(io_ctx);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300));

    Collector cb;
    prober->start(&cb);
    io_ctx.run(); // must not propagate an exception

    ASSERT_TRUE(cb.done);
    EXPECT_EQ(cb.results.size(), 0U);

    server.stop();
}

// ---------------------------------------------------------------------------
// Probe timing resolution.
//
// These guard the property the ranking depends on rather than any particular
// number: a probe clock must resolve differences well below the ~15.6 ms
// Windows system tick, because max_latency_diff defaults to 0 and that makes
// the candidate band an exact RTT tie. Measured against Time::now() these
// would fail on Windows, where it reads GetTickCount64.

TEST(ServerProber, ElapsedResolvesBelowTheSystemTick)
{
    const auto start = std::chrono::steady_clock::now();

    // Busy-wait rather than sleep: a sleep is itself quantized to the system
    // tick, which is the very thing under test. 3 ms is comfortably inside one
    // tick, so a tick-granular clock would usually still report 0 here.
    while (std::chrono::steady_clock::now() - start < std::chrono::milliseconds(3))
    {
    }

    const Time::Duration elapsed = ServerProber::elapsed_since(start);
    EXPECT_GT(elapsed.to_binary_ms(), 0U) << "probe clock cannot resolve a 3 ms interval";
    EXPECT_LT(elapsed.to_milliseconds(), 1000U) << "implausible for a 3 ms busy-wait";
}

TEST(ServerProber, ElapsedIsMonotonicAndStartsAtZero)
{
    const auto origin = std::chrono::steady_clock::now();
    const Time::Duration immediate = ServerProber::elapsed_since(origin);
    EXPECT_LT(immediate.to_milliseconds(), 100U);

    Time::Duration prev = immediate;
    for (int i = 0; i < 50; ++i)
    {
        const Time::Duration now = ServerProber::elapsed_since(origin);
        EXPECT_GE(now.to_binary_ms(), prev.to_binary_ms()) << "elapsed went backwards";
        prev = now;
    }
}

// ---------------------------------------------------------------------------
// First-wave target selection.
//
// Pure policy: no sockets, no clock. Builds per-remote endpoint lists directly
// rather than going through RemoteList, so each rule can be stated on its own.

namespace {

ServerProber::Target mk_target(size_t index, const std::string &address, unsigned short port = 1194)
{
    return ServerProber::Target{index,
                                ServerProber::UDPEndpoint(openvpn_io::ip::make_address(address), port)};
}

// n remotes, each with addrs_each addresses, numbered so every address differs.
std::vector<std::vector<ServerProber::Target>> make_grid(size_t n, size_t addrs_each)
{
    std::vector<std::vector<ServerProber::Target>> per_remote;
    for (size_t i = 0; i < n; ++i)
    {
        std::vector<ServerProber::Target> addrs;
        for (size_t j = 0; j < addrs_each; ++j)
            addrs.push_back(mk_target(i, "10." + std::to_string(i / 250) + "." + std::to_string(i % 250) + "." + std::to_string(j + 1)));
        per_remote.push_back(std::move(addrs));
    }
    return per_remote;
}

size_t distinct_remotes(const std::vector<ServerProber::Target> &targets)
{
    std::set<size_t> seen;
    for (const auto &target : targets)
        seen.insert(target.index);
    return seen.size();
}

} // namespace

TEST(ProbeTargets, FewAddressesAreAllProbed)
{
    // 10 remotes x 3 = 30 addresses, under the ceiling: every one is probed.
    const auto sel = ServerProber::select_first_wave(make_grid(10, 3));
    EXPECT_EQ(sel.size(), 30U);
    EXPECT_EQ(distinct_remotes(sel), 10U);
}

TEST(ProbeTargets, ExactlyTheCeilingIsStillAllProbed)
{
    // The threshold is inclusive: 32 addresses are all probed, 33 are not.
    const auto exactly = ServerProber::select_first_wave(make_grid(16, 2));
    EXPECT_EQ(exactly.size(), ServerProber::max_probes_per_wave);
    EXPECT_EQ(distinct_remotes(exactly), 16U);

    auto over = make_grid(16, 2);
    over.push_back({mk_target(16, "10.9.9.9")});
    const auto past = ServerProber::select_first_wave(over);
    EXPECT_EQ(past.size(), 17U) << "one per remote once the ceiling is passed";
    EXPECT_EQ(distinct_remotes(past), 17U);
}

TEST(ProbeTargets, AboveTheCeilingOneProbePerRemote)
{
    // 20 remotes x 4 = 80 addresses: one probe each, so 20 probes.
    const auto sel = ServerProber::select_first_wave(make_grid(20, 4));
    EXPECT_EQ(sel.size(), 20U);
    EXPECT_EQ(distinct_remotes(sel), 20U) << "every remote gets exactly one";
}

TEST(ProbeTargets, NeverExceedsTheCeiling)
{
    // The pathological config: 600 remotes, 2 addresses each.
    const auto sel = ServerProber::select_first_wave(make_grid(600, 2));
    EXPECT_EQ(sel.size(), ServerProber::max_probes_per_wave);
    EXPECT_EQ(distinct_remotes(sel), ServerProber::max_probes_per_wave);
}

TEST(ProbeTargets, TakesRemotesInConfigurationOrder)
{
    // Which 32 is not arbitrary: configuration order is the user's preference.
    const auto sel = ServerProber::select_first_wave(make_grid(600, 2));
    for (size_t i = 0; i < sel.size(); ++i)
        EXPECT_EQ(sel[i].index, i) << "remote " << i << " out of order";
}

TEST(ProbeTargets, TakesTheResolversFirstAddress)
{
    // Not a family preference of ours: getaddrinfo already ordered these.
    auto per_remote = make_grid(40, 3);
    const auto sel = ServerProber::select_first_wave(per_remote);
    ASSERT_EQ(sel.size(), ServerProber::max_probes_per_wave);
    for (size_t i = 0; i < sel.size(); ++i)
        EXPECT_EQ(sel[i].ep, per_remote[i].front().ep) << "remote " << i;
}

TEST(ProbeTargets, EmptyInputSelectsNothing)
{
    EXPECT_TRUE(ServerProber::select_first_wave({}).empty());
    EXPECT_TRUE(ServerProber::select_first_wave({{}, {}}).empty());
}

// ---------------------------------------------------------------------------
// Second-wave target selection.
//
// Pure policy as well: what the replies said in, addresses out. The ranking
// itself is ProbeRank's business, so the order here is simply given.

namespace {

ServerProber::Result mk_reply(size_t index, std::uint16_t flags)
{
    return {.remote_index = index, .reply = {.flags = flags}};
}

//! The first address of every remote: what a first wave above the ceiling
//! sends to, and so what a later wave must not send to again.
std::vector<ServerProber::Target> fronts_of(const std::vector<std::vector<ServerProber::Target>> &grid)
{
    std::vector<ServerProber::Target> out;
    out.reserve(grid.size());
    std::ranges::transform(grid, std::back_inserter(out), [](const auto &addrs)
                           { return addrs.front(); });
    return out;
}

} // namespace

TEST(ProbeSecondWave, AddrsEqualIsNeverProbedAgain)
{
    // One server reached several ways: another probe measures the same thing.
    const auto grid = make_grid(2, 3);
    const auto probed = fronts_of(grid);
    const auto sel = ServerProber::select_second_wave(grid,
                                                      {mk_reply(0, oob::reply_flag_addrs_equal), mk_reply(1, 0)},
                                                      probed);

    ASSERT_FALSE(sel.empty());
    EXPECT_EQ(distinct_remotes(sel), 1U);
    EXPECT_EQ(sel.front().index, 1U);
}

TEST(ProbeSecondWave, ProbeMoreIsProbedWhateverItsRank)
{
    // Remote 1 ranked behind remote 0, but distinct servers sit behind its
    // name, so how the one address we happened to pick ranked says nothing
    // about the others.
    const auto grid = make_grid(2, 2);
    const auto probed = fronts_of(grid);
    const auto sel = ServerProber::select_second_wave(grid,
                                                      {mk_reply(0, 0), mk_reply(1, oob::reply_flag_probe_more)},
                                                      probed);

    ASSERT_EQ(sel.size(), 2U);
    EXPECT_EQ(sel.front().index, 1U) << "probe_more outranks the leader here";
}

TEST(ProbeSecondWave, TheUnflaggedGetWhatTheBudgetLeaves)
{
    // 40 remotes with one unprobed address each, so the cap bites. The one
    // carrying probe_more is taken first although it ranked last, then the
    // others in rank order until the budget runs out.
    const auto grid = make_grid(40, 2);
    const auto probed = fronts_of(grid);
    std::vector<ServerProber::Result> ranked;
    for (size_t i = 0; i < 40; ++i)
        ranked.push_back(mk_reply(i, i == 39 ? oob::reply_flag_probe_more : 0));

    const auto sel = ServerProber::select_second_wave(grid, ranked, probed);

    ASSERT_EQ(sel.size(), ServerProber::max_probes_per_wave);
    EXPECT_EQ(sel.front().index, 39U);
    EXPECT_EQ(sel[1].index, 0U) << "then the best ranked of the rest";
    EXPECT_EQ(sel.back().index, 30U) << "and the budget stops there";
}

TEST(ProbeSecondWave, ASilentRemoteIsNotProbedAgain)
{
    // Remote 1 never answered, so nothing it holds is known to be worth a
    // packet -- unlike a blackholed family, which is its own case.
    const auto grid = make_grid(2, 2);
    const auto probed = fronts_of(grid);
    const auto sel = ServerProber::select_second_wave(grid, {mk_reply(0, 0)}, probed);

    ASSERT_FALSE(sel.empty());
    EXPECT_EQ(distinct_remotes(sel), 1U);
    EXPECT_EQ(sel.front().index, 0U);
}

TEST(ProbeSecondWave, ARemoteThatAnsweredTwiceIsTakenOnce)
{
    const auto grid = make_grid(1, 3);
    const auto probed = fronts_of(grid);
    const auto sel = ServerProber::select_second_wave(grid, {mk_reply(0, 0), mk_reply(0, 0)}, probed);

    EXPECT_EQ(sel.size(), 2U) << "its two unprobed addresses, not those twice over";
}

TEST(ProbeSecondWave, NothingUnprobedSelectsNothing)
{
    // What the first wave covers entirely -- every configuration at or under
    // the ceiling -- leaves no second wave to send.
    const auto grid = make_grid(3, 1);
    const auto probed = fronts_of(grid);
    const std::vector<ServerProber::Result> ranked{mk_reply(0, oob::reply_flag_probe_more),
                                                   mk_reply(1, 0),
                                                   mk_reply(2, 0)};

    EXPECT_TRUE(ServerProber::select_second_wave(grid, ranked, probed).empty());
}

// ---------------------------------------------------------------------------
// Retrying a blackholed family.
//
// Pure policy: what was probed and what answered in, what to try instead out.

namespace {

// n remotes, each resolving to a v6 address and then a v4 one.
std::vector<std::vector<ServerProber::Target>> make_dual_grid(size_t n)
{
    std::vector<std::vector<ServerProber::Target>> per_remote;
    for (size_t i = 0; i < n; ++i)
        per_remote.push_back({mk_target(i, "fd00::" + std::to_string(i + 1)),
                              mk_target(i, "10.0.0." + std::to_string(i + 1))});
    return per_remote;
}

ServerProber::Result mk_answer(size_t index, const std::string &address, std::uint16_t flags = 0)
{
    return {.remote_index = index, .addr = IP::Addr::from_string(address), .reply = {.flags = flags}};
}

} // namespace

TEST(ProbeFamilyRetry, AFamilyThatAnsweredNothingIsRetriedOnTheOther)
{
    // The case this exists for: every remote resolved v6-first, the host has a
    // v6 address that routes nowhere, and all three probes vanished. That the
    // v4 addresses have never answered either is not held against them -- a
    // family never probed is untried, not dead.
    const auto grid = make_dual_grid(3);
    const auto probed = fronts_of(grid);

    const auto sel = ServerProber::select_family_retry(grid, {}, probed);

    ASSERT_EQ(sel.size(), 3U);
    for (size_t i = 0; i < 3; ++i)
    {
        EXPECT_EQ(sel[i].index, i);
        EXPECT_TRUE(sel[i].ep.address().is_v4()) << "remote " << i;
    }
}

TEST(ProbeFamilyRetry, OneReplyClearsTheFamily)
{
    // A family that answered anywhere is working; the rest of its silence is
    // servers being down, which is a measurement and not a fault to route
    // around.
    const auto grid = make_dual_grid(3);
    const auto probed = fronts_of(grid);

    EXPECT_TRUE(ServerProber::select_family_retry(grid, {mk_answer(1, "fd00::2")}, probed).empty());
}

TEST(ProbeFamilyRetry, OnlyTheRemotesOfTheDeadFamilyAreRetried)
{
    const auto grid = make_dual_grid(2);
    const std::vector<ServerProber::Target> probed{grid[0].back(), grid[1].front()}; // v4, v6

    const auto sel = ServerProber::select_family_retry(grid, {mk_answer(0, "10.0.0.1")}, probed);

    ASSERT_EQ(sel.size(), 1U);
    EXPECT_EQ(sel.front().index, 1U);
    EXPECT_TRUE(sel.front().ep.address().is_v4());
}

TEST(ProbeFamilyRetry, SilenceEverywhereRetriesNothing)
{
    // Both families probed, both silent: there is nowhere to retry to, and
    // repeating the whole wave on a hunch would only cost the connect time.
    const auto grid = make_dual_grid(2);
    const std::vector<ServerProber::Target> probed{grid[0].back(), grid[1].front()};

    EXPECT_TRUE(ServerProber::select_family_retry(grid, {}, probed).empty());
}

TEST(ProbeFamilyRetry, ARemoteWithNoOtherFamilyIsLeftAlone)
{
    auto grid = make_dual_grid(2);
    grid[1].pop_back(); // remote 1 resolved v6 only
    const auto probed = fronts_of(grid);

    const auto sel = ServerProber::select_family_retry(grid, {}, probed);

    ASSERT_EQ(sel.size(), 1U);
    EXPECT_EQ(sel.front().index, 0U);
}

TEST(ProbeFamilyRetry, AnAddressAlreadyProbedIsNotProbedAgain)
{
    // Remote 0 was probed on both families and answered on v4, so only v6 is
    // written off and remote 0 has nothing left to try. Remote 1, probed on
    // the dead family alone, does.
    const auto grid = make_dual_grid(2);
    const std::vector<ServerProber::Target> probed{grid[0].front(), grid[0].back(), grid[1].front()};

    const auto sel = ServerProber::select_family_retry(grid, {mk_answer(0, "10.0.0.1")}, probed);

    ASSERT_EQ(sel.size(), 1U);
    EXPECT_EQ(sel.front().index, 1U);
}

TEST(ProbeFamilyRetry, NeverExceedsTheCeiling)
{
    const auto grid = make_dual_grid(40);
    const auto probed = fronts_of(grid);

    EXPECT_EQ(ServerProber::select_family_retry(grid, {}, probed).size(),
              ServerProber::max_probes_per_wave);
}

// ---------------------------------------------------------------------------
// The two choosers sharing one budget.

namespace {

// Remotes 0 and 1 were probed on v6 and said nothing; remote 2 was probed on
// v4, answered, and asked for its other addresses to be probed too. So there
// is a retry to make and a second opinion to collect, and they compete.
struct Contested
{
    std::vector<std::vector<ServerProber::Target>> grid = make_dual_grid(3);
    std::vector<ServerProber::Target> probed{grid[0].front(), grid[1].front(), grid[2].back()};
    std::vector<ServerProber::Result> ranked{mk_answer(2, "10.0.0.3", oob::reply_flag_probe_more)};
};

} // namespace

TEST(ProbeNextWave, TheRetriesComeFirst)
{
    const Contested c;

    const auto wave = ServerProber::select_next_wave(c.grid, c.ranked, c.probed, 8);

    ASSERT_EQ(wave.targets.size(), 3U);
    EXPECT_EQ(wave.retries, 2U);
    EXPECT_EQ(wave.targets[0].index, 0U) << "retried";
    EXPECT_EQ(wave.targets[1].index, 1U) << "retried";
    EXPECT_TRUE(wave.targets[0].ep.address().is_v4());
    EXPECT_TRUE(wave.targets[1].ep.address().is_v4());
    EXPECT_EQ(wave.targets[2].index, 2U) << "probe_more, on what the retries left";
}

TEST(ProbeNextWave, TheRetriesEatTheBudgetBeforeTheSecondOpinions)
{
    // Two retries and a ceiling of two: the remote that asked to be probed
    // again is simply not, because reaching a remote at all comes first.
    const Contested c;

    const auto wave = ServerProber::select_next_wave(c.grid, c.ranked, c.probed, 2);

    ASSERT_EQ(wave.targets.size(), 2U);
    EXPECT_EQ(wave.retries, 2U);
    for (const auto &target : wave.targets)
        EXPECT_NE(target.index, 2U);
}

TEST(ProbeNextWave, NeverExceedsTheCeiling)
{
    // 40 remotes probed on a blackholed v6 and one of them heard on v4 asking
    // for more: far more to do than a wave can hold, either way round.
    const auto grid = make_dual_grid(40);
    auto probed = fronts_of(grid);
    probed.push_back(grid[39].back()); // and one of them on its other family too
    const std::vector<ServerProber::Result> ranked{mk_answer(39, "10.0.0.40", oob::reply_flag_probe_more)};

    const auto wave = ServerProber::select_next_wave(grid, ranked, probed);

    EXPECT_EQ(wave.targets.size(), ServerProber::max_probes_per_wave);
}

TEST(ProbeNextWave, NothingToDoSelectsNothing)
{
    const auto grid = make_dual_grid(2);
    const std::vector<ServerProber::Target> probed{grid[0].front(), grid[1].back()}; // v6, v4

    // both families probed and both silent: nowhere to retry to, and no reply
    // to act on
    const auto wave = ServerProber::select_next_wave(grid, {}, probed);

    EXPECT_TRUE(wave.targets.empty());
    EXPECT_EQ(wave.retries, 0U);
}

// ---------------------------------------------------------------------------
// The cut-off.
//
// Pure policy again: a duration in, a duration out, both measured from the
// moment the last probe of the wave went out. Compared raw, because the
// ms-to-1/1024s conversion is lossy and a sum of two converted values is not
// the conversion of their sum.

namespace {

constexpr auto grace_ms = ServerProber::default_reply_grace_ms;

} // namespace

TEST(ProbeCutoff, NothingAnsweredWaitsOutTheWindow)
{
    const auto window = Time::Duration::milliseconds(300);
    EXPECT_EQ(ServerProber::reply_cutoff(std::nullopt, window, Time::Duration::milliseconds(grace_ms)).raw(), window.raw());
}

TEST(ProbeCutoff, TheGraceRunsFromTheFirstReply)
{
    const auto window = Time::Duration::milliseconds(300);
    const auto first = Time::Duration::milliseconds(40);
    const auto grace = Time::Duration::milliseconds(grace_ms);
    EXPECT_EQ(ServerProber::reply_cutoff(first, window, grace).raw(), (first + grace).raw());
}

TEST(ProbeCutoff, AReplyThatBeatTheLastProbeOutStartsTheGraceImmediately)
{
    // A probe sent early in a paced wave can be answered before the tail of
    // that wave is even on the wire. The grace still runs from the last probe,
    // so the remotes probed last are not charged for the pacing.
    const auto window = Time::Duration::milliseconds(300);
    const auto grace = Time::Duration::milliseconds(grace_ms);
    EXPECT_EQ(ServerProber::reply_cutoff(Time::Duration(), window, grace).raw(), grace.raw());
}

TEST(ProbeCutoff, TheWindowIsStillTheCeiling)
{
    // A reply landing near the end of the window does not buy the stragglers
    // extra time past it.
    const auto window = Time::Duration::milliseconds(300);
    EXPECT_EQ(ServerProber::reply_cutoff(Time::Duration::milliseconds(290), window, Time::Duration::milliseconds(grace_ms)).raw(), window.raw());
}

// ---------------------------------------------------------------------------
// Paced sending.
//
// No assertions on wall-clock spacing: the interval only holds as finely as the
// system timer resolution allows, which is exactly what TimerResolution exists
// to manage, and asserting it would make these tests a measurement of the host.
// What is asserted is that pacing does not change the outcome.

namespace {

// Round-trip one probe at a given spacing; returns what the prober collected.
std::vector<ServerProber::Result> roundtrip_with_spacing(const Time::Duration &spacing)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer server(io_ctx, make_plain_config(frame, rng, time), stats);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300),
                                                       spacing);
    Collector cb;
    prober->start(&cb);
    io_ctx.run();
    server.stop();
    EXPECT_TRUE(cb.done);
    return cb.results;
}

} // namespace

TEST(ServerProber, ZeroSpacingSendsInline)
{
    // Spacing off is the pre-pacing behaviour, and the path the pure tests use.
    const auto results = roundtrip_with_spacing(Time::Duration());
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0].remote_index, 0U);
}

TEST(ServerProber, SingleTargetWaveIsNotDelayedBySpacing)
{
    // A spacing long enough to force the timer path, short enough to finish
    // well inside the 300 ms window.
    const auto results = roundtrip_with_spacing(Time::Duration::milliseconds(20));
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0].remote_index, 0U);
}

TEST(ServerProber, StopBeforeTheWindowFiresNoCallback)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer server(io_ctx, make_plain_config(frame, rng, time), stats);
    server.start();

    RemoteList::Ptr rl(new RemoteList("127.0.0.1", std::to_string(server.port()), Protocol(Protocol::UDPv4), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300),
                                                       Time::Duration::milliseconds(50));
    Collector cb;
    prober->start(&cb);
    prober->stop(); // mid-wave: the pacing timer is armed, the window timer too
    io_ctx.run();   // must drain without running the callback or throwing

    EXPECT_FALSE(cb.done) << "stop() must not invoke the callback";
    server.stop();
}

// ---------------------------------------------------------------------------
// Several servers at once, each announcing something different.
//
// Every other test here runs one server with one fixed reply, so a bug that
// attached the right reply to the wrong remote would be invisible. These run
// several and check that each remote carries what its own server announced.
//
// Loopback RTTs are all ~0 and not controllable, so nothing here asserts on
// latency. Ranking itself is ProbeRank's own tests; this is the path into it.

namespace {

// One fake server per reply, each on its own loopback port, with a RemoteList
// pointing at them in the same order.
struct ProbeFixture
{
    openvpn_io::io_context io_ctx{1};
    Frame::Ptr frame{new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS))};
    StrongRandomAPI::Ptr rng{new FakeSecureRand(0x33)};
    Time time = Time::now();
    SessionStats::Ptr stats{new SessionStats()};
    std::vector<std::unique_ptr<FakeProbeServer>> servers;
    RemoteList::Ptr rl;

    Time::Duration spacing;

    explicit ProbeFixture(const std::vector<FakeProbeServer::Reply> &replies,
                          const std::set<size_t> &silent = {},
                          const Time::Duration &spacing_arg = Time::Duration())
        : spacing(spacing_arg)
    {
        std::string cfg_text;
        for (size_t i = 0; i < replies.size(); ++i)
        {
            auto srv = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
            srv->reply = replies[i];
            srv->silent = silent.count(i) != 0;
            srv->start();
            cfg_text += "remote 127.0.0.1 ";
            cfg_text += std::to_string(srv->port());
            cfg_text += " udp\n";
            servers.push_back(std::move(srv));
        }

        OptionList cfg;
        cfg.parse_from_config(cfg_text, nullptr);
        cfg.update_map();
        const RandomAPI::Ptr norng;
        rl.reset(new RemoteList(cfg, "", 0, nullptr, norng));
        const IP::Addr local = IP::Addr::from_string("127.0.0.1");
        for (size_t i = 0; i < replies.size(); ++i)
            rl->get_item(i)->set_ip_addr(local);
    }

    //! @param window how long replies have, measured from the last probe sent
    std::map<size_t, ServerProber::Result> run(const Time::Duration &window = Time::Duration::milliseconds(300))
    {
        const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                           rl,
                                                           make_plain_config(frame, rng, time),
                                                           nullptr,
                                                           stats,
                                                           window,
                                                           spacing);
        Collector cb;
        prober->start(&cb);

        // Bounded rather than run(): a server that never gets probed still
        // holds a receive, so a prober that finishes early would leave this
        // blocked forever. Returns as soon as the work runs out, so a passing
        // test does not wait; a broken one fails instead of hanging.
        io_ctx.run_for(std::chrono::seconds(3));
        for (auto &s : servers)
            s->stop();
        prober->stop();
        io_ctx.run();
        EXPECT_TRUE(cb.done);

        std::map<size_t, ServerProber::Result> by_remote;
        for (const auto &r : cb.results)
            by_remote.emplace(r.remote_index, r);
        EXPECT_EQ(by_remote.size(), cb.results.size()) << "two results for one remote";
        return by_remote;
    }
};


// ::1 is not universally present -- containers routinely disable IPv6 outright.
// What follows tests the prober's handling of the two families, not the host's
// network stack, so where the loopback does not exist the right answer is to
// skip rather than to fail.
bool ipv6_loopback_available()
{
    openvpn_io::io_context io(1);
    openvpn_io::ip::udp::socket s(io);
    openvpn_io::error_code ec;
    s.open(openvpn_io::ip::udp::v6(), ec);
    if (ec)
        return false;
    s.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::make_address("::1"), 0), ec);
    return !ec;
}

} // namespace

TEST(ProbeExchange, EachRemoteCarriesItsOwnAnnouncement)
{
    ProbeFixture fx({{.priority = 7, .weight = 11, .max_latency_diff = 25},
                     {.priority = 0, .weight = 22, .max_latency_diff = 50},
                     {.priority = 3, .weight = 33, .max_latency_diff = 75}});
    const auto got = fx.run();
    ASSERT_EQ(got.size(), 3U);

    EXPECT_EQ(got.at(0).reply.priority, 7);
    EXPECT_EQ(got.at(0).reply.weight, 11);
    EXPECT_EQ(got.at(0).reply.max_latency_diff, 25);

    EXPECT_EQ(got.at(1).reply.priority, 0);
    EXPECT_EQ(got.at(1).reply.weight, 22);
    EXPECT_EQ(got.at(1).reply.max_latency_diff, 50);

    EXPECT_EQ(got.at(2).reply.priority, 3);
    EXPECT_EQ(got.at(2).reply.weight, 33);
    EXPECT_EQ(got.at(2).reply.max_latency_diff, 75);
}

TEST(ProbeExchange, SilentAddressIsProbedButNotRecorded)
{
    ProbeFixture fx({{.priority = 1}, {.priority = 2}, {.priority = 3}}, {1});
    const auto got = fx.run();

    ASSERT_EQ(got.size(), 2U) << "the silent server must not appear";
    EXPECT_EQ(got.count(1), 0U);
    EXPECT_EQ(got.at(0).reply.priority, 1);
    EXPECT_EQ(got.at(2).reply.priority, 3);

    EXPECT_EQ(fx.servers[1]->requests_received, 1U) << "it was probed, it just did not answer";
}

TEST(ProbeExchange, EveryRemoteIsProbedExactlyOnce)
{
    ProbeFixture fx({{}, {}, {}, {}});
    const auto got = fx.run();
    EXPECT_EQ(got.size(), 4U);
    for (size_t i = 0; i < fx.servers.size(); ++i)
        EXPECT_EQ(fx.servers[i]->requests_received, 1U) << "server " << i;
}

TEST(ProbeExchange, AnnouncedConnectLifetimeSurvivesTheWire)
{
    // Spelled out rather than braced: a one-element braced list here is
    // ambiguous with the deleted copy constructor on gcc 12 and older.
    const std::vector<FakeProbeServer::Reply> replies{{.connect_lifetime = 1234}};
    ProbeFixture fx(replies);
    const auto got = fx.run();
    ASSERT_EQ(got.size(), 1U);
    EXPECT_EQ(got.at(0).reply.connect_lifetime, 1234);
    EXPECT_EQ(fx.servers[0]->last_request_flags, oob::request_flag_probe_only);
}

// ---------------------------------------------------------------------------
// IPv6.
//
// ServerProber opens one socket per family and picks between them per target
// (socket_for()). Until these existed the v6 branch had never been executed by
// any test, and the family question is central to what comes next: above the
// probe ceiling a remote is probed at one address, so which family the
// resolver put first decides what gets measured.

TEST(ProbeExchange, ProbesAnIPv6Server)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";

    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer server(io_ctx, make_plain_config(frame, rng, time), stats, true, /*v6=*/true);
    server.reply.priority = 4;
    server.start();

    RemoteList::Ptr rl(new RemoteList("::1", std::to_string(server.port()), Protocol(Protocol::UDPv6), "test"));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("::1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300),
                                                       Time::Duration());
    Collector cb;
    prober->start(&cb);
    io_ctx.run();
    server.stop();

    ASSERT_TRUE(cb.done);
    ASSERT_EQ(cb.results.size(), 1U);
    EXPECT_EQ(cb.results[0].addr.to_string(), "::1");
    EXPECT_EQ(cb.results[0].reply.priority, 4);
}

TEST(ProbeExchange, ProbesBothFamiliesInOneRun)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";

    // Both sockets open in the same run, each target routed to its own family.
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    FakeProbeServer v4(io_ctx, make_plain_config(frame, rng, time), stats, true, false);
    FakeProbeServer v6(io_ctx, make_plain_config(frame, rng, time), stats, true, true);
    v4.reply.priority = 1;
    v6.reply.priority = 2;
    v4.start();
    v6.start();

    OptionList cfg;
    cfg.parse_from_config(std::string("remote 127.0.0.1 ") + std::to_string(v4.port()) + " udp\n"
                              + "remote ::1 " + std::to_string(v6.port()) + " udp\n",
                          nullptr);
    cfg.update_map();
    const RandomAPI::Ptr norng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, norng));
    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("127.0.0.1"));
    rl->get_item(1)->set_ip_addr(IP::Addr::from_string("::1"));

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300),
                                                       Time::Duration());
    Collector cb;
    prober->start(&cb);
    io_ctx.run();
    v4.stop();
    v6.stop();

    ASSERT_TRUE(cb.done);
    ASSERT_EQ(cb.results.size(), 2U) << "both families must answer";
    std::map<size_t, ServerProber::Result> got;
    for (const auto &r : cb.results)
        got.emplace(r.remote_index, r);
    EXPECT_EQ(got.at(0).addr.to_string(), "127.0.0.1");
    EXPECT_EQ(got.at(0).reply.priority, 1);
    EXPECT_EQ(got.at(1).addr.to_string(), "::1");
    EXPECT_EQ(got.at(1).reply.priority, 2);
}

// ---------------------------------------------------------------------------
// Paced waves, with enough targets to actually reach the pacing timer.
//
// A single-target run returns from send_next_paced() at "nothing left to wait
// for" without ever arming pace_timer, so the earlier pacing tests exercised
// everything around the mechanism and not the mechanism. These use three.

TEST(ProbeExchange, PacedWaveReachesEveryServer)
{
    ProbeFixture fx({{.priority = 1}, {.priority = 2}, {.priority = 3}},
                    {},
                    Time::Duration::milliseconds(20));
    const auto got = fx.run();

    ASSERT_EQ(got.size(), 3U) << "pacing must not lose a probe";
    EXPECT_EQ(got.at(0).reply.priority, 1);
    EXPECT_EQ(got.at(1).reply.priority, 2);
    EXPECT_EQ(got.at(2).reply.priority, 3);
    for (size_t i = 0; i < fx.servers.size(); ++i)
        EXPECT_EQ(fx.servers[i]->requests_received, 1U) << "server " << i;
}

TEST(ProbeExchange, WindowStartsAfterTheLastProbeNotTheFirst)
{
    // Three probes 100 ms apart put the last one on the wire at ~200 ms, well
    // past a 150 ms window. Were the window armed when the wave began it would
    // close first, cancel the pacing timer, and leave the tail unsent -- the
    // slowest remotes silently unprobed rather than merely unanswered.
    ProbeFixture fx({{.priority = 1}, {.priority = 2}, {.priority = 3}},
                    {},
                    Time::Duration::milliseconds(100));
    const auto got = fx.run(Time::Duration::milliseconds(150));

    EXPECT_EQ(got.size(), 3U) << "the wave outlived the window and was truncated";
    for (size_t i = 0; i < fx.servers.size(); ++i)
        EXPECT_EQ(fx.servers[i]->requests_received, 1U) << "server " << i << " never probed";
}

TEST(ProbeExchange, AnsweringEveryProbeEndsTheRunWithoutTheWindow)
{
    // A ten-second window that nothing waits for: all three servers answer, so
    // there is nothing left to wait for and the run ends with the last reply.
    // run() pumps for three seconds at most and requires the callback by then,
    // which only finishing ahead of the window satisfies.
    ProbeFixture fx({{.priority = 1}, {.priority = 2}, {.priority = 3}});
    const auto got = fx.run(Time::Duration::seconds(10));

    EXPECT_EQ(got.size(), 3U);
}

namespace {

//! One resolved address, shaped like what RemoteList::set_endpoint_range()
//! consumes, so a test can give a remote more than one address without
//! resolving anything.
struct FakeResolved
{
    openvpn_io::ip::udp::endpoint ep;

    const openvpn_io::ip::udp::endpoint &endpoint() const
    {
        return ep;
    }
};

} // namespace

namespace {

/**
 * @brief Check that the second wave follows the first wave's flags.
 *
 * The second wave is chosen from the first wave's replies, so each of them
 * must land inside @p grace or its remote counts as silent. Every probe is
 * answered, so a run ends on its last reply and a wide grace costs nothing.
 *
 * @param spacing the gap between two probe sends
 * @param grace   how long the prober waits on after a wave's first reply
 */
void check_second_wave_follows_the_flags(const Time::Duration &spacing, const Time::Duration &grace)
{
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // Three names, each with two addresses: the v4 loopback, which a wave
    // capped at three takes one of per remote, and the v6 one, which only a
    // second wave reaches. Both answer on the port the config names.
    constexpr std::array<std::uint16_t, 3> announce{oob::reply_flag_probe_more, oob::reply_flag_addrs_equal, 0};
    std::vector<std::unique_ptr<FakeProbeServer>> v4;
    std::vector<std::unique_ptr<FakeProbeServer>> v6;
    std::string cfg_text;
    for (size_t i = 0; i < 3; ++i)
    {
        auto s4 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
        s4->reply.flags = announce[i];
        s4->start();
        auto s6 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats, true, true, s4->port());
        s6->reply.flags = announce[i];
        s6->start();
        cfg_text += "remote 127.0.0.1 ";
        cfg_text += std::to_string(s4->port());
        cfg_text += " udp\n";
        v4.push_back(std::move(s4));
        v6.push_back(std::move(s6));
    }

    OptionList cfg;
    cfg.parse_from_config(cfg_text, nullptr);
    cfg.update_map();
    const RandomAPI::Ptr norng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, norng));
    const auto v4addr = openvpn_io::ip::make_address("127.0.0.1");
    const auto v6addr = openvpn_io::ip::make_address("::1");
    for (size_t i = 0; i < 3; ++i)
    {
        // the port here is ignored: get_endpoint() takes it from the config
        const std::vector<FakeResolved> resolved{{openvpn_io::ip::udp::endpoint(v4addr, 0)},
                                                 {openvpn_io::ip::udp::endpoint(v6addr, 0)}};
        rl->get_item(i)->set_endpoint_range(resolved, nullptr, 0);
    }

    // Wide for the same reason as the grace: it bounds the whole phase, and a
    // paced second wave that outlasts it rightly leaves its tail unsent.
    const auto window = Time::Duration::seconds(5);
    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       window,
                                                       spacing,
                                                       /*cap*/ 3,
                                                       grace);
    Collector cb;
    prober->start(&cb);
    pump_until_done(io_ctx, cb, std::chrono::seconds(10));
    for (auto &s : v4)
        s->stop();
    for (auto &s : v6)
        s->stop();
    prober->stop();
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    for (size_t i = 0; i < 3; ++i)
        EXPECT_EQ(v4[i]->requests_received, 1U) << "first wave, remote " << i;
    EXPECT_EQ(v6[0]->requests_received, 1U) << "probe_more: another server behind the same name";
    EXPECT_EQ(v6[1]->requests_received, 0U) << "addrs_equal: the same server a second way";
    EXPECT_EQ(v6[2]->requests_received, 1U) << "unflagged, and the budget stretched to it";
    EXPECT_EQ(cb.results.size(), 5U) << "every probe sent was answered";
}

} // namespace

TEST(ProbeExchange, TheSecondWaveFollowsTheFlags)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";
    check_second_wave_follows_the_flags(Time::Duration(), Time::Duration::seconds(5));
}

// Paced, the second wave is still going out when the first wave's cut-off
// comes due, so that timer has to be gone by the time the second wave starts.
// The grace must stay below the spacing for the cut-off to fall inside the
// second wave; both are wide so a loaded host still answers within the grace.
// A stall longer than the grace still fails it: scaling both further would
// buy more margin at three spacings of run time.
TEST(ProbeExchange, APacedSecondWaveIsSentInFull)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";
    check_second_wave_follows_the_flags(Time::Duration::milliseconds(300), Time::Duration::milliseconds(250));
}

TEST(ProbeExchange, ABlackholedFamilyIsRetriedOnTheOther)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";

    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // Two names, each with a v6 address that receives and never answers and a
    // v4 address that works -- a blackholed IPv6 path, as far as the client
    // can tell. The first wave goes to the v6 addresses and hears nothing.
    std::vector<std::unique_ptr<FakeProbeServer>> v4;
    std::vector<std::unique_ptr<FakeProbeServer>> v6;
    std::string cfg_text;
    for (size_t i = 0; i < 2; ++i)
    {
        auto s4 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
        s4->start();
        auto s6 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats, true, true, s4->port());
        s6->silent = true;
        s6->start();
        cfg_text += "remote 127.0.0.1 ";
        cfg_text += std::to_string(s4->port());
        cfg_text += " udp\n";
        v4.push_back(std::move(s4));
        v6.push_back(std::move(s6));
    }

    OptionList cfg;
    cfg.parse_from_config(cfg_text, nullptr);
    cfg.update_map();
    const RandomAPI::Ptr norng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, norng));
    const auto v4addr = openvpn_io::ip::make_address("127.0.0.1");
    const auto v6addr = openvpn_io::ip::make_address("::1");
    for (size_t i = 0; i < 2; ++i)
    {
        const std::vector<FakeResolved> resolved{{openvpn_io::ip::udp::endpoint(v6addr, 0)},
                                                 {openvpn_io::ip::udp::endpoint(v4addr, 0)}};
        rl->get_item(i)->set_endpoint_range(resolved, nullptr, 0);
    }

    // The blackholed wave waits the window out, so it sets the run time and
    // stays short. Both retries are answered, so the run ends on the second
    // reply and the grace can widen to the window that caps it anyway.
    const auto window = Time::Duration::milliseconds(300);
    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       window,
                                                       Time::Duration(),
                                                       /*cap*/ 2,
                                                       window);
    Collector cb;
    prober->start(&cb);
    pump_until_done(io_ctx, cb, std::chrono::seconds(5));
    for (auto &s : v4)
        s->stop();
    for (auto &s : v6)
        s->stop();
    prober->stop();
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    for (size_t i = 0; i < 2; ++i)
    {
        EXPECT_EQ(v6[i]->requests_received, 1U) << "the first wave went to v6, remote " << i;
        EXPECT_EQ(v4[i]->requests_received, 1U) << "and the retry to v4, remote " << i;
    }
    ASSERT_EQ(cb.results.size(), 2U) << "both remotes reachable after all";
    for (const auto &r : cb.results)
        EXPECT_FALSE(r.addr.is_ipv6());
}

TEST(ProbeExchange, StoppingMidWaveLeavesTheTailUnsent)
{
    // stop() during a paced wave must cancel the pacing timer, not fire the
    // callback, and not send what had not gone out yet.
    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    std::vector<std::unique_ptr<FakeProbeServer>> servers;
    std::string cfg_text;
    for (int i = 0; i < 3; ++i)
    {
        auto srv = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
        srv->start();
        cfg_text += "remote 127.0.0.1 ";
        cfg_text += std::to_string(srv->port());
        cfg_text += " udp\n";
        servers.push_back(std::move(srv));
    }
    OptionList cfg;
    cfg.parse_from_config(cfg_text, nullptr);
    cfg.update_map();
    const RandomAPI::Ptr norng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, norng));
    const IP::Addr local = IP::Addr::from_string("127.0.0.1");
    for (int i = 0; i < 3; ++i)
        rl->get_item(i)->set_ip_addr(local);

    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::milliseconds(300),
                                                       Time::Duration::milliseconds(200));
    Collector cb;
    prober->start(&cb); // sends the first probe, arms the gap before the second

    // Let the first probe land, then stop well inside the 200 ms gap. The
    // servers are closed before draining because the two that were never
    // probed still hold a receive, which would keep run() from returning.
    io_ctx.run_for(std::chrono::milliseconds(50));
    prober->stop();
    for (auto &s : servers)
        s->stop();
    io_ctx.run();

    EXPECT_FALSE(cb.done) << "stop() must not invoke the callback";
    EXPECT_EQ(servers[0]->requests_received, 1U) << "the first probe had already gone";
    EXPECT_EQ(servers[1]->requests_received, 0U) << "the tail must not be sent after stop()";
    EXPECT_EQ(servers[2]->requests_received, 0U);
}

// The second wave's grace runs from its own first reply. A first-wave server
// answering late, after its own wave was cut off, is not that reply.
TEST(ProbeExchange, ALateFirstWaveReplyDoesNotStartTheSecondWavesGrace)
{
    if (!ipv6_loopback_available())
        GTEST_SKIP() << "no IPv6 loopback on this host";

    openvpn_io::io_context io_ctx(1);
    Frame::Ptr frame(new Frame(Frame::Context(512, 2048, 512, 0, 16, BufAllocFlags::NO_FLAGS)));
    StrongRandomAPI::Ptr rng(new FakeSecureRand(0x33));
    Time time = Time::now();
    SessionStats::Ptr stats(new SessionStats());

    // Remote 0 answers at once on v4 with probe_more; its v6 address, which only
    // the second wave reaches, answers 250 ms after being asked. Remote 1
    // answers 100 ms late: after the first wave's 50 ms grace, but before
    // remote 0's v6 address does.
    auto a4 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
    a4->reply.flags = oob::reply_flag_probe_more;
    a4->start();
    auto a6 = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats, true, true, a4->port());
    a6->reply_delay = 250ms;
    a6->start();
    auto late = std::make_unique<FakeProbeServer>(io_ctx, make_plain_config(frame, rng, time), stats);
    late->reply_delay = 100ms;
    late->start();

    OptionList cfg;
    cfg.parse_from_config("remote 127.0.0.1 " + std::to_string(a4->port()) + " udp\n"
                              + "remote 127.0.0.1 " + std::to_string(late->port()) + " udp\n",
                          nullptr);
    cfg.update_map();
    const RandomAPI::Ptr norng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, norng));
    const auto v4addr = openvpn_io::ip::make_address("127.0.0.1");
    const auto v6addr = openvpn_io::ip::make_address("::1");
    const std::vector<FakeResolved> both{{openvpn_io::ip::udp::endpoint(v4addr, 0)},
                                         {openvpn_io::ip::udp::endpoint(v6addr, 0)}};
    rl->get_item(0)->set_endpoint_range(both, nullptr, 0);
    const std::vector<FakeResolved> v4only{{openvpn_io::ip::udp::endpoint(v4addr, 0)}};
    rl->get_item(1)->set_endpoint_range(v4only, nullptr, 0);

    // cap 2 against three addresses: the first wave takes one per remote.
    // Until a6 answers, the window alone bounds the second wave, and a6's reply
    // ends the run, so a wide window costs nothing and lets a stalled host
    // still hear it. Only the 50 ms grace has to stay short for the test to
    // catch a late first-wave reply starting the second wave's grace.
    const auto prober = std::make_shared<ServerProber>(io_ctx,
                                                       rl,
                                                       make_plain_config(frame, rng, time),
                                                       nullptr,
                                                       stats,
                                                       Time::Duration::seconds(5),
                                                       Time::Duration(),
                                                       /*cap*/ 2);
    Collector cb;
    prober->start(&cb);
    pump_until_done(io_ctx, cb, std::chrono::seconds(5));
    a4->stop();
    a6->stop();
    late->stop();
    prober->stop();
    io_ctx.run();

    ASSERT_TRUE(cb.done);
    EXPECT_EQ(a6->requests_received, 1U) << "probe_more sent the second wave to it";
    const bool heard_a6 = std::ranges::any_of(cb.results, [](const ServerProber::Result &r)
                                              { return r.remote_index == 0 && r.addr.is_ipv6(); });
    EXPECT_TRUE(heard_a6) << "its reply was the second wave's first";
}
