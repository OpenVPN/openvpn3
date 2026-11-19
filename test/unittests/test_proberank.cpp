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

// Tests for ProbeRank (ranking policy) and RemoteList::reorder_for_probe.
// The ranking policy follows the selection algorithm in the OpenVPN wire
// protocol specification: priority is primary, then a per-priority-group
// candidate latency band, then RFC 2782 weighted-random on weight.

#include "test_common.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include <openvpn/io/io.hpp>
#include <openvpn/addr/ip.hpp>
#include <openvpn/time/time.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/client/remotelist.hpp>
#include <openvpn/client/serverprober.hpp>
#include <openvpn/client/proberank.hpp>

using namespace openvpn;

namespace {

ServerProber::Result mk_result(size_t idx,
                               const std::string &ip,
                               unsigned short port,
                               unsigned int rtt_ms,
                               std::uint16_t priority,
                               std::uint16_t weight = 0,
                               std::uint16_t max_latency_diff = 0)
{
    ServerProber::Result r;
    r.remote_index = idx;
    r.addr = IP::Addr::from_string(ip);
    r.port = port;
    r.rtt = Time::Duration::milliseconds(rtt_ms);
    r.reply.priority = priority;
    r.reply.weight = weight;
    r.reply.max_latency_diff = max_latency_diff;
    return r;
}

// minimal element mimicking an asio resolver result entry for set_endpoint_range
struct FakeEP
{
    openvpn_io::ip::udp::endpoint ep;
    const openvpn_io::ip::udp::endpoint &endpoint() const
    {
        return ep;
    }
};

FakeEP fake_ep(const std::string &ip, unsigned short port)
{
    return FakeEP{openvpn_io::ip::udp::endpoint(openvpn_io::ip::make_address(ip), port)};
}

// an RNG stub returning a fixed value (weighted_order calls it once per position;
// for a two-candidate run that is a single call)
ProbeRank::RandFunc const_rng(std::int64_t v)
{
    return [v]() -> std::int64_t
    { return v; };
}

} // namespace

TEST(ProbeRank, EmptyAndSingle)
{
    EXPECT_TRUE(ProbeRank::rank({}, const_rng(0)).empty());

    auto one = ProbeRank::rank({mk_result(0, "10.0.0.1", 1194, 20, 1)}, const_rng(0));
    ASSERT_EQ(one.size(), 1u);
    EXPECT_EQ(one[0].remote_index, 0u);
}

TEST(ProbeRank, PriorityIsPrimaryEvenOverHugeRtt)
{
    // B has the better (lower) DNS-SRV priority though it is far slower; priority
    // is the primary key, so B ranks first (matches C oob_probe_result_compare)
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 9),
                                 mk_result(1, "10.0.0.2", 1194, 500, /*prio*/ 1),
                             },
                             const_rng(0));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 1u); // priority 1
    EXPECT_EQ(w[1].remote_index, 0u); // priority 9
}

TEST(ProbeRank, WithinPriorityRttOrders)
{
    // same priority: fastest first; the slow one is outside the band and follows
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 200, /*prio*/ 1),
                                 mk_result(1, "10.0.0.2", 1194, 10, /*prio*/ 1),
                             },
                             const_rng(0));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 1u); // 10ms
    EXPECT_EQ(w[1].remote_index, 0u); // 200ms
}

TEST(ProbeRank, WeightedRandomAmongCandidates)
{
    // same priority, both within the 10ms band they advertise (rtt 20 & 25); the
    // weighted-random step selects proportional to weight. remote1 has weight 90
    // of a total 100, so an rng value of 50 lands on it.
    const std::vector<ServerProber::Result> results{
        mk_result(0, "10.0.0.1", 1194, 20, /*prio*/ 1, /*weight*/ 10, /*mld*/ 10),
        mk_result(1, "10.0.0.2", 1194, 25, /*prio*/ 1, /*weight*/ 90, /*mld*/ 10),
    };
    // rng=50 -> cumulative weight passes 50 at remote1 (weight 90) -> remote1 first
    auto hi = ProbeRank::rank(results, const_rng(50));
    ASSERT_EQ(hi.size(), 2u);
    EXPECT_EQ(hi[0].remote_index, 1u);
    EXPECT_EQ(hi[1].remote_index, 0u);
    // rng=5 -> cumulative weight passes 5 at remote0 (weight 10) -> remote0 first
    auto lo = ProbeRank::rank(results, const_rng(5));
    ASSERT_EQ(lo.size(), 2u);
    EXPECT_EQ(lo[0].remote_index, 0u);
    EXPECT_EQ(lo[1].remote_index, 1u);
}

TEST(ProbeRank, AWeightedPickLeavesTheRestInRttOrder)
{
    // A and B carry no weight, C carries all of it, and all three sit inside the
    // band. Once C is drawn the two left behind must still be in RTT order: a
    // swap would put B ahead of the faster A, so failover would try the slower
    // one first.
    const std::vector<ServerProber::Result> results{
        mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 10),
        mk_result(1, "10.0.0.2", 1194, 12, /*prio*/ 1, /*weight*/ 0, /*mld*/ 10),
        mk_result(2, "10.0.0.3", 1194, 14, /*prio*/ 1, /*weight*/ 5, /*mld*/ 10),
    };
    const auto w = ProbeRank::rank(results, const_rng(0));
    ASSERT_EQ(w.size(), 3u);
    EXPECT_EQ(w[0].remote_index, 2u); // holds every unit of weight
    EXPECT_EQ(w[1].remote_index, 0u); // 10ms, still ahead of
    EXPECT_EQ(w[2].remote_index, 1u); // 12ms
}

TEST(ProbeRank, TheFastestAnnouncesTheBandForEveryone)
{
    // same priority; A is fastest at 10ms and announces a narrow 2ms band. B at
    // 15ms announces 100ms, but a slower remote's value is ignored -- the band is
    // A's 2ms, B is 5ms behind, so B is NOT a candidate and cannot be floated
    // past A by its weight.
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 2),
                                 mk_result(1, "10.0.0.2", 1194, 15, /*prio*/ 1, /*weight*/ 99, /*mld*/ 100),
                             },
                             const_rng(50));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 0u); // out of A's band, so weight never applies
    EXPECT_EQ(w[1].remote_index, 1u);
}

TEST(ProbeRank, TiedFastestContributeTheirSmallestBand)
{
    // A and B tie for the lowest RTT announcing 10ms and 2ms. The smallest of the
    // tied values governs, so the band is 2ms and C -- 5ms back -- is out. Fed in
    // both orders to show the band does not depend on configured/resolved order.
    const auto rank_both_ways = [](bool a_first)
    {
        std::vector<ServerProber::Result> r{
            mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 10),
            mk_result(1, "10.0.0.2", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 2),
            mk_result(2, "10.0.0.3", 1194, 15, /*prio*/ 1, /*weight*/ 99, /*mld*/ 100),
        };
        if (!a_first)
            std::swap(r[0], r[1]);
        return ProbeRank::rank(r, const_rng(50));
    };

    for (const bool a_first : {true, false})
    {
        auto w = rank_both_ways(a_first);
        ASSERT_EQ(w.size(), 3u);
        EXPECT_EQ(w[2].remote_index, 2u) << "C must stay a non-candidate, a_first=" << a_first;
    }
}

TEST(ProbeRank, ClientMarginIsAuthoritative)
{
    // same priority; A at 10ms, B at 50ms with weight 99. Under the 10ms band both
    // advertise, B is out of band -> A first. With an explicit client margin of
    // 100ms B becomes a candidate and the weighted step (rng=50, weights 0/99)
    // puts B first, proving the client margin overrides what a server advertises.
    const std::vector<ServerProber::Result> results{
        mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 10),
        mk_result(1, "10.0.0.2", 1194, 50, /*prio*/ 1, /*weight*/ 99, /*mld*/ 10),
    };
    auto def = ProbeRank::rank(results, ProbeRank::Config{/*client_margin_ms=*/std::nullopt}, const_rng(50));
    ASSERT_EQ(def.size(), 2u);
    EXPECT_EQ(def[0].remote_index, 0u); // B out of band under the advertised 10ms

    auto wide = ProbeRank::rank(results, ProbeRank::Config{/*client_margin_ms=*/100}, const_rng(50));
    ASSERT_EQ(wide.size(), 2u);
    EXPECT_EQ(wide[0].remote_index, 1u); // B now a candidate, weighted to the front
}

TEST(ProbeRank, AdvertisedZeroMarginAdmitsOnlyTheFastest)
{
    // max_latency_diff 0 means "pick only the lowest-latency server", so B's
    // weight cannot float it past A across a 2ms gap...
    auto strict = ProbeRank::rank({
                                      mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 0),
                                      mk_result(1, "10.0.0.2", 1194, 12, /*prio*/ 1, /*weight*/ 99, /*mld*/ 0),
                                  },
                                  const_rng(50));
    ASSERT_EQ(strict.size(), 2u);
    EXPECT_EQ(strict[0].remote_index, 0u);

    // ... while the same pair advertising a 10ms band makes B a candidate, and
    // its weight (99 of 99) wins the weighted-random step.
    auto banded = ProbeRank::rank({
                                      mk_result(0, "10.0.0.1", 1194, 10, /*prio*/ 1, /*weight*/ 0, /*mld*/ 10),
                                      mk_result(1, "10.0.0.2", 1194, 12, /*prio*/ 1, /*weight*/ 99, /*mld*/ 10),
                                  },
                                  const_rng(50));
    ASSERT_EQ(banded.size(), 2u);
    EXPECT_EQ(banded[0].remote_index, 1u);
}

TEST(ProbeRank, ZeroMarginKeepsTheFastestACandidate)
{
    // A announces 0, so it is not asking to be compared on weight -- but it is
    // the fastest, so it must not be ranked behind B. B's own 100ms is ignored;
    // the band is A's 0, which the 50ms gap exceeds. Had the gap<=margin test
    // excluded A from its own band, B would lead.
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 50, /*prio*/ 1, /*weight*/ 0, /*mld*/ 0),
                                 mk_result(1, "10.0.0.2", 1194, 100, /*prio*/ 1, /*weight*/ 0, /*mld*/ 100),
                             },
                             const_rng(0));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 0u);
}

TEST(ProbeRank, ZeroMarginStillWeightsExactTies)
{
    // Tied at the fastest RTT, both gaps are 0, so both are candidates even at
    // margin 0 and weight decides between them.
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 20, /*prio*/ 1, /*weight*/ 1, /*mld*/ 0),
                                 mk_result(1, "10.0.0.2", 1194, 20, /*prio*/ 1, /*weight*/ 1000, /*mld*/ 0),
                             },
                             const_rng(500)); // lands in the weight-1000 slice
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 1u);
}

TEST(ProbeRank, MarginBoundaryIsInclusive)
{
    // Exactly its advertised margin behind the fastest is still "no more than
    // max_latency_diff larger than the lowest RTT".
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 20, /*prio*/ 1, /*weight*/ 1, /*mld*/ 10),
                                 mk_result(1, "10.0.0.2", 1194, 30, /*prio*/ 1, /*weight*/ 1000, /*mld*/ 10),
                             },
                             const_rng(500));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 1u); // 10ms behind, in band, wins on weight
}

TEST(ProbeRank, RemoteIsRepresentedByItsLowestPriorityAddress)
{
    // One name, two addresses that answered as distinct servers (probe_more):
    // .2 is faster but deprioritised, .1 is slower at priority 0. Priority beats
    // latency between servers, so .1 must represent the remote -- picking the
    // representative by RTT alone would bury a priority-0 server.
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 50, /*prio*/ 0),
                                 mk_result(0, "10.0.0.2", 1194, 10, /*prio*/ 20),
                                 mk_result(1, "10.0.1.1", 1194, 20, /*prio*/ 10),
                             },
                             const_rng(0));
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].remote_index, 0u);
    EXPECT_EQ(w[0].addr.to_string(), "10.0.0.1"); // priority 0 wins over 10ms
    EXPECT_EQ(w[1].remote_index, 1u);
}

TEST(ProbeRank, KeepsBestAddressPerRemote)
{
    // remote 0 answered from two addresses; keep the faster one
    auto w = ProbeRank::rank({
                                 mk_result(0, "10.0.0.1", 1194, 50, 1),
                                 mk_result(0, "10.0.0.9", 1194, 10, 1),
                                 mk_result(1, "10.0.0.2", 1194, 40, 1),
                             },
                             const_rng(0));
    ASSERT_EQ(w.size(), 2u);
    // remote 0 wins (10ms), and its chosen address is the faster one
    EXPECT_EQ(w[0].remote_index, 0u);
    EXPECT_EQ(w[0].addr.to_string(), "10.0.0.9");
}

namespace {

// Build a 3-remote list; item 2 resolves to two addresses.
RemoteList::Ptr make_three_remote_list()
{
    OptionList cfg;
    cfg.parse_from_config(
        "remote 10.0.0.1 1111 udp\n"
        "remote 10.0.0.2 2222 udp\n"
        "remote 10.0.0.3 3333 udp\n",
        nullptr);
    cfg.update_map();
    const RandomAPI::Ptr rng;
    RemoteList::Ptr rl(new RemoteList(cfg, "", 0, nullptr, rng));

    rl->get_item(0)->set_ip_addr(IP::Addr::from_string("10.0.0.1"));
    rl->get_item(1)->set_ip_addr(IP::Addr::from_string("10.0.0.2"));
    std::vector<FakeEP> range{fake_ep("10.0.0.3", 3333), fake_ep("10.0.0.30", 3333)};
    rl->get_item(2)->set_endpoint_range(range, nullptr, 0);
    return rl;
}

} // namespace

// The reorder tests are deliberately small: infer analyses each test body as
// one procedure, and a body with this much branching sends it into a state
// explosion it never recovers from (an hour and 20 GB on one file).
TEST(RemoteListReorder, WinnerLeadsWithItsWinningAddressFirst)
{
    // probe ranked remote 2 first (via its second address 10.0.0.30), then
    // remote 0; remote 1 did not respond
    RemoteList::Ptr rl = make_three_remote_list();
    ASSERT_EQ(rl->size(), 3u);
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30")}},
        {0, {IP::Addr::from_string("10.0.0.1")}},
    };
    rl->reorder_for_probe(ranking);

    // winner first, with the winning address floated to the front
    EXPECT_EQ(rl->get_item(0)->server_port, "3333");
    EXPECT_EQ(rl->get_item(0)->res_addr_list->at(0)->addr.to_string(), "10.0.0.30");
}

TEST(RemoteListReorder, AnAddressTheRankingDoesNotNameFollows)
{
    RemoteList::Ptr rl = make_three_remote_list();
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30")}},
        {0, {IP::Addr::from_string("10.0.0.1")}},
    };
    rl->reorder_for_probe(ranking);

    // 10.0.0.3 answered no probe, so the ranking does not name it: it follows
    EXPECT_EQ(rl->get_item(0)->res_addr_list->at(1)->addr.to_string(), "10.0.0.3");
}

TEST(RemoteListReorder, SecondRankedThenTheNonresponder)
{
    RemoteList::Ptr rl = make_three_remote_list();
    ASSERT_EQ(rl->size(), 3u);
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30")}},
        {0, {IP::Addr::from_string("10.0.0.1")}},
    };
    rl->reorder_for_probe(ranking);

    EXPECT_EQ(rl->get_item(1)->server_port, "1111"); // second-ranked next
    EXPECT_EQ(rl->get_item(2)->server_port, "2222"); // non-responder last
}

TEST(RemoteListReorder, SecondRankedKeepsItsAnsweringAddressFirst)
{
    RemoteList::Ptr rl = make_three_remote_list();
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30")}},
        {0, {IP::Addr::from_string("10.0.0.1")}},
    };
    rl->reorder_for_probe(ranking);

    EXPECT_EQ(rl->get_item(1)->res_addr_list->at(0)->addr.to_string(), "10.0.0.1");
}

TEST(RemoteListReorder, ItemAddressesKeepAllEntries)
{
    // remote 2 resolved to 10.0.0.3 then 10.0.0.30; the probe found the second
    // one faster, so the ranking names them fastest-first and the resolved list
    // is rebuilt in that order -- the connect loop falls back best-first too.
    RemoteList::Ptr rl = make_three_remote_list();
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30"), IP::Addr::from_string("10.0.0.3")}},
    };
    rl->reorder_for_probe(ranking);

    EXPECT_EQ(rl->get_item(0)->server_port, "3333");
    EXPECT_EQ(rl->get_item(0)->res_addr_list->size(), 2u);
}

TEST(RemoteListReorder, ItemAddressesFollowTheRankedOrder)
{
    RemoteList::Ptr rl = make_three_remote_list();
    const std::vector<std::pair<size_t, std::vector<IP::Addr>>> ranking{
        {2, {IP::Addr::from_string("10.0.0.30"), IP::Addr::from_string("10.0.0.3")}},
    };
    rl->reorder_for_probe(ranking);

    EXPECT_EQ(rl->get_item(0)->res_addr_list->at(0)->addr.to_string(), "10.0.0.30");
    EXPECT_EQ(rl->get_item(0)->res_addr_list->at(1)->addr.to_string(), "10.0.0.3");
}

TEST(ProbeRank, ToReorderOrdersARemoteAddressesByRtt)
{
    // one remote, three probed addresses: the ranking keeps the fastest as the
    // remote's score and hands the rest over in RTT order behind it
    const std::vector<ServerProber::Result> results{
        mk_result(0, "10.0.0.1", 1194, 90, /*prio*/ 1),
        mk_result(0, "10.0.0.2", 1194, 25, /*prio*/ 1),
        mk_result(0, "10.0.0.3", 1194, 40, /*prio*/ 1),
    };
    const auto winners = ProbeRank::rank(results, const_rng(0));
    ASSERT_EQ(winners.size(), 1u);
    EXPECT_EQ(winners[0].addr.to_string(), "10.0.0.2"); // ranked by its best

    const auto reorder = ProbeRank::to_reorder(winners, results);
    ASSERT_EQ(reorder.size(), 1u);
    ASSERT_EQ(reorder[0].second.size(), 3u);
    EXPECT_EQ(reorder[0].second[0].to_string(), "10.0.0.2"); // 25ms
    EXPECT_EQ(reorder[0].second[1].to_string(), "10.0.0.3"); // 40ms
    EXPECT_EQ(reorder[0].second[2].to_string(), "10.0.0.1"); // 90ms
}

TEST(RemoteListReorder, EmptyRankingIsNoop)
{
    RemoteList::Ptr rl = make_three_remote_list();
    rl->reorder_for_probe({});
    ASSERT_EQ(rl->size(), 3u);
    EXPECT_EQ(rl->get_item(0)->server_port, "1111");
    EXPECT_EQ(rl->get_item(1)->server_port, "2222");
    EXPECT_EQ(rl->get_item(2)->server_port, "3333");
}
