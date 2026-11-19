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

/**
 * @file
 * Ranking of server-probe results for best-server selection.
 *
 * Implements the server selection algorithm from the OpenVPN wire protocol
 * specification, so that any client picks the same server from the same
 * answers. Ordering:
 *
 *  1. Base order: responders by DNS-SRV priority (lower number first), then RTT
 *     (lower first), then original index -- so responders form per-priority
 *     runs, each pre-sorted by RTT. Priority is the primary key: a server
 *     announcing a lower priority number always outranks one announcing a
 *     higher number, regardless of latency. 0 is the default, so a higher
 *     number is a server asking to be deprioritised.
 *  2. Within each priority run: the "candidate band" is the set whose RTT is no
 *     more than an effective margin larger than that run's fastest member
 *     (`rtt - best <= margin`, so the fastest is always in); candidates are
 *     ordered by DNS-SRV (RFC 2782) weighted-random selection on their weight,
 *     and the non-candidates follow in RTT order.
 *  3. The margin is oob::effective_margin_ms(): the client's configured margin
 *     if it set one, else the max_latency_diff announced by the run's fastest
 *     remote -- the slower remotes' values are ignored, and among remotes tied
 *     for the lowest RTT the smallest of theirs applies. A margin of 0 admits
 *     only the fastest and whatever ties with it.
 *
 * A remote that resolved to several addresses is ranked by one representative,
 * since the RemoteList reorders at item granularity (an O3 specific). Its other
 * addresses are not discarded: to_reorder() hands them over in the same order
 * the representative was chosen by -- priority, then RTT -- so the fallback
 * within a remote follows the same rule as the ranking between remotes.
 * Non-responders are absent here and are placed last by
 * RemoteList::reorder_for_probe().
 */

#ifndef OPENVPN_CLIENT_PROBERANK_H
#define OPENVPN_CLIENT_PROBERANK_H

#include <cstdint>
#include <algorithm>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <openvpn/addr/ip.hpp>
#include <openvpn/time/time.hpp>
#include <openvpn/client/serverprober.hpp>
#include <openvpn/ssl/oob_probe.hpp>

namespace openvpn {

class ProbeRank
{
  public:
    struct Config
    {
        /**
         * client-configured latency margin in ms; unset means "use the
         * max_latency_diff announced by the fastest remote of the group"
         */
        std::optional<std::uint16_t> client_margin_ms;
    };

    /**
     * source of uniform-ish random for the RFC 2782 weighted step; returns a
     * non-negative value
     */
    using RandFunc = std::function<std::int64_t()>;

    //! a ranked entry: the winning (best) responding address of one remote
    using Result = ServerProber::Result;

    //! Rank with default tunables.
    static std::vector<Result> rank(const std::vector<ServerProber::Result> &results,
                                    const RandFunc &rng)
    {
        return rank(results, Config(), rng);
    }

    /**
     * @brief Rank probe results best-first (see file comment for the policy).
     * @param results the raw per-address probe results from ServerProber
     * @param cfg     ranking tunables (client latency margin)
     * @param rng     random source for the weighted-random step
     * @return one Result per responding remote, ordered best connection first
     */
    static std::vector<Result> rank(const std::vector<ServerProber::Result> &results,
                                    const Config &cfg,
                                    const RandFunc &rng)
    {
        // One representative per remote. A reply's probe_more flag says a name's
        // addresses are distinct servers, so they may announce different
        // priorities -- pick the representative the way servers are ranked
        // against each other, priority first, rather than by RTT alone.
        std::map<size_t, Result> best;
        for (const auto &r : results)
        {
            const auto [it, inserted] = best.try_emplace(r.remote_index, r);
            if (!inserted && ranks_ahead(r, it->second))
                it->second = r;
        }

        std::vector<Result> winners;
        winners.reserve(best.size());
        for (auto &kv : best)
            winners.push_back(kv.second);
        if (winners.size() <= 1)
            return winners;

        // base order: priority asc, then RTT asc, then remote index (deterministic)
        std::sort(winners.begin(), winners.end(), [](const Result &a, const Result &b)
                  {
                      if (a.reply.priority != b.reply.priority)
                          return a.reply.priority < b.reply.priority;
                      if (a.rtt != b.rtt)
                          return a.rtt < b.rtt;
                      return a.remote_index < b.remote_index; });

        // reorder each priority run by candidate-band + weighted-random
        std::vector<Result> out;
        out.reserve(winners.size());
        for (auto run_begin = winners.cbegin(); run_begin != winners.cend();)
        {
            const std::uint16_t priority = run_begin->reply.priority;
            const auto run_end = std::find_if(run_begin, winners.cend(), [priority](const Result &r)
                                              { return r.reply.priority != priority; });
            order_priority_run(std::span(run_begin, run_end), cfg.client_margin_ms, rng, out);
            run_begin = run_end;
        }
        return out;
    }

    /**
     * @brief Convert a ranking to the (item index, addresses best-first) pairs
     * RemoteList wants.
     *
     * A remote is ranked by one representative, but the connect loop falls back
     * through the others, so hand them over ordered the same way the
     * representative was picked: priority, then RTT. Addresses of that remote
     * which did not answer are not named here; RemoteList leaves them behind the
     * ones that did.
     *
     * @param winners  the ranked remotes, best first
     * @param results  every probe result, including the non-winning addresses
     */
    static std::vector<std::pair<size_t, std::vector<IP::Addr>>>
    to_reorder(const std::vector<Result> &winners, const std::vector<Result> &results)
    {
        std::vector<std::pair<size_t, std::vector<IP::Addr>>> out;
        out.reserve(winners.size());
        for (const auto &w : winners)
        {
            std::vector<const Result *> addrs;
            for (const auto &r : results)
                if (r.remote_index == w.remote_index)
                    addrs.push_back(&r);
            // Stable, so addresses of this remote tied on both priority and RTT
            // keep the order they were probed in. rank() keeps the first of
            // those as the remote's representative, and the representative is
            // what earned the remote its place, so it has to lead here too.
            std::ranges::stable_sort(addrs, [](const Result *a, const Result *b)
                                     { return ranks_ahead(*a, *b); });

            std::vector<IP::Addr> ordered;
            ordered.reserve(addrs.size());
            for (const Result *r : addrs)
                ordered.push_back(r->addr);
            out.emplace_back(w.remote_index, std::move(ordered));
        }
        return out;
    }

  private:
    /**
     * Order two results of the same remote the way servers are ranked against
     * each other: lower priority wins outright, then lower RTT.
     */
    static bool ranks_ahead(const Result &a, const Result &b)
    {
        if (a.reply.priority != b.reply.priority)
            return a.reply.priority < b.reply.priority;
        return a.rtt < b.rtt;
    }

    /**
     * Reorder one priority run @p run (already RTT-sorted) and append to
     * @p out: candidates (RTT within the band announced by the run's fastest)
     * first, ordered by weighted-random on weight; then non-candidates in RTT
     * order.
     */
    static void order_priority_run(const std::span<const Result> run,
                                   const std::optional<std::uint16_t> &client_margin,
                                   const RandFunc &rng,
                                   std::vector<Result> &out)
    {
        if (run.size() == 1)
        {
            out.push_back(run.front());
            return;
        }

        const Time::Duration best_rtt = run.front().rtt; // run is RTT-sorted

        // One band for the whole run, announced by its fastest member -- what the
        // slower ones advertise is ignored. When several tie for the lowest RTT
        // the smallest of their values applies, so the band cannot depend on the
        // order they were configured or resolved in.
        std::uint16_t announced = run.front().reply.max_latency_diff;
        for (const Result &tied : run.subspan(1))
        {
            if (tied.rtt != best_rtt)
                break;
            announced = std::min(announced, tied.reply.max_latency_diff);
        }
        const Time::Duration margin = Time::Duration::milliseconds(oob::effective_margin_ms(announced, client_margin));

        std::vector<Result> cand, non;
        for (const Result &r : run)
        {
            // "no more than max_latency_diff larger than the lowest RTT", so the
            // comparison includes the margin itself. That also keeps the run's
            // fastest a candidate when the band is 0: announcing 0 asks to be
            // compared on latency alone, not to be ranked behind a slower remote.
            if (r.rtt - best_rtt <= margin)
                cand.push_back(r);
            else
                non.push_back(r);
        }

        weighted_order(cand, rng);

        out.insert(out.end(), cand.begin(), cand.end());
        out.insert(out.end(), non.begin(), non.end());
    }

    /**
     * DNS-SRV (RFC 2782) weighted-random ordering of @p v in place: each position
     * is filled by a remaining entry chosen with probability proportional to its
     * weight. All-zero weights leave the (RTT) order unchanged. This is the
     * weighted step the specification sketches.
     */
    static void weighted_order(std::vector<Result> &v, const RandFunc &rng)
    {
        const size_t m = v.size();
        for (size_t pos = 0; pos + 1 < m; ++pos)
        {
            std::int64_t sum = 0;
            for (size_t k = pos; k < m; ++k)
                sum += v[k].reply.weight;
            size_t chosen = pos;
            if (sum > 0)
            {
                const std::int64_t r = rng() % sum; // uniform-ish in [0, sum)
                std::int64_t acc = 0;
                for (size_t k = pos; k < m; ++k)
                {
                    acc += v[k].reply.weight;
                    if (acc > r)
                    {
                        chosen = k;
                        break;
                    }
                }
            }
            // Move the chosen entry to pos and shift the ones it passed down by
            // one. Swapping instead would drop v[pos] into the chosen slot and
            // scramble the RTT order of the entries not yet placed, so failover
            // could try a slower remote before a faster one.
            if (chosen != pos)
            {
                const auto mid = v.begin() + static_cast<std::ptrdiff_t>(chosen);
                std::rotate(v.begin() + static_cast<std::ptrdiff_t>(pos), mid, mid + 1);
            }
        }
    }
};

} // namespace openvpn

#endif
