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
 * Out-of-band server latency probing for best-server selection.
 *
 * Before the client connects, ServerProber sends a probe request (wrapped with the
 * configured control-channel protection) to every already-resolved remote
 * endpoint, waits asynchronously for the replies, and reports each responding
 * server together with its measured round-trip time. A caller (the connect
 * loop) then reorders the remote list by latency/priority.
 *
 * The wait ends as soon as there is nothing left to learn: when every probe has
 * been answered, or shortly after the first reply, whichever comes first, and
 * at the configured window if nothing answers at all.
 *
 * Socket model: one native UDP socket *per address family*, each socket_protect'd,
 * with the source port bound implicitly by the first send. The sockets are held for
 * the prober's lifetime and can be released (release_socket) so the *winning*
 * remote's socket is adopted as the connection socket for the handshake shortcut,
 * with no rebind (that adoption is a later task).
 */

#ifndef OPENVPN_CLIENT_SERVERPROBER_H
#define OPENVPN_CLIENT_SERVERPROBER_H

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <ratio>
#include <set>
#include <memory>
#include <utility>
#include <vector>

#include <openvpn/io/io.hpp>

#include <openvpn/common/platform.hpp>

#ifdef OPENVPN_PLATFORM_WIN
#include <windows.h>
#include <timeapi.h> // for timeBeginPeriod()
#endif
#include <openvpn/addr/ip.hpp>
#include <openvpn/buffer/buffer.hpp>
#include <openvpn/log/sessionstats.hpp>
#include <openvpn/time/time.hpp>
#include <openvpn/time/asiotimer.hpp>
#include <openvpn/client/remotelist.hpp>
#include <openvpn/transport/socket_protect.hpp>
#include <openvpn/ssl/proto.hpp>
#include <openvpn/ssl/oob_probe.hpp>

namespace openvpn {

class ServerProber : public std::enable_shared_from_this<ServerProber>
{
  public:
    using UDPSocket = openvpn_io::ip::udp::socket;
    using UDPEndpoint = openvpn_io::ip::udp::endpoint;

    //! One responding server, with its measured latency and advertised parameters.
    struct Result
    {
        size_t remote_index = 0; //!< index of the remote in the RemoteList
        IP::Addr addr;           //!< the address that answered
        unsigned short port = 0; //!< the port that answered
        Time::Duration rtt;      //!< measured probe round-trip time
        oob::ProbeReply reply;   //!< priority / weight / connect_lifetime / flags
    };

    struct NotifyCallback
    {
        virtual ~NotifyCallback() = default;
        //! called once when the probe phase ends, with every reply collected
        virtual void server_probe_done(std::vector<Result> results) = 0;
    };

    /**
     * @brief Construct a prober for the already-resolved remotes in @p remote_list_arg.
     *
     * Opens no socket and sends nothing; call start() to probe.
     *
     * @param io_context_arg     the context the probing runs on
     * @param remote_list_arg    the remotes to probe, already resolved
     * @param proto_config_arg   the control-channel protection probes are
     *                           wrapped with, as a real session would use
     * @param socket_protect_arg applied to each socket opened, or nullptr
     * @param stats_arg          where socket and protocol errors are counted
     * @param probe_window_arg   the ceiling on the probe phase as a whole, not
     *                           on each wave; a run normally ends at the
     *                           earlier cut-off, see default_reply_grace_ms
     * @param probe_spacing_arg  the gap between two probe sends; zero or less
     *                           puts the whole wave on the wire at once
     * @param probe_cap_arg      the ceiling on each wave. A constructor
     *                           argument so a test can reach the behaviour
     *                           above the ceiling without standing up 32
     *                           servers; production has no reason to pass it.
     */
    ServerProber(openvpn_io::io_context &io_context_arg,
                 RemoteList::Ptr remote_list_arg,
                 ProtoContext::ProtoConfig::Ptr proto_config_arg,
                 SocketProtect *socket_protect_arg,
                 SessionStats::Ptr stats_arg,
                 const Time::Duration &probe_window_arg,
                 const Time::Duration &probe_spacing_arg = Time::Duration::milliseconds(default_probe_spacing_ms),
                 const size_t probe_cap_arg = max_probes_per_wave)
        : io_context(io_context_arg),
          remote_list(std::move(remote_list_arg)),
          proto_config(std::move(proto_config_arg)),
          socket_protect(socket_protect_arg),
          stats(std::move(stats_arg)),
          probe_window(probe_window_arg),
          probe_spacing(probe_spacing_arg),
          probe_cap(probe_cap_arg),
          timer(io_context_arg),
          pace_timer(io_context_arg),
          probe_wrap(proto_config, stats)
    {
    }

    //! Cancels any in-flight probe; see stop().
    ~ServerProber()
    {
        stop();
    }

    /**
     * @brief Begin probing. @p cb->server_probe_done() fires exactly once: when
     * the last outstanding probe is answered, at the cut-off that the first
     * reply brings forward, at the probe window if nothing answers, or
     * immediately if there is nothing to probe.
     */
    void start(NotifyCallback *cb)
    {
        notify_callback = cb;

        per_remote = gather_per_remote();
        const std::vector<Target> targets = select_first_wave(per_remote, probe_cap);
        if (targets.empty())
        {
            finish();
            return;
        }

        probed = targets;   // what a second wave must not send to again
        send_wave(targets); // the wait starts once the last probe is away
    }

    //! Cancel probing without invoking the callback. Sockets stay open (transferable).
    void stop()
    {
        if (halt)
            return;
        halt = true;
        openvpn_io::error_code ec;
        timer.cancel();
        pace_timer.cancel();
        resolution.reset();
        if (sock_v4)
            sock_v4->cancel(ec);
        if (sock_v6)
            sock_v6->cancel(ec);
    }

    /**
     * @brief Hand off the probe socket for an address family so it can be adopted
     * as the connection socket (source port preserved, no rebind).
     *
     * The adopting transport must be its only reader, so anything we still have
     * armed on it is cancelled. Nothing of ours re-arms behind that: queue_recv()
     * looks the socket up by family, and it is gone once moved out.
     *
     * @return the socket, or nullptr if none was opened for that family
     */
    std::unique_ptr<UDPSocket> release_socket(const IP::Addr::Version v)
    {
        if (v == IP::Addr::Version::UNSPEC)
            return nullptr;

        std::unique_ptr<UDPSocket> &slot = (v == IP::Addr::Version::V4) ? sock_v4 : sock_v6;
        if (slot)
        {
            openvpn_io::error_code ec;
            slot->cancel(ec);
        }
        return std::move(slot);
    }

    /**
     * @brief Time elapsed since @p start, as the Time::Duration the ranking uses.
     *
     * The monotonic clock rather than Time::now(), which reads GetTickCount64
     * on Windows and so steps in ~15.6 ms -- coarser than the ranking it feeds.
     *
     * @param start when the probe was sent
     * @return the interval since then, to the nearest 1/1024 s
     */
    static Time::Duration elapsed_since(const std::chrono::steady_clock::time_point start)
    {
        return elapsed_between(start, std::chrono::steady_clock::now());
    }

    /**
     * @brief The interval between two monotonic instants, as a Time::Duration.
     *
     * @param start the earlier instant
     * @param end   the later one
     * @return the interval, to the nearest 1/1024 s; zero if @p end precedes
     *         @p start, which a Time::Duration cannot express
     */
    static Time::Duration elapsed_between(const std::chrono::steady_clock::time_point start,
                                          const std::chrono::steady_clock::time_point end)
    {
        // Time::Duration counts 1/1024 s; round to nearest rather than truncate.
        using binary_ms = std::chrono::duration<std::int64_t, std::ratio<1, 1024>>;
        const auto ticks = std::chrono::round<binary_ms>(end - start).count();
        return Time::Duration::binary_ms(static_cast<Time::type>(std::max<std::int64_t>(ticks, 0)));
    }

    struct Target
    {
        size_t index;
        UDPEndpoint ep;
    };

    /**
     * Probe ceiling for a single wave. The specification suggests probing every
     * resolved address only while there are few of them ("a small number like
     * 32") and one probe per remote above that; it does not fix the number.
     * The same ceiling bounds each later wave, so no configuration turns
     * probing into an unbounded burst.
     */
    static constexpr size_t max_probes_per_wave = 32;

    /**
     * Default gap between two probe sends, in ms.
     *
     * Not a specification requirement; it exists so a wave does not arrive as
     * one burst. What drops bursts is not scan detection, which works over
     * seconds and is indifferent to this, but the new-flow rate limiting in
     * CGNAT, conntrack tables and cloud egress, which is a token bucket and
     * very much is not -- and a dropped probe is indistinguishable from a
     * server that never answered, so a rate-limited client would quietly rank
     * healthy remotes as dead. At this gap a full wave takes about 160 ms.
     */
    static constexpr unsigned int default_probe_spacing_ms = 5;

    /**
     * How much longer to wait once a reply has arrived, in ms.
     *
     * The grace starts at whichever happened last: the final probe going out,
     * or the first reply coming back. Whatever has not answered by the end of
     * it is at least this much slower than something that has, and the ranking
     * is decided in milliseconds, so waiting on it buys nothing and delays the
     * connection.
     *
     * The window remains the ceiling, for the case where nothing answers.
     */
    static constexpr unsigned int default_reply_grace_ms = 50;

    //! The first wave and at most one more, however many replies ask for it.
    static constexpr size_t max_waves = 2;

    /**
     * @brief When to close the probe phase, as a delay from the last probe sent.
     *
     * Waiting out the whole window every time charges the connect path the
     * difference between the slowest server we would have accepted and the one
     * we are actually going to pick -- on a healthy network, nearly all of it.
     * Once something has answered, the rest get the grace period and no more.
     *
     * @param first_reply how long after the last probe the first reply arrived;
     *                    zero if it beat the last probe out, unset if nothing
     *                    has answered yet
     * @param window      the ceiling, also measured from the last probe sent
     * @return the delay, from the last probe, at which to stop waiting
     */
    static Time::Duration reply_cutoff(const std::optional<Time::Duration> &first_reply,
                                       const Time::Duration &window)
    {
        if (!first_reply)
            return window;
        return std::min(*first_reply + Time::Duration::milliseconds(default_reply_grace_ms), window);
    }

    /**
     * Pick the first wave of probe targets from each remote's addresses.
     *
     * While there are few addresses in total, probe every one of them. Above
     * that, fall back to one probe per remote: the address the resolver put
     * first, because getaddrinfo has already applied RFC 6724 and the local
     * policy table and so knows more than we do about which family to prefer,
     * and the remotes in configuration order, that order being the user's own
     * statement of preference. Either way the wave is capped at
     * max_probes_per_wave.
     *
     * Addresses left unprobed here are not discarded; they are what a later
     * wave draws on once the replies say which are worth a packet.
     *
     * Note that the specification treats 32 as the threshold between the two
     * strategies rather than as a ceiling: above it, it has the client send
     * one probe to each remote, however many remotes there are. We cap the
     * wave instead, so a configuration with more than max_probes_per_wave
     * remotes leaves the remainder unprobed, and they fall behind every
     * remote that answered. No later wave reaches them either, since the
     * second wave keys off replies and the family retry off addresses already
     * probed. The specification's governing sentence is that a client "should
     * try to limit its probes to a reasonable amount", and a bound that does
     * not grow with the configuration is how we read that; it also costs
     * nothing a client without probing would have had, those remotes keeping
     * the configuration order they would have been tried in anyway.
     *
     * @param per_remote every remote's resolved endpoints, indexed by remote
     *                   index; a remote with nothing to probe is an empty entry
     * @param cap        the ceiling, defaulting to max_probes_per_wave
     * @return the targets to probe, never more than @p cap
     */
    static std::vector<Target> select_first_wave(const std::vector<std::vector<Target>> &per_remote,
                                                 const size_t cap = max_probes_per_wave)
    {
        size_t total = 0;
        for (const auto &addrs : per_remote)
            total += addrs.size();

        std::vector<Target> out;
        if (total <= cap)
        {
            out.reserve(total);
            for (const auto &addrs : per_remote)
                out.insert(out.end(), addrs.begin(), addrs.end());
            return out;
        }

        out.reserve(std::min(per_remote.size(), cap));
        for (const auto &addrs : per_remote)
        {
            if (out.size() >= cap)
                break;
            if (!addrs.empty())
                out.push_back(addrs.front());
        }
        return out;
    }

    /**
     * Pick the addresses worth a second probe, once the first wave has spoken.
     *
     * Only a reply says anything about a remote's other addresses, so only the
     * remotes that answered are considered here; a silent one tells us nothing
     * and gets nothing. What its reply says decides:
     *
     * - addrs_equal: its addresses are one server reached several ways, so
     *   another probe would measure the same thing twice. Never sent.
     * - probe_more: its addresses are distinct servers with their own priority
     *   and weight, so how the one address we happened to pick ranked says
     *   nothing about the others. Probed whatever that rank was. This departs
     *   from the specification's "for the best remotes so far", which is the
     *   right rule for finding a better path to a known server and the wrong
     *   one for finding a server we have not seen.
     * - neither: unknown, so path diversity is all there is to gain. Worth a
     *   packet only while the budget lasts, and so taken last.
     *
     * Those two groups are each walked best-ranked first, which, with the cap,
     * is what keeps the leaders ahead of the rest.
     *
     * @param per_remote every remote's resolved endpoints, indexed by remote
     *                   index; a remote with nothing to probe is an empty entry
     * @param ranked     the replies the first wave collected, best first
     * @param probed     what the first wave already sent to
     * @param cap        the ceiling, defaulting to max_probes_per_wave
     * @return the targets to probe, never more than @p cap
     */
    static std::vector<Target> select_second_wave(const std::vector<std::vector<Target>> &per_remote,
                                                  const std::vector<Result> &ranked,
                                                  const std::vector<Target> &probed,
                                                  const size_t cap = max_probes_per_wave)
    {
        const auto has_flag = [](const Result &r, const std::uint16_t flag)
        { return (r.reply.flags & flag) != 0; };

        const auto sent = endpoints_of(probed);

        std::vector<Target> out;
        std::vector<bool> taken(per_remote.size()); // a remote may have answered on more than one address
        // probe_more first, then the rest: two passes over the same order
        for (const bool flagged : {true, false})
        {
            for (const auto &r : ranked)
            {
                if (has_flag(r, oob::reply_flag_addrs_equal))
                    continue;
                if (has_flag(r, oob::reply_flag_probe_more) != flagged)
                    continue;
                if (r.remote_index >= per_remote.size() || taken[r.remote_index])
                    continue;
                taken[r.remote_index] = true;
                for (const Target &target : per_remote[r.remote_index])
                {
                    if (out.size() >= cap)
                        return out;
                    if (!sent.contains(target.ep))
                        out.push_back(target);
                }
            }
        }
        return out;
    }

    /**
     * Pick the remotes worth retrying on their other address family.
     *
     * Blackholed IPv6 resolves, routes and drops everything, and RFC 6724 puts
     * it first for every name. Above the ceiling each remote is probed on one
     * family only, so every probe is lost, nothing is reported, the list is
     * left unordered, and the connect loop then waits out a handshake timeout
     * per remote on the dead family. Below the ceiling every address is probed
     * and this cannot happen.
     *
     * A family probed with no reply at all is written off, and each remote
     * probed there is retried at its first address in a surviving family, one
     * address each. One reply clears a family; a family never probed is
     * untried rather than dead, so nothing is retried when nothing answers.
     *
     * @param per_remote every remote's resolved endpoints, indexed by remote
     *                   index; a remote with nothing to probe is an empty entry
     * @param replies    what has answered so far
     * @param probed     what has been sent to
     * @param cap        the ceiling, defaulting to max_probes_per_wave
     * @return the targets to probe, never more than @p cap
     */
    static std::vector<Target> select_family_retry(const std::vector<std::vector<Target>> &per_remote,
                                                   const std::vector<Result> &replies,
                                                   const std::vector<Target> &probed,
                                                   const size_t cap = max_probes_per_wave)
    {
        const auto is_v4 = [](const Target &target)
        { return target.ep.address().is_v4(); };
        const auto is_v6 = [](const Target &target)
        { return target.ep.address().is_v6(); };
        const auto heard_on_v4 = [](const Result &r)
        { return !r.addr.is_ipv6(); }; // anything not v6 counts as v4, as before
        const auto heard_on_v6 = [](const Result &r)
        { return r.addr.is_ipv6(); };

        const bool probed_v4 = std::ranges::any_of(probed, is_v4);
        const bool probed_v6 = std::ranges::any_of(probed, is_v6);
        const bool heard_v4 = std::ranges::any_of(replies, heard_on_v4);
        const bool heard_v6 = std::ranges::any_of(replies, heard_on_v6);

        const bool dead_v4 = probed_v4 && !heard_v4;
        const bool dead_v6 = probed_v6 && !heard_v6;
        if (!dead_v4 && !dead_v6)
            return {};

        const auto dead = [&](const bool v4)
        { return v4 ? dead_v4 : dead_v6; };

        const auto sent = endpoints_of(probed);

        std::vector<Target> out;
        std::vector<bool> taken(per_remote.size()); // a remote may have been probed at more than one address
        for (const Target &target : probed)
        {
            const bool v4 = is_v4(target);
            if (!dead(v4) || target.index >= per_remote.size() || taken[target.index])
                continue;
            taken[target.index] = true;

            const auto &others = per_remote[target.index];
            const auto other = std::ranges::find_if(others, [&](const Target &t)
                                                    { return is_v4(t) != v4 && !dead(is_v4(t)) && !sent.contains(t.ep); });
            if (other == others.end())
                continue;
            if (out.size() >= cap)
                return out;
            out.push_back(*other);
        }
        return out;
    }

    //! What a wave after the first consists of.
    struct NextWave
    {
        //! what to probe, the retries first
        std::vector<Target> targets;
        //! how many of @ref targets, counted from its front, are family retries
        size_t retries = 0;
    };

    /**
     * Pick everything a wave after the first should probe.
     *
     * Two questions draw on one budget. Reaching a remote that answered
     * nowhere is worth more than a second opinion on one that did, so the
     * family retry is served first and the flag-driven picks get what it
     * leaves. Sharing rather than giving each its own ceiling is what makes a
     * later wave no larger than the first.
     *
     * @param per_remote every remote's resolved endpoints, indexed by remote
     *                   index; a remote with nothing to probe is an empty entry
     * @param ranked     the replies so far, best first
     * @param probed     what every earlier wave has sent to
     * @param cap        the ceiling, defaulting to max_probes_per_wave
     * @return the targets and how many of them are retries, never more than
     *         @p cap in all
     */
    static NextWave select_next_wave(const std::vector<std::vector<Target>> &per_remote,
                                     const std::vector<Result> &ranked,
                                     const std::vector<Target> &probed,
                                     const size_t cap = max_probes_per_wave)
    {
        std::vector<Target> targets = select_family_retry(per_remote, ranked, probed, cap);
        const size_t retries = targets.size();

        std::vector<Target> queued = probed;
        queued.insert(queued.end(), targets.begin(), targets.end());
        const std::vector<Target> more = select_second_wave(per_remote, ranked, queued, cap - retries);
        targets.insert(targets.end(), more.begin(), more.end());
        return {.targets = std::move(targets), .retries = retries};
    }

  private:
    /**
     * @brief Holds the system timer resolution fine enough that short waits
     *        mean what they say, for as long as the guard exists.
     *
     * Windows runs a ~15.6 ms system tick by default, and an asio timer waits on
     * it, so asking for 1 ms and asking for 5 ms both come back at about 15.6 ms --
     * the pacing interval would be whatever the machine happened to be set to
     * rather than what we chose. Raising the resolution costs power, so the guard
     * is held only while a probe run is in flight, a few hundred milliseconds, and
     * dropped immediately after. Everywhere else a short wait is already honoured
     * and this does nothing.
     */
    class TimerResolution
    {
      public:
        TimerResolution()
        {
#ifdef OPENVPN_PLATFORM_WIN
            raised_ = (::timeBeginPeriod(period_ms) == TIMERR_NOERROR);
#endif
        }

        ~TimerResolution()
        {
#ifdef OPENVPN_PLATFORM_WIN
            if (raised_)
                ::timeEndPeriod(period_ms);
#endif
        }

        TimerResolution(const TimerResolution &) = delete;
        TimerResolution &operator=(const TimerResolution &) = delete;
        TimerResolution(TimerResolution &&) = delete;
        TimerResolution &operator=(TimerResolution &&) = delete;

      private:
#ifdef OPENVPN_PLATFORM_WIN
        static constexpr UINT period_ms = 1;
        bool raised_ = false;
#endif
    };

    /**
     * @brief Collect the endpoints of @p targets, to test membership against.
     *
     * @param targets the targets to take the endpoints of
     * @return their endpoints
     */
    static std::set<UDPEndpoint> endpoints_of(const std::vector<Target> &targets)
    {
        std::set<UDPEndpoint> eps;
        for (const Target &target : targets)
            eps.insert(target.ep);
        return eps;
    }

    struct Pending
    {
        size_t index = 0;
        std::chrono::steady_clock::time_point sent;
        std::uint64_t request_id = 0;
        //! which wave sent this probe; a later wave is not kept open by an
        //! earlier one's unanswered probes
        size_t wave = 0;
    };

    struct RecvCtx
    {
        BufferAllocated buf;
        UDPEndpoint sender;
    };

    /**
     * Each UDP remote's resolved endpoints, in resolver order.
     * @return one entry per remote, in configuration order; a remote with no
     *         usable endpoint keeps its slot and leaves it empty
     */
    std::vector<std::vector<Target>> gather_per_remote() const
    {
        if (!remote_list)
            return {};
        // One slot per remote, so a remote's index is its position here and a
        // chooser holding an index can simply subscript. A remote with nothing
        // to probe keeps its slot and leaves it empty.
        std::vector<std::vector<Target>> out(remote_list->size());
        for (size_t i = 0; i < remote_list->size(); ++i)
        {
            const RemoteList::Item::Ptr item = remote_list->get_item(i);
            if (!item || !item->transport_protocol.is_udp())
                continue;
            try
            {
                UDPEndpoint ep;
                for (size_t j = 0; item->get_endpoint(ep, j); ++j)
                    out[i].push_back({.index = i, .ep = ep});
            }
            catch (const std::exception &)
            {
                out[i].clear(); // unparsable port: skip the whole remote
            }
        }
        return out;
    }

    //! Lazily open (and socket_protect) the per-family socket, arming its receive.
    UDPSocket *socket_for(const UDPEndpoint &target)
    {
        const bool v4 = target.address().is_v4();
        std::unique_ptr<UDPSocket> &slot = v4 ? sock_v4 : sock_v6;
        const openvpn_io::ip::udp proto = v4 ? openvpn_io::ip::udp::v4() : openvpn_io::ip::udp::v6();

        if (!slot)
        {
            auto s = std::make_unique<UDPSocket>(io_context);
            openvpn_io::error_code ec;
            s->open(proto, ec);
            if (ec)
            {
                OPENVPN_LOG("ServerProber: socket open failed: " << ec.message());
                return nullptr;
            }
            if (socket_protect
                && !socket_protect->socket_protect(s->native_handle(),
                                                   IP::Addr::from_asio(target.address())))
                OPENVPN_LOG("ServerProber: socket_protect failed (continuing)");
            slot = std::move(s);
            queue_recv(v4);
        }
        return slot.get();
    }

    /**
     * @brief Send @p wave one probe at a time, probe_spacing apart.
     *
     * The first goes out immediately, so a single-target run is not delayed at
     * all, and no wait follows the last one. A zero spacing sends the whole
     * wave inline, which is what the tests use to take the clock out of play.
     *
     * @param wave the targets to probe, in the order to send them
     */
    void send_wave(const std::vector<Target> &wave)
    {
        ++waves_sent;
        if (probe_spacing <= Time::Duration())
        {
            for (const auto &target : wave)
                send_probe(target);
            last_probe_away();
            return;
        }

        // Short waits are only honoured at a fine system timer resolution; held
        // until the run ends, see TimerResolution.
        if (!resolution)
            resolution.emplace();
        pacing = wave;
        pace_pos = 0;
        send_next_paced();
    }

    /**
     * @brief Send the next queued probe and arm the gap before the one after it.
     *
     * Arms the reply window instead once the wave is exhausted.
     */
    void send_next_paced()
    {
        if (halt || pace_pos >= pacing.size())
            return;
        if (out_of_time())
        {
            // a later wave has run into the ceiling on the whole phase: what is
            // left of it does not go out, and nothing more is waited for
            finish();
            return;
        }
        send_probe(pacing[pace_pos++]);
        if (pace_pos >= pacing.size())
        {
            last_probe_away();
            return;
        }

        pace_timer.expires_after(probe_spacing);
        pace_timer.async_wait([self = shared_from_this()](const openvpn_io::error_code &error)
                              {
                                  if (!error && !self->halt)
                                      self->send_next_paced(); });
    }

    /**
     * @brief The last probe of a wave is away; start waiting for the replies.
     *
     * The wait runs from here, not from the first probe. Pacing a full wave
     * takes a sixth of a second, so a window started at the first probe would
     * give the last remote that much less time to answer than the first -- and
     * a window shorter than the wave would close before the tail had even been
     * sent, cancelling the pacing timer and leaving those remotes unprobed and
     * indistinguishable from silent ones.
     *
     * The first wave also starts the clock on the probe phase as a whole. The
     * window is the ceiling for every wave together, not one each, or a chain
     * of probe_more replies would extend the connect a wave at a time.
     */
    void last_probe_away()
    {
        last_probe_at = std::chrono::steady_clock::now();
        wave_sent = true;
        if (!phase_start)
            phase_start = last_probe_at;
        if (outstanding_this_wave() == 0)
        {
            // nothing is outstanding: every probe has already been answered, or
            // none of them could be sent at all
            wave_done();
            return;
        }
        arm_cutoff();
    }

    /**
     * @brief The wait for the current wave is over.
     *
     * Sends the second wave if the replies asked for one, and otherwise
     * reports. Only one extra wave is ever sent, however many of its own
     * replies ask for more.
     */
    void wave_done()
    {
        if (halt || finished)
            return;
        if (waves_sent >= max_waves)
        {
            finish();
            return;
        }

        const NextWave wave = select_next_wave(per_remote, ranked_so_far(), probed, probe_cap);
        if (wave.targets.empty())
        {
            finish();
            return;
        }

        if (wave.retries != 0)
        {
            // A blackholed family takes the whole window to prove itself: the
            // probes go out, nothing comes back, and the window expires having
            // bought nothing. Charging the retry for that time would mean it
            // could never run at all, so it starts the window again. It fires
            // once, so the phase is still bounded -- at twice the window on a
            // host where a family swallows everything, and in practice at the
            // cut-off a moment after the first retry answers.
            phase_start = std::chrono::steady_clock::now();
        }
        else if (out_of_time())
        {
            finish();
            return;
        }

        probed.insert(probed.end(), wave.targets.begin(), wave.targets.end());
        // The new wave gets its own cut-off, inside what is left of the phase.
        // Until it arms one the finished wave's is still running, and a paced
        // wave does not arm anything until its last probe is away -- long
        // enough for the old one to fire and end the run with the tail unsent.
        timer.cancel();
        wave_sent = false;
        first_reply_at.reset();
        send_wave(wave.targets);
    }

    /**
     * @brief The replies so far, best first.
     *
     * Priority and then RTT, which is how ProbeRank picks a remote's
     * representative. Not the full ranking: the weighted-random step decides
     * what to connect to, and what to spend the remaining probes on is a
     * coarser question than that.
     */
    std::vector<Result> ranked_so_far() const
    {
        std::vector<Result> ranked = results;
        std::ranges::stable_sort(ranked, [](const Result &a, const Result &b)
                                 {
                                     if (a.reply.priority != b.reply.priority)
                                         return a.reply.priority < b.reply.priority;
                                     return a.rtt < b.rtt; });
        return ranked;
    }

    /**
     * @brief How many probes from the wave in flight are still unanswered.
     *
     * Counted rather than tracked, because @ref pending outlives the wave that
     * filled it: an earlier wave's silent probes stay there so that a straggler
     * arriving later is still recorded as a result. They must not, though, keep
     * the current wave from ending as soon as everything it asked has answered.
     */
    size_t outstanding_this_wave() const
    {
        return static_cast<size_t>(std::ranges::count(pending, waves_sent, [](const auto &entry)
                                                      { return entry.second.wave; }));
    }

    /**
     * @brief How much of the window that bounds the whole probe phase is left.
     *
     * @return the remainder, or zero once the window has run out, since
     *         Time::Duration subtraction saturates rather than going negative
     */
    Time::Duration phase_remaining() const
    {
        return probe_window - elapsed_since(phase_start.value_or(std::chrono::steady_clock::now()));
    }

    /**
     * @brief Whether the probe phase has run out of time.
     *
     * @return true once the window has elapsed; false while it still has time,
     *         and false before the phase has started, there being no deadline
     *         until the first wave is away
     */
    bool out_of_time() const
    {
        return phase_start && !phase_remaining().defined();
    }

    /**
     * @brief (Re)arm the timer that ends the probe phase.
     *
     * Run when the last probe is away and again when the first reply lands,
     * that being the only event which moves the deadline. The wait is always
     * measured from the last probe, so re-arming can only bring the end
     * forward, never push it out.
     */
    void arm_cutoff()
    {
        // a later wave gets only what the phase has left
        const Time::Duration wait = std::min(reply_cutoff(first_reply_delay(), probe_window) - elapsed_since(last_probe_at),
                                             phase_remaining());
        timer.expires_after(wait);
        timer.async_wait([self = shared_from_this(), wave = waves_sent](const openvpn_io::error_code &error)
                         {
                             // cancelling does not unqueue a handler that has already
                             // fired, so a cut-off belonging to a finished wave has to
                             // recognise itself and stand down
                             if (!error && wave == self->waves_sent)
                                 self->wave_done(); });
    }

    /**
     * @brief How long after the last probe of the wave the first reply arrived.
     *
     * @return the delay, which is zero when the reply beat the last probe out
     *         of the door; unset while nothing has answered
     */
    std::optional<Time::Duration> first_reply_delay() const
    {
        if (!first_reply_at)
            return std::nullopt;
        return elapsed_between(last_probe_at, *first_reply_at);
    }

    //! Wrap and send one probe request, recording the endpoint as pending.
    void send_probe(const Target &target)
    {
        UDPSocket *s = socket_for(target.ep);
        if (!s)
            return;

        // encode the probe request payload, then wrap it with the control-channel
        // protection so a standard server accepts it
        BufferAllocated buf;
        buf.reset(512, 2048, BufAllocFlags::NO_FLAGS);
        // from the RNG, not a counter: the id binds a reply to this request, so
        // it has to be unpredictable
        // probe only: we measure the round trip and connect separately, so the
        // server may forget the exchange at once. Without it a connect_lifetime
        // of 0 would mean the server had rejected the connection attempt.
        const oob::ProbeRequest req{
            .request_id = proto_config->rng->rand_get<std::uint64_t>(),
            .timestamp = static_cast<std::uint64_t>(Time::now().seconds_since_epoch()),
            .flags = oob::request_flag_probe_only,
        };
        if (!req.write(buf))
        {
            return;
        }
        BufferAllocated work;
        probe_wrap.wrap(buf, work);

        pending[target.ep] = Pending{.index = target.index, .sent = std::chrono::steady_clock::now(), .request_id = req.request_id, .wave = waves_sent};

        openvpn_io::error_code ec;
        s->send_to(buf.const_buffer(), target.ep, 0, ec);
        if (ec)
        {
            OPENVPN_LOG("ServerProber: send to " << target.ep << " failed: " << ec.message());
            pending.erase(target.ep);
        }
    }

    //! Arm the next receive on the v4 or v6 socket; re-armed after every datagram
    //! until halt, or until that socket is released (it is then gone).
    void queue_recv(const bool v4)
    {
        std::unique_ptr<UDPSocket> &slot = v4 ? sock_v4 : sock_v6;
        if (halt || !slot || !slot->is_open())
            return;
        auto rc = std::make_shared<RecvCtx>();
        rc->buf.reset(0, 1600, BufAllocFlags::NO_FLAGS);
        slot->async_receive_from(rc->buf.mutable_buffer(), rc->sender, [self = shared_from_this(), v4, rc](const openvpn_io::error_code &error, const size_t bytes_recvd) mutable
                                 {
                                  if (self->halt)
                                      return;
                                  if (!error && bytes_recvd)
                                  {
                                      rc->buf.set_size(bytes_recvd);
                                      // Boundary guard: nothing may escape an asio handler -- it
                                      // would unwind out of io_context::run() and kill the connect.
                                      // Broad by intent: untrusted input parsed by buffer/crypto
                                      // code whose exception types vary by SSL backend.
                                      try
                                      {
                                          self->handle_reply(rc->sender, rc->buf);
                                      }
                                      catch (const std::exception &e)
                                      {
                                          self->stats->error(Error::CC_ERROR);
                                          OPENVPN_LOG("ServerProber: exception processing reply from "
                                                      << rc->sender << ": " << e.what());
                                      }
                                  }
                                  // re-arm unless the error is a cancel/close
                                  if (!self->halt && error != openvpn_io::error::operation_aborted)
                                      self->queue_recv(v4); });
    }

    //! Unwrap a probe reply and record a Result, ignoring anything unsolicited.
    void handle_reply(const UDPEndpoint &sender, BufferAllocated &buf)
    {
        auto it = pending.find(sender);
        if (it == pending.end())
            return; // unsolicited or already recorded
        const Time::Duration rtt = elapsed_since(it->second.sent);

        BufferAllocated work;
        ProtoSessionID src;
        PacketIDControl pid;
        if (probe_wrap.unwrap(buf, work, src, pid) != ProtoContext::UnwrapStatus::OK)
            return;

        const auto reply = oob::probe_reply_find(buf);
        if (!reply)
            return;
        // the endpoint above can be forged off-path; the echoed request_id is
        // what an attacker cannot guess
        if (reply->request_id != it->second.request_id)
        {
            return;
        }

        results.push_back(Result{.remote_index = it->second.index,
                                 .addr = IP::Addr::from_asio(it->first.address()),
                                 .port = it->first.port(),
                                 .rtt = rtt,
                                 .reply = *reply});

        const bool this_wave = it->second.wave == waves_sent;
        pending.erase(it); // one result per endpoint

        // An earlier wave's reply is worth keeping -- it is a reachable remote
        // either way -- but the current wave's cut-off is reasoning about the
        // probes the current wave sent, and this is not one of them. Taken as
        // the wave's first reply it would start a grace that had already run.
        if (!this_wave)
            return;

        const bool first = !first_reply_at;
        if (first)
            first_reply_at = std::chrono::steady_clock::now();
        if (!wave_sent)
            return; // the wave is still going out; last_probe_away() takes over
        if (outstanding_this_wave() == 0)
            wave_done(); // everything this wave asked has answered
        else if (first)
            arm_cutoff();
    }

    //! Close the probe window and hand the replies to the callback, once. No-op if
    //! stopped -- an already-expired timer's handler can still reach us.
    void finish()
    {
        if (finished || halt)
            return;
        finished = true;
        stop(); // cancels timer + outstanding receives, leaves sockets open

        NotifyCallback *cb = notify_callback;
        notify_callback = nullptr;
        if (cb)
            cb->server_probe_done(std::move(results));
    }

    openvpn_io::io_context &io_context;
    RemoteList::Ptr remote_list;
    ProtoContext::ProtoConfig::Ptr proto_config;
    SocketProtect *socket_protect;
    SessionStats::Ptr stats;
    Time::Duration probe_window;
    Time::Duration probe_spacing;
    size_t probe_cap;

    AsioTimer timer;
    AsioTimer pace_timer;
    std::vector<Target> pacing;
    size_t pace_pos = 0;
    std::optional<TimerResolution> resolution;
    ProtoContext::ProbeWrap probe_wrap;

    std::unique_ptr<UDPSocket> sock_v4;
    std::unique_ptr<UDPSocket> sock_v6;

    //! every probe still unanswered, across every wave: an earlier wave's
    //! entries stay so a late reply is still recorded, tagged with their wave
    std::map<UDPEndpoint, Pending> pending;
    std::vector<Result> results;

    //! every resolved endpoint of every remote, as the waves draw on it
    std::vector<std::vector<Target>> per_remote;
    //! what has been probed, across every wave: a second wave does not repeat it
    std::vector<Target> probed;
    size_t waves_sent = 0;

    //! when the first wave's last probe went out, bounding the whole phase;
    //! unset until then
    std::optional<std::chrono::steady_clock::time_point> phase_start;

    //! when the last probe of the current wave went out; its cut-off runs from it
    std::chrono::steady_clock::time_point last_probe_at;
    //! when the first reply came back, if one has
    std::optional<std::chrono::steady_clock::time_point> first_reply_at;
    //! the whole wave is on the wire, so pending can only shrink from here on
    bool wave_sent = false;

    NotifyCallback *notify_callback = nullptr;
    bool halt = false;
    bool finished = false;
};

} // namespace openvpn

#endif
