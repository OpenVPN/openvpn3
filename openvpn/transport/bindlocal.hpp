//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

/**
 * @file
 * @brief Source address and port binding for client transport sockets.
 *
 * @details
 * Implements the OpenVPN 2 client directives `lport`, `local` and `bind`, which
 * pin the source address and port of the outgoing tunnel socket.
 *
 * Binding is opt-in. OpenVPN 3 has only ever connected from an ephemeral
 * address and port, which is OpenVPN 2's `nobind`, and that stays the default:
 * @c Config::enabled is set only where the profile asks for a bind, so a profile
 * that names none of the three directives is unaffected.
 *
 * Every client transport that owns its socket needs the same open/bind/connect
 * sequence, so it lives here instead of being repeated in the UDP, TCP and
 * HTTP-proxy clients.
 */

#ifndef OPENVPN_TRANSPORT_BINDLOCAL_H
#define OPENVPN_TRANSPORT_BINDLOCAL_H

#include <cstdint>
#include <sstream>
#include <string>

#include <openvpn/addr/ip.hpp>
#include <openvpn/common/platform.hpp>
#include <openvpn/io/io.hpp>

namespace openvpn::BindLocal {

/**
 * @brief What the profile asked the transport socket to bind to.
 *
 * @details
 * Held by each transport client config rather than passed as loose scalars,
 * because the three values are only meaningful together: @c addr and @c port
 * say nothing unless @c enabled is set.
 *
 * Two deliberate divergences from OpenVPN 2:
 *
 * - v2 binds by default and needs `nobind` to stop; v3 does not bind unless
 *   asked. Adopting v2's default would change the behaviour of every profile
 *   already in the field.
 * - v2's bare `bind` inherits `--port`, so it binds source port 1194 unless
 *   `lport` says otherwise. In v3 `port` names the *remote* port only, and
 *   silently reusing it as a source port would import v2's collision between
 *   two clients on one host. Bare `bind` here means the wildcard address and an
 *   ephemeral port, which is expressly a no-op, and pinning a port requires
 *   `lport`.
 */
struct Config
{
    /** True if the profile's `lport`, `local` or `bind`, or the API's
     *  `bindLocalAddress` or `bindLocalPort`, asked for a bind. */
    bool enabled = false;

    /** Source address from `local` or `bindLocalAddress`. Empty binds the wildcard address of
     *  whichever family the remote resolved to. */
    std::string addr;

    /** Source port from `lport` or `bindLocalPort`. Zero leaves the kernel to pick one. */
    std::uint16_t port = 0;
};

/**
 * @brief Resolve the configured source address for a remote of a given family.
 *
 * @details
 * Shared by the socket transports and by dco-win, which expresses its bind to
 * the kernel driver through an ioctl rather than by calling @c bind(), so the
 * two must agree on what a config means.
 *
 * @param config What the profile asked for.
 * @param remote_is_v6 Whether the resolved remote is IPv6.
 * @param addr Set on success to the address to bind, which is the wildcard of
 *  the remote's family when the profile named none.
 * @return Empty on success, otherwise a message naming why the configured
 *  address cannot be used against this remote.
 */
inline std::string resolve_addr(const Config &config,
                                const bool remote_is_v6,
                                openvpn_io::ip::address &addr)
{
    if (config.addr.empty())
    {
        if (remote_is_v6)
        {
            addr = openvpn_io::ip::address_v6::any();
        }
        else
        {
            addr = openvpn_io::ip::address_v4::any();
        }
        return {};
    }

    IP::Addr parsed;
    try
    {
        parsed = IP::Addr::from_string(config.addr, "local");
    }
    catch (const std::exception &e)
    {
        return std::string("local ") + config.addr + ": " + e.what();
    }

    if (parsed.is_ipv6() != remote_is_v6)
    {
        return "local " + config.addr + " is IPv" + (parsed.is_ipv6() ? "6" : "4")
               + " but this remote resolved to IPv" + (remote_is_v6 ? "6" : "4");
    }

    addr = parsed.to_asio();
    return {};
}

/**
 * @brief Bind an open socket to the profile's source address and port.
 *
 * @details
 * Must be called after the socket is open and before it is connected, since the
 * remote endpoint decides which address family the local endpoint has to be in.
 *
 * `SO_REUSEADDR` is applied only when @p reuse_addr is set, which is for the
 * stream transports: a pinned TCP source port is otherwise unusable across a
 * reconnect while the previous 4-tuple sits in `TIME_WAIT`. Datagram sockets
 * have no such state, and setting it there would only weaken the `EADDRINUSE`
 * that correctly reports two clients competing for one source port.
 *
 * Windows never gets it: there `SO_REUSEADDR` lets a second socket bind a port
 * already in use, so two clients pinned to one `lport` would both succeed.
 * OpenVPN 2 skips it on Windows for the same reason.
 *
 * @tparam SOCKET Any asio socket type exposing @c bind() and @c set_option().
 * @tparam ENDPOINT The socket's endpoint type, constructible from an
 *  @c openvpn_io::ip::address and a port.
 * @param sock An open, unconnected socket.
 * @param config What the profile asked for; a disabled config is a no-op.
 * @param server_endpoint The resolved remote, consulted only for its family.
 * @param reuse_addr Whether to set `SO_REUSEADDR` before binding; ignored on
 *  Windows.
 * @return Empty on success, otherwise a message naming what could not be bound
 *  and why. A failure is specific to this remote, so the caller should report it
 *  as a transport error and let the connect loop advance to the next one.
 */
template <typename SOCKET, typename ENDPOINT>
inline std::string bind(SOCKET &sock,
                        const Config &config,
                        const ENDPOINT &server_endpoint,
                        [[maybe_unused]] const bool reuse_addr)
{
    if (!config.enabled)
    {
        return {};
    }

    openvpn_io::ip::address local_addr;
    std::string err = resolve_addr(config, server_endpoint.address().is_v6(), local_addr);
    if (!err.empty())
    {
        return err;
    }

    openvpn_io::error_code sock_error;

#ifndef OPENVPN_PLATFORM_WIN
    if (reuse_addr)
    {
        sock.set_option(openvpn_io::socket_base::reuse_address(true), sock_error);
        if (sock_error)
        {
            return "cannot set SO_REUSEADDR: " + sock_error.message();
        }
    }
#endif

    const ENDPOINT local(local_addr, config.port);
    sock.bind(local, sock_error);
    if (sock_error)
    {
        std::ostringstream msg;
        msg << "cannot bind to " << local << ": " << sock_error.message();
        return msg.str();
    }

    return {};
}

} // namespace openvpn::BindLocal

#endif
