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
 * @brief Peer endpoint marshalling for the dco-win kernel driver.
 *
 * @details
 * dco-win has no user-space transport socket: the driver owns it, and the
 * client's source address and port are expressed as the peer's local endpoint
 * in @c OVPN_IOCTL_NEW_PEER rather than by calling @c bind(). Filling those
 * fields is therefore the dco-win equivalent of @c BindLocal::bind(), and is
 * kept out of the client class so it can be tested without a driver.
 */

#ifndef OPENVPN_DCO_OVPNDCOWINPEER_H
#define OPENVPN_DCO_OVPNDCOWINPEER_H

#include <cstring>
#include <string>

#include <openvpn/dco/ovpn-dco.h>
#include <openvpn/io/io.hpp>
#include <openvpn/transport/bindlocal.hpp>

namespace openvpn::OvpnDcoWin {

/**
 * @brief Fill a peer's remote and local endpoints for the driver.
 *
 * @details
 * The local endpoint is always populated, because the driver requires a valid
 * address family even when no bind was asked for. With no `local` or `lport` it
 * is the wildcard address and port zero, which is what the driver treats as
 * "pick one", matching the client's behaviour before these directives existed.
 *
 * @tparam ENDPOINT An asio endpoint type, e.g. @c openvpn_io::ip::udp::endpoint.
 * @param peer Zero-initialised peer structure to populate.
 * @param remote The resolved remote endpoint.
 * @param local_bind What the profile asked to bind, possibly disabled.
 * @return Empty on success, otherwise why the configured source address cannot
 *  be used against this remote.
 */
template <typename ENDPOINT>
inline std::string set_peer_endpoints(OVPN_NEW_PEER &peer,
                                      const ENDPOINT &remote,
                                      const BindLocal::Config &local_bind)
{
    const openvpn_io::ip::address remote_addr = remote.address();

    openvpn_io::ip::address local_addr;
    std::string err = BindLocal::resolve_addr(local_bind, remote_addr.is_v6(), local_addr);
    if (!err.empty())
    {
        return err;
    }

    if (remote_addr.is_v4())
    {
        peer.Remote.Addr4.sin_family = AF_INET;
        peer.Remote.Addr4.sin_port = ::htons(remote.port());
        std::memcpy(&peer.Remote.Addr4.sin_addr,
                    remote_addr.to_v4().to_bytes().data(),
                    sizeof(peer.Remote.Addr4.sin_addr));

        peer.Local.Addr4.sin_family = AF_INET;
        peer.Local.Addr4.sin_port = ::htons(local_bind.port);
        std::memcpy(&peer.Local.Addr4.sin_addr,
                    local_addr.to_v4().to_bytes().data(),
                    sizeof(peer.Local.Addr4.sin_addr));
    }
    else
    {
        peer.Remote.Addr6.sin6_family = AF_INET6;
        peer.Remote.Addr6.sin6_port = ::htons(remote.port());
        std::memcpy(&peer.Remote.Addr6.sin6_addr,
                    remote_addr.to_v6().to_bytes().data(),
                    sizeof(peer.Remote.Addr6.sin6_addr));

        peer.Local.Addr6.sin6_family = AF_INET6;
        peer.Local.Addr6.sin6_port = ::htons(local_bind.port);
        std::memcpy(&peer.Local.Addr6.sin6_addr,
                    local_addr.to_v6().to_bytes().data(),
                    sizeof(peer.Local.Addr6.sin6_addr));
    }

    return {};
}

} // namespace openvpn::OvpnDcoWin

#endif
