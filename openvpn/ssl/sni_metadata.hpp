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

#pragma once

#include <map>
#include <memory>
#include <string>

namespace openvpn {

class AuthCert;

namespace SNI {

class Metadata
{
  public:
    using UPtr = std::unique_ptr<Metadata>;

    virtual std::string sni_client_name(const AuthCert &ac) const = 0;

    virtual ~Metadata() = default;
};

/**
 * @brief What a server's SNI handler selects by in place of the ClientHello SNI
 *
 * See SSLAPI::set_sni_hint().
 */
struct Hint
{
    std::string name;                        ///< the context to select; empty for none
    std::map<std::string, std::string> vars; ///< values the handler may name the client by
};

} // namespace SNI
} // namespace openvpn
