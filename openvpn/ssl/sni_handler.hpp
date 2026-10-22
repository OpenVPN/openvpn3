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

#include <string>
#include <memory>

#include <openvpn/ssl/sslapi.hpp>
#include <openvpn/ssl/sni_metadata.hpp>

namespace openvpn::SNI {

// Abstract base class used to provide an SNI handler
class HandlerBase
{
  public:
    using UPtr = std::unique_ptr<HandlerBase>;

    // Return a new SSLFactoryAPI for the SNI name hint.name.
    // Implementation may also set sni_metadata.
    // Return SSLFactoryAPI::Ptr() if hint.name is not recognized.
    // hint.vars is empty unless the name came from SSLAPI::set_sni_hint().
    // The caller guarantees that a ClientHello SNI name is valid UTF-8 and
    // doesn't contain any control characters.

    // clang-format off
    virtual SSLFactoryAPI::Ptr sni_hello(const Hint &hint,
                                         SNI::Metadata::UPtr &sni_metadata,
                                         SSLConfigAPI::Ptr default_factory) const = 0;
    // clang-format on

    /**
     * @brief Whether the ClientHello SNI may select a context
     *
     * The SNI is chosen by the client and sent in the clear. A handler that should
     * only be reached through SSLAPI::set_sni_hint() returns false, and an SNI
     * without a hint then keeps the default context.
     */
    virtual bool select_by_sni() const
    {
        return true;
    }

    virtual ~HandlerBase() = default;
};

} // namespace openvpn::SNI
