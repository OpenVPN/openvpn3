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

#ifndef OPENVPN_SSL_TLS_SESSION_INFO_H
#define OPENVPN_SSL_TLS_SESSION_INFO_H

#include <string>

namespace openvpn {

/**
 * @brief Control channel parameters negotiated by a TLS handshake
 *
 * A field the SSL library cannot report is left empty.
 */
struct TLSSessionInfo
{
    std::string version;      ///< e.g. "TLSv1.3"
    std::string cipher_suite; ///< IANA name with OpenSSL, the library's own name with mbed TLS
    std::string group;        ///< key exchange group, e.g. "X25519MLKEM768"; OpenSSL 3 only

    //! True until a cipher suite has been negotiated.
    [[nodiscard]] bool empty() const noexcept
    {
        return cipher_suite.empty();
    }

    //! Field-by-field comparison.
    bool operator==(const TLSSessionInfo &) const = default;
};

} // namespace openvpn

#endif // OPENVPN_SSL_TLS_SESSION_INFO_H
