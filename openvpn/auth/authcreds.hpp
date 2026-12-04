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

#ifndef OPENVPN_AUTH_AUTHCREDS
#define OPENVPN_AUTH_AUTHCREDS

#include <utility> // for std::move
#include <string>

#include <openvpn/common/size.hpp>
#include <openvpn/common/exception.hpp>
#include <openvpn/common/rc.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/common/unicode.hpp>
#include <openvpn/buffer/safestr.hpp>
#include <openvpn/auth/validatecreds.hpp>
#include <openvpn/ssl/tls_session_info.hpp>

namespace openvpn {

class AuthCreds : public RC<thread_unsafe_refcount>
{
  public:
    using Ptr = RCPtr<AuthCreds>;

    /**
     * @brief Build the credentials a client sent to the server
     * @param username_arg   username sent by the client
     * @param password_arg   password sent by the client
     * @param peer_info_str  peer info (IV_* variables) sent by the client
     * @param tls_info_arg   control channel parameters of the TLS session that carried them
     */
    AuthCreds(std::string &&username_arg,
              SafeString &&password_arg,
              const std::string &peer_info_str,
              TLSSessionInfo tls_info_arg)
        : username(std::move(username_arg)),
          password(std::move(password_arg)),
          tls_info(std::move(tls_info_arg))
    {
        peer_info.parse_from_peer_info(peer_info_str, nullptr);
        peer_info.update_map();
    }

    // for unit test
    AuthCreds(std::string username_arg,
              SafeString password_arg,
              OptionList peer_info_arg)
        : username(std::move(username_arg)),
          password(std::move(password_arg)),
          peer_info(std::move(peer_info_arg))
    {
    }

    bool defined() const
    {
        return !username.empty();
    }

    bool is_valid_user_pass(const bool strict) const
    {
        return ValidateCreds::is_valid(ValidateCreds::USERNAME, username, strict)
               && ValidateCreds::is_valid(ValidateCreds::PASSWORD, password, strict);
    }

    bool is_valid(const bool strict) const
    {
        return defined() && is_valid_user_pass(strict);
    }

    void wipe_password()
    {
        password.wipe();
    }

    std::string to_string() const
    {
        std::ostringstream os;
        os << "*** AuthCreds ***\n";
        os << "user: '" << username << "'\n";
        if (password.empty())
        {
            os << "pass: (empty)\n";
        }
        else
        {
            os << "pass: (non-empty)\n";
        }
        if (!tls_info.empty())
        {
            os << "tls: " << tls_info.version << ' ' << tls_info.cipher_suite;
            if (!tls_info.group.empty())
                os << ' ' << tls_info.group;
            os << '\n';
        }
        os << "peer info:\n";
        os << peer_info.render(Option::RENDER_BRACKET | Option::RENDER_NUMBER);
        return os.str();
    }

    std::string username;
    SafeString password;
    OptionList peer_info;
    TLSSessionInfo tls_info; ///< server side: the TLS session the credentials arrived on
};

} // namespace openvpn

#endif
