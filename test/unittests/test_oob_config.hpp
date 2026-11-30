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
 * @brief Control-channel protection fixtures shared by the OOB probe tests: a
 *        ProtoConfig carrying just enough key material to wrap a probe in each
 *        mode.
 *
 * One config serves both ends of a test. tls-auth uses bidirectional
 * key-direction, so a single HMAC key wraps and unwraps either way; tls-crypt
 * takes its direction from the client/server role instead, which is the
 * ProbeWrap constructor's `server` flag rather than anything in the config. For
 * tls-crypt-v2 both ends share the Kc here, standing in for the server having
 * unwrapped the WKc the client sent.
 */

#pragma once

#include <cstdint>
#include <string>

#include <openvpn/common/file.hpp>
#include <openvpn/ssl/sslchoose.hpp>
#include <openvpn/ssl/proto.hpp>
#include <openvpn/crypto/ovpnhmac.hpp>
#include <openvpn/crypto/tls_crypt.hpp>
#include <openvpn/crypto/tls_crypt_v2.hpp>

namespace openvpn::oob_test {

// key/cert material lives next to the unit tests, in ../ssl
#define OOB_KEYDIR UNITTEST_SOURCE_DIR "../ssl/"

enum class WrapMode : std::uint8_t
{
    PLAIN,
    AUTH,
    CRYPT,
    CRYPT_V2,
};

//! Name of @p m, for a message saying which mode an assertion failed under.
inline const char *wrap_mode_name(const WrapMode m)
{
    switch (m)
    {
    case WrapMode::PLAIN:
        return "plaintext";
    case WrapMode::AUTH:
        return "tls-auth";
    case WrapMode::CRYPT:
        return "tls-crypt";
    case WrapMode::CRYPT_V2:
        return "tls-crypt-v2";
    }
    return "?";
}

/**
 * @brief Build a ProtoConfig carrying just enough to wrap a control packet in
 *        @p m, with no established session behind it.
 */
inline ProtoContext::ProtoConfig::Ptr make_oob_config(const WrapMode m, const Frame::Ptr &frame, const StrongRandomAPI::Ptr &rng, Time &time)
{
    auto cp = ProtoContext::ProtoConfig::Ptr(new ProtoContext::ProtoConfig());
    cp->frame = frame;
    cp->now = &time;
    cp->rng = rng;
    cp->prng = rng;

    const std::string tls_auth_key = read_text(OOB_KEYDIR "tls-auth.key");

    switch (m)
    {
    case WrapMode::AUTH:
        cp->tls_auth_factory.reset(new CryptoOvpnHMACFactory<SSLLib::CryptoAPI>());
        cp->tls_auth_key.parse(tls_auth_key);
        cp->set_tls_auth_digest(CryptoAlgs::lookup("SHA256"));
        cp->key_direction = -1; // bidirectional
        break;
    case WrapMode::CRYPT:
    case WrapMode::CRYPT_V2:
        {
            // tls-crypt needs an SSL library context (for its cipher), obtained from
            // an ssl_factory -- build one exactly as the proto tests do
            const auto cc = SSLLib::SSLAPI::Config::Ptr(new SSLLib::SSLAPI::Config());
            cc->set_mode(Mode(Mode::CLIENT));
            cc->set_frame(frame);
            cc->set_rng(rng);
            cc->load_ca(read_text(OOB_KEYDIR "ca.crt"), true);
            cc->load_cert(read_text(OOB_KEYDIR "client.crt"));
            cc->load_private_key(read_text(OOB_KEYDIR "client.key"));
            cp->ssl_factory = cc->new_factory();

            cp->tls_crypt_factory.reset(new CryptoTLSCryptFactory<SSLLib::CryptoAPI>());
            cp->set_tls_crypt_algs();
            if (m == WrapMode::CRYPT)
            {
                cp->tls_crypt_key.parse(tls_auth_key);
                cp->tls_crypt_ = ProtoContext::ProtoConfig::TLSCrypt::V1;
            }
            else
            {
                TLSCryptV2ClientKey k(cp->tls_crypt_context);
                k.parse(read_text(OOB_KEYDIR "tls-crypt-v2-client.key"));
                k.extract_key(cp->tls_crypt_key);
                k.extract_wkc(cp->wkc);
                cp->tls_crypt_ = ProtoContext::ProtoConfig::TLSCrypt::V2;
            }
            break;
        }
    case WrapMode::PLAIN:
        break;
    }
    return cp;
}

} // namespace openvpn::oob_test
