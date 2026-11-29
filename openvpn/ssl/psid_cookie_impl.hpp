//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2022- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// A 64-bit protocol session ID, used by ProtoContext. But, unlike being random
// in psid.hpp, the PsidCookieImpl class derives it via an HMAC of information
// on the incoming client's OpenVPN HARD_RESET control message.  This creates a
// session id that acts like a syn-cookie on the OpenVPN startup 3-way
// handshake.

#pragma once

#include <openvpn/ssl/psid_cookie.hpp>

#include <openvpn/ssl/sslchoose.hpp>
#include <openvpn/common/rc.hpp>
#include <openvpn/crypto/static_key.hpp>
#include <openvpn/crypto/cryptoalgs.hpp>

#include <openvpn/ssl/psid.hpp>
#include <openvpn/transport/server/transbase.hpp>
#include <openvpn/server/servproto.hpp>

namespace openvpn {

/**
 * @brief Implements the PsidCookie interface
 *
 * This code currently only supports tls-auth. The approach can be applied with
 * minimal changes also to tls-crypt/no auth but requires more changes/protocol
 * changes and updated clients for the tls-crypt-v2 case.
 *
 * This class is not thread safe; it expects to be instantiated in each thread of a
 * multi-threaded server implementation.
 */
class PsidCookieImpl : public PsidCookie
{
  public:
    static constexpr int SID_SIZE = ProtoSessionID::SIZE;
    static constexpr int OPCODE_SIZE = 1;

    // must be called _before_ the server implementation starts threads; it guarantees
    // that all per thread instances get the same psid cookie hmac key
    static void pre_threading_setup()
    {
        get_key();
    }

    PsidCookieImpl(ServerProto::Factory *psfp)
        : pcfg_(*psfp->proto_context_config),
          now_(pcfg_.now), handwindow_(pcfg_.handshake_window)
    {
        if (pcfg_.tls_auth_enabled())
        {
            ta_hmac_recv_ = pcfg_.tls_auth_context->new_obj();
            ta_hmac_send_ = pcfg_.tls_auth_context->new_obj();

            // init tls_auth hmac (see ProtoContext.reset() case TLS_AUTH; also TLSAuthPreValidate ctor)
            if (pcfg_.key_direction >= 0)
            {
                // key-direction is 0 or 1
                const unsigned int key_dir = pcfg_.key_direction ? OpenVPNStaticKey::INVERSE : OpenVPNStaticKey::NORMAL;
                ta_hmac_send_->init(pcfg_.tls_auth_key.slice(OpenVPNStaticKey::HMAC
                                                             | OpenVPNStaticKey::ENCRYPT | key_dir));
                ta_hmac_recv_->init(pcfg_.tls_auth_key.slice(OpenVPNStaticKey::HMAC
                                                             | OpenVPNStaticKey::DECRYPT | key_dir));
            }
            else
            {
                // key-direction bidirectional mode
                ta_hmac_send_->init(pcfg_.tls_auth_key.slice(OpenVPNStaticKey::HMAC));
                ta_hmac_recv_->init(pcfg_.tls_auth_key.slice(OpenVPNStaticKey::HMAC));
            }
        }

        // initialize psid HMAC context with digest type and key
        const StaticKey &key = get_key();
        hmac_ctx_.init(digest_, key.data(), key.size());
    }

    Intercept intercept(Buffer &pkt_buf, const PsidCookieAddrInfoBase &pcaib) override
    {
        if (!pcfg_.tls_auth_enabled() && !pcfg_.tls_crypt_v2_enabled())
            return Intercept::DECLINE_HANDLING;

        if (pkt_buf.empty())
            return Intercept::EARLY_DROP; // packet validation fails, no opcode

        CookieHelper chelp(pkt_buf[0]);

        const bool is_tls_crypt_v2 = (chelp.is_tls_crypt_v2() && pcfg_.tls_crypt_v2_enabled());

        if (chelp.is_clients_initial_reset())
        {
            if (is_tls_crypt_v2)
                return process_clients_initial_reset_tls_crypt(pkt_buf, pcaib, chelp);
            if (pcfg_.tls_auth_enabled())
                return process_clients_initial_reset_tls_auth(pkt_buf, pcaib);
            return Intercept::EARLY_DROP; // V2 reset, but tls-auth is not configured
        }
        if (is_tls_crypt_v2 && chelp.is_clients_handshake_ack_tls_crypt_v2())
        {
            return process_clients_server_reset_ack_tls_crypt(pkt_buf, pcaib);
        }
        if (pcfg_.tls_auth_enabled() && chelp.is_clients_handshake_ack_tls_auth())
        {
            return process_clients_server_reset_ack_tls_auth(pkt_buf, pcaib, chelp.is_ack_v1());
        }

        // JMD_TODO: log failure?  Logging DDoS?
        return Intercept::EARLY_DROP; // bad op field
    }

    ProtoSessionID get_cookie_psid() override
    {
        ProtoSessionID ret_val = cookie_psid_;
        cookie_psid_.reset();
        return ret_val;
    }

    void provide_psid_cookie_transport(PsidCookieTransportBase::Ptr pctb) override
    {
        pctb_ = std::move(pctb);
    }

#ifndef UNIT_TEST
  private:
#endif
    using CookieHelper = ProtoContext::PsidCookieHelper;

    // Returns true iff the reliable::id_t read from `buf` is within the early-handshake
    // range (0 or 1); false for mid-session values (> 1).
    template <typename Buf>
    static bool read_id_is_early_handshake(Buf &buf)
    {
        reliable::id_t net_id;
        buf.read(&net_id, sizeof(net_id));
        return ntohl(net_id) <= 1;
    }

    // Validates the payload of the third 3WHS packet (client ACK of server HARD_RESET).
    // The "0 or 1" tolerance on pktids matches OpenVPN 2's check_session_hmac_and_pkt_id():
    // anything higher is clearly mid-session traffic, not a 3WHS completion.
    // When has_own_pktid is false (P_ACK_V1 wire format), the own message-id field is
    // absent on the wire and the check is skipped.
    // Sets cookie_psid_ and returns true on success.
    template <typename Buf>
    bool validate_3whs_ack_payload(Buf &buf,
                                   const ProtoSessionID &cli_psid,
                                   const PsidCookieAddrInfoBase &pcaib,
                                   bool has_own_pktid = true)
    {
        // We _should_ have one ACK (for the HARD_RESET previous message).
        if (buf[0] != 1)
            return false;

        buf.advance(1);

        if (!read_id_is_early_handshake(buf))
            return false;

        cookie_psid_.read(buf);

        if (has_own_pktid && !read_id_is_early_handshake(buf))
            return false;

        return check_session_id_hmac(cookie_psid_, cli_psid, pcaib);
    }

    Intercept process_clients_initial_reset_tls_auth(ConstBuffer &pkt_buf, const PsidCookieAddrInfoBase &pcaib)
    {
        static const size_t hmac_size = ta_hmac_recv_->output_size();

        // ovpn_hmac_cmp checks for adequate pkt_buf.size()
        bool pkt_hmac_valid = ta_hmac_recv_->ovpn_hmac_cmp(pkt_buf.c_data(),
                                                           pkt_buf.size(),
                                                           OPCODE_SIZE + SID_SIZE,
                                                           hmac_size,
                                                           PacketIDControl::idsize);
        if (!pkt_hmac_valid)
        {
            // JMD_TODO: log failure?  Logging DDoS?
            return Intercept::DROP_1ST;
        }

        // check for adequate packet size to complete this function
        static const size_t reqd_packet_size
            // clang-format off
            // [op_field]    [cli_psid] [HMAC]      [cli_auth_pktid]          [cli_pktid]
            =  OPCODE_SIZE + SID_SIZE + hmac_size + PacketIDControl::idsize + reliable::id_size;
        // clang-format on
        if (pkt_buf.size() < reqd_packet_size)
        {
            // JMD_TODO: log failure?  Logging DDoS?
            return Intercept::DROP_1ST;
        }

        // "buf_copy" here uses the same underlying data, but has it's own offset; skip
        // past client's op_field.
        ConstBuffer recv_buf_copy(pkt_buf.c_data() + 1, pkt_buf.size() - 1, true);
        // decapsulate_tls_auth
        const ProtoSessionID cli_psid(recv_buf_copy);
        recv_buf_copy.advance(hmac_size);

        PacketIDControl cli_auth_pktid; // a.k.a, replay_packet_id in draft RFC
        cli_auth_pktid.read(recv_buf_copy);

        uint8_t cli_net_id[4]; // a.k.a., packet_id in draft RFC

        recv_buf_copy.read(cli_net_id, sizeof(cli_net_id));

        // start building the server reply HARD_RESET packet
        BufferAllocated send_buf;
        static const Frame &frame = *pcfg_.frame;
        frame.prepare(Frame::WRITE_SSL_INIT, send_buf);

        // set server packet id (a.k.a., msg seq no) which would come from the
        // reliability layer, if we had one
        const reliable::id_t net_id = 0; // no htonl(0) since result is 0
        send_buf.prepend(static_cast<const void *>(&net_id), sizeof(net_id));

        // prepend_dest_psid_and_acks
        cli_psid.prepend(send_buf);
        send_buf.prepend(cli_net_id, sizeof(cli_net_id));
        send_buf.push_front((unsigned char)1);

        // gen head
        PacketIDControlSend svr_auth_pid{};
        svr_auth_pid.write_next(send_buf, true, now_->seconds_since_epoch());
        // make space for tls-auth HMAC
        send_buf.prepend_alloc(ta_hmac_send_->output_size());
        // write source PSID
        const ProtoSessionID srv_psid = calculate_session_id_hmac(cli_psid, pcaib, 0);
        srv_psid.prepend(send_buf);
        // write opcode
        const unsigned char op_field = CookieHelper::get_server_hard_reset_opfield();
        send_buf.push_front(op_field);
        // write hmac
        ta_hmac_send_->ovpn_hmac_gen(send_buf.data(),
                                     send_buf.size(),
                                     OPCODE_SIZE + SID_SIZE,
                                     ta_hmac_send_->output_size(),
                                     PacketIDControl::idsize);

        // consumer's implementation to send the SERVER_HARD_RESET to the client
        bool send_ok = pctb_->psid_cookie_send_const(send_buf, pcaib);
        if (send_ok)
        {
            return Intercept::HANDLE_1ST;
        }

        return Intercept::DROP_1ST;
    }

    Intercept process_clients_server_reset_ack_tls_auth(ConstBuffer &pkt_buf,
                                                        const PsidCookieAddrInfoBase &pcaib,
                                                        bool is_ack_v1)
    {
        static const size_t hmac_size = ta_hmac_recv_->output_size();
        // ovpn_hmac_cmp checks for adequate pkt_buf.size()
        bool pkt_hmac_valid = ta_hmac_recv_->ovpn_hmac_cmp(pkt_buf.c_data(),
                                                           pkt_buf.size(),
                                                           OPCODE_SIZE + SID_SIZE,
                                                           hmac_size,
                                                           PacketIDControl::idsize);
        if (!pkt_hmac_valid)
        {
            // JMD_TODO: log failure?  Logging DDoS?
            return Intercept::DROP_2ND;
        }

        // [op_field][cli_psid][HMAC][cli_auth_pktid][acked][srv_psid] and,
        // for CONTROL_V1 only, a trailing [own_pktid].  P_ACK_V1 has no own
        // message-id on the wire, so its required size is shorter.
        const size_t reqd_packet_size = OPCODE_SIZE + SID_SIZE + hmac_size + PacketIDControl::size() + 5 + SID_SIZE
                                        + (is_ack_v1 ? 0 : reliable::id_size);
        if (pkt_buf.size() < reqd_packet_size)
        {
            // JMD_TODO: log failure?  Logging DDoS?
            return Intercept::DROP_2ND;
        }

        // "buf_copy" here uses the same underlying data, but has it's own offset; skip
        // past client's op_field.
        ConstBuffer recv_buf_copy(pkt_buf.c_data() + 1, pkt_buf.size() - 1, true);
        // decapsulate_tls_auth
        const ProtoSessionID cli_psid(recv_buf_copy);
        recv_buf_copy.advance(hmac_size);

        PacketIDControl cli_auth_pktid; // a.k.a, replay_packet_id in draft RFC
        cli_auth_pktid.read(recv_buf_copy);

        return validate_3whs_ack_payload(recv_buf_copy, cli_psid, pcaib, !is_ack_v1)
                   ? Intercept::HANDLE_2ND
                   : Intercept::DROP_2ND;
    }

    Intercept process_clients_initial_reset_tls_crypt(Buffer &pkt_buf,
                                                      const PsidCookieAddrInfoBase &pcaib,
                                                      const CookieHelper &ch)
    {
        static const size_t hmac_size = pcfg_.tls_crypt_context->digest_size();

        // Check the size before reading any of it. intercept() turns away only an empty
        // datagram, and unlike the tls-auth path there is no hmac comparison ahead of this to
        // vet the length on the way past -- the WKc is what authenticates a packet here, and
        // that is not looked at until below.
        static const size_t reqd_packet_size = TLSCryptContext::hmac_offset;
        if (pkt_buf.size() < reqd_packet_size)
        {
            return Intercept::DROP_1ST;
        }

        ConstBuffer recv_buf_copy(pkt_buf.c_data() + 1, pkt_buf.size() - 1, true);

        ProtoSessionID client_session_id(recv_buf_copy);
        PacketIDControl replay_packet_id;
        replay_packet_id.read(recv_buf_copy);

        // This could be user-configurable so that we could just drop packets here if
        // we don't want to allow clients that don't support re-sending the WKc.
        if (!ch.supports_early_negotiation(replay_packet_id))
            return Intercept::DECLINE_HANDLING;

        // A shallow view, for the same reason the third packet's path takes one: the unwrap
        // trims the WKc off the buffer it is handed, and this one is the caller's.
        Buffer work_buf(pkt_buf);
        TLSCryptInstance::Ptr send = init_tls_crypt_v2(work_buf, OpenVPNStaticKey::ENCRYPT);

        if (!send)
            return Intercept::DROP_1ST;

        // Create synthetic RESET packet payload.
        BufferAllocated payload;
        pcfg_.frame->prepare(Frame::WRITE_SSL_INIT, payload);

        CookieHelper::prepend_TLV(payload);

        PacketIDControl packet_id{.id = 0, .time = 0};
        packet_id.write(payload, true);

        client_session_id.prepend(payload);

        const reliable::id_t acked_packet_id = 0;
        payload.prepend(&acked_packet_id, sizeof(acked_packet_id));
        payload.push_front((unsigned char)1);

        BufferAllocated work;
        // in 'work' we store all the fields that are not supposed to be encrypted
        pcfg_.frame->prepare(Frame::ENCRYPT_WORK, work);
        // make space for HMAC
        work.prepend_alloc(hmac_size);
        // write tls-crypt packet ID
        PacketIDControlSend svr_auth_pid;
        svr_auth_pid.write_next(work, true, now_->seconds_since_epoch());
        // write source PSID
        const ProtoSessionID srv_psid = calculate_session_id_hmac(client_session_id, pcaib, 0);
        srv_psid.prepend(work);
        // write opcode
        work.push_front(CookieHelper::get_server_hard_reset_opfield());

        // compute HMAC using header fields (from 'work') and plaintext
        // payload
        send->hmac_gen(work.data(), TLSCryptContext::hmac_offset, payload.c_data(), payload.size());

        const size_t data_offset = TLSCryptContext::hmac_offset + hmac_size;

        // encrypt the content of 'payload' (packet payload) into 'work'
        const size_t encrypt_bytes = send->encrypt(work.c_data() + TLSCryptContext::hmac_offset,
                                                   work.data() + data_offset,
                                                   work.max_size() - data_offset,
                                                   payload.c_data(),
                                                   payload.size());
        work.inc_size(encrypt_bytes);

        // consumer's implementation to send the SERVER_HARD_RESET to the client
        bool send_ok = pctb_->psid_cookie_send_const(work, pcaib);
        if (send_ok)
            return Intercept::HANDLE_1ST;

        return Intercept::DROP_1ST;
    }

    Intercept process_clients_server_reset_ack_tls_crypt(Buffer &pkt_buf, const PsidCookieAddrInfoBase &pcaib)
    {
        // The unwrap below works on a shallow view over the same bytes, trimming the WKc
        // off it to leave the tls-crypt frame the auth tag covers -- the size everything
        // else here has to work on. pkt_buf keeps the packet as it arrived, so that the
        // session created for this client finds the WKc where it expects it and keys
        // itself.
        Buffer work_buf(pkt_buf);

        TLSCryptInstance::Ptr recv = init_tls_crypt_v2(work_buf, OpenVPNStaticKey::DECRYPT);

        if (!recv)
            return Intercept::DROP_2ND;

        static const size_t hmac_size = pcfg_.tls_crypt_context->digest_size();

        const size_t head_size = TLSCryptContext::hmac_offset;
        const unsigned char *orig_data = work_buf.c_data();

        ConstBuffer recv_buf_copy(work_buf.c_data() + 1, work_buf.size() - 1, true);

        ProtoSessionID client_session_id(recv_buf_copy);
        recv_buf_copy.advance(PacketIDControl::size() + hmac_size);

        BufferAllocated work;
        pcfg_.frame->prepare(Frame::DECRYPT_WORK, work);

        // Decrypt into `work`.
        const size_t decrypt_bytes = recv->decrypt(orig_data + head_size,
                                                   work.data(),
                                                   work.max_size(),
                                                   recv_buf_copy.c_data(),
                                                   recv_buf_copy.size());
        if (!decrypt_bytes)
            return Intercept::DROP_2ND;

        work.inc_size(decrypt_bytes);

        // Verify HMAC.
        if (!recv->hmac_cmp(orig_data, TLSCryptContext::hmac_offset, work.c_data(), work.size()))
            return Intercept::DROP_2ND;

        // Decrypted plaintext layout: ack_count(1) | acked_pktid(4) | peer_session_id(8) | packet_id(4) | payload
        static const size_t reqd_decrypted_size = 1 + reliable::id_size + ProtoSessionID::SIZE + reliable::id_size;
        if (work.size() < reqd_decrypted_size)
            return Intercept::DROP_2ND;

        // The WKc's metadata is judged by the session, not here: it can count the answer
        // against the session it concerns, and a replayed packet meets its replay window.
        return validate_3whs_ack_payload(work, client_session_id, pcaib)
                   ? Intercept::HANDLE_2ND
                   : Intercept::DROP_2ND;
    }

    // key must be common to all threads
    static StaticKey create_key()
    {
        StrongRandomAPI::Ptr rng(new SSLLib::RandomAPI());
        const CryptoAlgs::Alg &alg = CryptoAlgs::get(digest_);

        // guarantee that the key is large enough
        StaticKey key;
        key.init_from_rng(*rng, alg.size());
        return key;
    }

    static const StaticKey &get_key()
    {
        static const StaticKey key = create_key();
        return key;
    }

    /**
     * @brief Calculate the psid cookie, the ProtoSessionID hmac
     *
     * @param cli_psid  Client's protocol session id, ProtoSessionID
     * @param pcaib  Client's address information, reproducibly hashable
     * @param offset  moves the time valid time window backward from current
     * @return ProtoSessionID  the psid cookie
     */
    ProtoSessionID calculate_session_id_hmac(const ProtoSessionID &cli_psid,
                                             const PsidCookieAddrInfoBase &pcaib,
                                             unsigned int offset)
    {
        hmac_ctx_.reset();

        // Get the time window for which the ProtoSessionID hmac is valid.  The window
        // size is an interval given by handwindow/2, one half of the configured
        // handshake timeout, typically 30 seconds.  The valid_time is the count of
        // intervals since the beginning of the epoch.  With offset zero, the valid_time
        // is the server's current interval; with offsets 1 to n, it is the server's nth
        // previous interval.
        //
        // There is the theoretical issue of valid_time wrapping after 2^32 intervals.
        // With 30 second intervals, around the year 4010.  Will not spoil my weekend.
        uint64_t interval = (handwindow_.raw() + 1) / 2;
        uint32_t valid_time = static_cast<uint32_t>(now_->raw() / interval - offset);
        // no endian concerns; hmac is created and checked by the same host
        hmac_ctx_.update(reinterpret_cast<const unsigned char *>(&valid_time),
                         sizeof(valid_time));

        // the memory slab at cli_addr_port of size cli_addrport_size is a reproducibly
        // hashable representation of the client's address and port
        size_t cli_addrport_size;
        const unsigned char *cli_addr_port = pcaib.get_abstract_cli_addrport(cli_addrport_size);
        hmac_ctx_.update(cli_addr_port, cli_addrport_size);

        // add session id of client
        const Buffer cli_psid_buf = cli_psid.get_buf();
        hmac_ctx_.update(cli_psid_buf.c_data(), SID_SIZE);

        // finalize the hmac and package it as the server's ProtoSessionID
        BufferAllocated hmac_result(SSLLib::CryptoAPI::HMACContext::MAX_HMAC_SIZE);
        ProtoSessionID srv_psid;
        hmac_ctx_.final(hmac_result.write_alloc(hmac_ctx_.size()));
        srv_psid.read(hmac_result);

        return srv_psid;
    }

    bool check_session_id_hmac(const ProtoSessionID &srv_psid,
                               const ProtoSessionID &cli_psid,
                               const PsidCookieAddrInfoBase &pcaib)
    {
        // check the current timestamp and the previous one in case the server's clock
        // has moved to the one following that given to the client
        for (unsigned int offset = 0; offset <= 1; ++offset)
        {
            ProtoSessionID calc_psid = calculate_session_id_hmac(cli_psid, pcaib, offset);

            if (srv_psid.match(calc_psid))
            {
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Set up the one TLSCryptInstance a caller needs from a tls-crypt-v2 packet's WKc
     *
     * @param  pkt_buf The packet holding the WKc at the end.
     * @param  slice   OpenVPNStaticKey::ENCRYPT for the object that wraps this
     *                 layer's reply, DECRYPT for the one that reads the client's
     *                 packet.
     * @return The object, keyed. Null on error.
     */
    TLSCryptInstance::Ptr init_tls_crypt_v2(Buffer &pkt_buf, const unsigned int slice)
    {
        // The record the WKc carries dies with this call: nothing here judges it, and the
        // session created for this client unwraps the same WKc for itself.
        ProtoContext::KeyContext::UnwrappedWkc unwrapped;
        TLSCryptInstance::Ptr tls_crypt_server = pcfg_.tls_crypt_context->new_obj_recv();

        if (ProtoContext::KeyContext::unwrap_tls_crypt_wkc(pkt_buf, pcfg_, *tls_crypt_server, unwrapped) != Error::SUCCESS)
            return nullptr;

        const unsigned int key_dir = pcfg_.ssl_factory->mode().is_server()
                                         ? OpenVPNStaticKey::NORMAL
                                         : OpenVPNStaticKey::INVERSE;

        const OpenVPNStaticKey &kc = unwrapped.client_key;

        // ENCRYPT is the zero of the pair, so the bit is what there is to test
        TLSCryptInstance::Ptr instance = (slice & OpenVPNStaticKey::DECRYPT)
                                             ? pcfg_.tls_crypt_context->new_obj_recv()
                                             : pcfg_.tls_crypt_context->new_obj_send();

        instance->init(pcfg_.ssl_factory->libctx(),
                       kc.slice(OpenVPNStaticKey::HMAC | slice | key_dir),
                       kc.slice(OpenVPNStaticKey::CIPHER | slice | key_dir));

        return instance;
    }

    static constexpr CryptoAlgs::Type digest_ = CryptoAlgs::Type::SHA256;

    ProtoContext::ProtoConfig &pcfg_;
    TimePtr now_;
    const Time::Duration &handwindow_;

    OvpnHMACInstance::Ptr ta_hmac_recv_;
    OvpnHMACInstance::Ptr ta_hmac_send_;

    // the psid cookie specific hmac object
    SSLLib::CryptoAPI::HMACContext hmac_ctx_;

    PsidCookieTransportBase::Ptr pctb_;
    ProtoSessionID cookie_psid_;
};

} // namespace openvpn
