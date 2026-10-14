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


#include <openvpn/io/io.hpp>

#include <cstdint>
#include <string>

#include <asio/error_code.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/address_v6.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ip/udp.hpp>
#include <asio/socket_base.hpp>
#include <asio/system_error.hpp>
#include <gtest/gtest.h>

#include <openvpn/common/platform.hpp> // NOLINT(misc-include-cleaner): for OPENVPN_PLATFORM_WIN
#include <openvpn/transport/bindlocal.hpp>

namespace BindLocal = openvpn::BindLocal;

namespace {

const openvpn_io::ip::udp::endpoint v4_remote(openvpn_io::ip::address_v4::loopback(), 1194);
const openvpn_io::ip::udp::endpoint v6_remote(openvpn_io::ip::address_v6::loopback(), 1194);

// Hard-coding a port would make the suite fail against whatever else happens to
// hold it, so take one the kernel just confirmed is free.
std::uint16_t free_udp_port(openvpn_io::io_context &ioc)
{
    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());
    sock.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::address_v4::any(), 0));
    return sock.local_endpoint().port();
}

bool have_ipv6(openvpn_io::io_context &ioc)
{
    try
    {
        openvpn_io::ip::udp::socket sock(ioc);
        sock.open(v6_remote.protocol());
        sock.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::address_v6::any(), 0));
        return true;
    }
    catch (const openvpn_io::system_error &)
    {
        return false;
    }
}

} // namespace

TEST(BindLocal, DisabledDoesNotBind)
{
    openvpn_io::io_context ioc;
    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    const BindLocal::Config config;
    ASSERT_EQ(BindLocal::bind(sock, config, v4_remote, false), "");

    // Windows getsockname() fails on an unbound socket; POSIX reports port 0.
    openvpn_io::error_code sock_error;
    const auto local = sock.local_endpoint(sock_error);
    EXPECT_TRUE(sock_error || local.port() == 0);
}

TEST(BindLocal, LportPinsSourcePort)
{
    openvpn_io::io_context ioc;
    const std::uint16_t port = free_udp_port(ioc);

    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;
    config.port = port;

    ASSERT_EQ(BindLocal::bind(sock, config, v4_remote, false), "");
    EXPECT_EQ(sock.local_endpoint().port(), port);
    EXPECT_TRUE(sock.local_endpoint().address().is_unspecified());
}

TEST(BindLocal, LocalAndLportPinBoth)
{
    openvpn_io::io_context ioc;
    const std::uint16_t port = free_udp_port(ioc);

    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;
    config.addr = "127.0.0.1";
    config.port = port;

    ASSERT_EQ(BindLocal::bind(sock, config, v4_remote, false), "");
    EXPECT_EQ(sock.local_endpoint().port(), port);
    EXPECT_EQ(sock.local_endpoint().address().to_string(), "127.0.0.1");
}

TEST(BindLocal, BareBindUsesAnEphemeralPort)
{
    openvpn_io::io_context ioc;
    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;

    ASSERT_EQ(BindLocal::bind(sock, config, v4_remote, false), "");
    EXPECT_NE(sock.local_endpoint().port(), 0);
    EXPECT_TRUE(sock.local_endpoint().address().is_unspecified());
}

TEST(BindLocal, WildcardFollowsTheRemoteFamily)
{
    openvpn_io::io_context ioc;
    if (!have_ipv6(ioc))
    {
        GTEST_SKIP() << "host has no usable IPv6";
    }

    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v6_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;

    ASSERT_EQ(BindLocal::bind(sock, config, v6_remote, false), "");
    EXPECT_TRUE(sock.local_endpoint().address().is_v6());
}

TEST(BindLocal, FamilyMismatchIsRejected)
{
    openvpn_io::io_context ioc;
    if (!have_ipv6(ioc))
    {
        GTEST_SKIP() << "host has no usable IPv6";
    }

    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v6_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;
    config.addr = "192.168.1.5";

    const std::string err = BindLocal::bind(sock, config, v6_remote, false);
    EXPECT_NE(err.find("192.168.1.5"), std::string::npos) << err;
    EXPECT_NE(err.find("IPv4"), std::string::npos) << err;
}

TEST(BindLocal, MalformedLocalAddressIsReported)
{
    openvpn_io::io_context ioc;
    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;
    config.addr = "not-an-address";

    EXPECT_FALSE(BindLocal::bind(sock, config, v4_remote, false).empty());
}

// A pinned source port is exclusive, which is the whole point: two clients
// asking for the same one must be told, not silently share it.
TEST(BindLocal, SourcePortCollisionIsReported)
{
    openvpn_io::io_context ioc;
    const std::uint16_t port = free_udp_port(ioc);

    openvpn_io::ip::udp::socket held(ioc);
    held.open(v4_remote.protocol());
    held.bind(openvpn_io::ip::udp::endpoint(openvpn_io::ip::address_v4::any(), port));

    openvpn_io::ip::udp::socket sock(ioc);
    sock.open(v4_remote.protocol());

    BindLocal::Config config;
    config.enabled = true;
    config.port = port;

    EXPECT_FALSE(BindLocal::bind(sock, config, v4_remote, false).empty());
}

// Windows' SO_REUSEADDR permits binding a port already in use, so it is never set there.
TEST(BindLocal, StreamSocketReuseAddrIsPosixOnly)
{
    openvpn_io::io_context ioc;
    openvpn_io::ip::tcp::socket sock(ioc);
    const openvpn_io::ip::tcp::endpoint remote(openvpn_io::ip::address_v4::loopback(), 1194);
    sock.open(remote.protocol());

    BindLocal::Config config;
    config.enabled = true;

    ASSERT_EQ(BindLocal::bind(sock, config, remote, true), "");
    EXPECT_NE(sock.local_endpoint().port(), 0);

    openvpn_io::socket_base::reuse_address reuse;
    sock.get_option(reuse);
#ifdef OPENVPN_PLATFORM_WIN
    EXPECT_FALSE(reuse.value());
#else
    EXPECT_TRUE(reuse.value());
#endif
}

// dco-win reaches the same decision through resolve_addr() without ever calling
// bind(), so the two must agree on what a config means.
TEST(BindLocal, ResolveAddrWildcardMatchesRemoteFamily)
{
    openvpn_io::ip::address addr;
    const BindLocal::Config config;

    ASSERT_EQ(BindLocal::resolve_addr(config, false, addr), "");
    EXPECT_TRUE(addr.is_v4());
    EXPECT_TRUE(addr.is_unspecified());

    ASSERT_EQ(BindLocal::resolve_addr(config, true, addr), "");
    EXPECT_TRUE(addr.is_v6());
    EXPECT_TRUE(addr.is_unspecified());
}

TEST(BindLocal, ResolveAddrReturnsTheConfiguredAddress)
{
    openvpn_io::ip::address addr;
    BindLocal::Config config;
    config.enabled = true;
    config.addr = "10.11.12.13";

    ASSERT_EQ(BindLocal::resolve_addr(config, false, addr), "");
    EXPECT_EQ(addr.to_string(), "10.11.12.13");
}

TEST(BindLocal, ResolveAddrRejectsAFamilyMismatch)
{
    openvpn_io::ip::address addr;
    BindLocal::Config config;
    config.enabled = true;
    config.addr = "10.11.12.13";

    EXPECT_FALSE(BindLocal::resolve_addr(config, true, addr).empty());
}

#ifdef OPENVPN_PLATFORM_WIN

#include <openvpn/dco/ovpndcowinpeer.hpp>

namespace OvpnDcoWin = openvpn::OvpnDcoWin;

// dco-win expresses the bind through the driver ioctl rather than bind(), so
// these assert the bytes that actually reach the driver. Windows CI runs the
// unit tests (msbuild.yml testPreset, x86 and x64), so they do execute.

TEST(OvpnDcoWinPeer, LportReachesTheDriverAsTheLocalPort)
{
    OVPN_NEW_PEER peer = {};
    const openvpn_io::ip::udp::endpoint remote(openvpn_io::ip::make_address("203.0.113.7"), 1194);

    BindLocal::Config config;
    config.enabled = true;
    config.addr = "10.11.12.13";
    config.port = 58137;

    ASSERT_EQ(OvpnDcoWin::set_peer_endpoints(peer, remote, config), "");

    EXPECT_EQ(peer.Local.Addr4.sin_family, AF_INET);
    EXPECT_EQ(::ntohs(peer.Local.Addr4.sin_port), 58137);
    EXPECT_EQ(::ntohl(peer.Local.Addr4.sin_addr.s_addr), 0x0a0b0c0dU);

    EXPECT_EQ(peer.Remote.Addr4.sin_family, AF_INET);
    EXPECT_EQ(::ntohs(peer.Remote.Addr4.sin_port), 1194);
    EXPECT_EQ(::ntohl(peer.Remote.Addr4.sin_addr.s_addr), 0xcb007107U);
}

// The pre-existing behaviour: no bind asked for still needs a valid family and
// a wildcard local, which is what the driver expects.
TEST(OvpnDcoWinPeer, NoBindLeavesWildcardAndPortZero)
{
    OVPN_NEW_PEER peer = {};
    const openvpn_io::ip::udp::endpoint remote(openvpn_io::ip::make_address("203.0.113.7"), 1194);

    const BindLocal::Config config;
    ASSERT_EQ(OvpnDcoWin::set_peer_endpoints(peer, remote, config), "");

    EXPECT_EQ(peer.Local.Addr4.sin_family, AF_INET);
    EXPECT_EQ(peer.Local.Addr4.sin_port, 0);
    EXPECT_EQ(peer.Local.Addr4.sin_addr.s_addr, 0u);
}

TEST(OvpnDcoWinPeer, IPv6RemoteFillsTheV6Union)
{
    OVPN_NEW_PEER peer = {};
    const openvpn_io::ip::udp::endpoint remote(openvpn_io::ip::make_address("2001:db8::7"), 1194);

    BindLocal::Config config;
    config.enabled = true;
    config.port = 58137;

    ASSERT_EQ(OvpnDcoWin::set_peer_endpoints(peer, remote, config), "");

    EXPECT_EQ(peer.Local.Addr6.sin6_family, AF_INET6);
    EXPECT_EQ(::ntohs(peer.Local.Addr6.sin6_port), 58137);
    EXPECT_EQ(peer.Remote.Addr6.sin6_family, AF_INET6);
    EXPECT_EQ(::ntohs(peer.Remote.Addr6.sin6_port), 1194);
}

TEST(OvpnDcoWinPeer, FamilyMismatchIsReportedAndNothingIsWritten)
{
    OVPN_NEW_PEER peer = {};
    const openvpn_io::ip::udp::endpoint remote(openvpn_io::ip::make_address("2001:db8::7"), 1194);

    BindLocal::Config config;
    config.enabled = true;
    config.addr = "10.11.12.13";

    EXPECT_FALSE(OvpnDcoWin::set_peer_endpoints(peer, remote, config).empty());
    EXPECT_EQ(peer.Remote.Addr6.sin6_family, 0);
}

#endif
