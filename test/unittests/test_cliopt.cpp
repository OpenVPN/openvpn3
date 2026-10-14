#include <iostream>
#include <utility>
#include "test_common.hpp"

/* if initproces.hpp is not included, mingw/windows compilation fails with
 * weird stack struct creation related errors in OpenSSL */
#include <openvpn/init/initprocess.hpp>
#include <openvpn/time/asiotimer.hpp>

#include <client/ovpncli.hpp>
#include <openvpn/client/cliopt.hpp>
#include <openvpn/transport/bindlocal.hpp>

using namespace openvpn;

/* The config parser checks for valid certificates, provide valid ones */
std::string dummysecp256cert = "-----BEGIN CERTIFICATE-----\n"
                               "MIIBETCBuAIJAImY2B4ODlQuMAoGCCqGSM49BAMCMBExDzANBgNVBAMMBnNlcnZl\n"
                               "cjAeFw0yMjA4MzAxNTA3NDJaFw0zMjA4MjcxNTA3NDJaMBExDzANBgNVBAMMBnNl\n"
                               "cnZlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDwU0GWKxTxYXP/L448OlaQr\n"
                               "fhF2p83eg/55LJB7Aiq7xckQImGa3w2heo01hFQXQ/4mK3wsLZr7ZZl7IDC4hhMw\n"
                               "CgYIKoZIzj0EAwIDSAAwRQIhAKDmwivsD4qjRtbaXmUNc3src6oFOCus32ZRZw0p\n"
                               "Oz9zAiBZ47YdsJ985ID5COg1+nCKk+0d7jWjICbPcODHyzH4fg==\n"
                               "-----END CERTIFICATE-----\n";

std::string dummysecp256key = "-----BEGIN PRIVATE KEY-----\n"
                              "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbzZUYL0jZM05vB2O\n"
                              "kIKcA1OxSKw9ZVQ8UnlUCf6l/8ChRANCAAQ8FNBlisU8WFz/y+OPDpWkK34RdqfN\n"
                              "3oP+eSyQewIqu8XJECJhmt8NoXqNNYRUF0P+Jit8LC2a+2WZeyAwuIYT\n"
                              "-----END PRIVATE KEY-----\n";

std::string certconfig = "<ca>\n"
                         + dummysecp256cert + "</ca>\n"
                         + "<cert>\n"
                         + dummysecp256cert + "</cert>\n"
                         + "<key>\n" + dummysecp256key
                         + "</key>\n";

std::string minimalConfig = certconfig + "\n"
                            + "client\n"
                              "remote wooden.box\n";

class ValidConfigs : public testing::TestWithParam<std::string>
{
};
using config_error = std::pair<std::string, std::string>;
class InvalidConfigs : public testing::TestWithParam<config_error>
{
};

void load_client_config(const std::string &config_content)
{
    OptionList options;
    ClientOptions::Config config;
    config.clientconf.dco = true;
    config.proto_context_options.reset(new ProtoContextCompressionOptions());

    const ClientAPI::OpenVPNClientHelper client_helper;
    const ParseClientConfig conf = ParseClientConfig::parse(config_content);

    auto parsed_config = ParseClientConfig::parse(config_content, nullptr, options);

    const ClientOptions cliopt(options, config);
}

TEST_P(ValidConfigs, ValidConfig)
{
    load_client_config(GetParam());
}

TEST_P(InvalidConfigs, ConfigThrowsOptionError)
{
    OVPN_EXPECT_THROW(
        load_client_config(GetParam().first),
        option_error,
        GetParam().second);
}

TEST(Config, MissingRequiredOption)
{
    const ParseClientConfig conf = ParseClientConfig::parse("mode server");
    EXPECT_EQ(conf.error(), true);
    EXPECT_TRUE(conf.message().find("option_error: remote option not specified") != std::string::npos);
}

INSTANTIATE_TEST_SUITE_P(
    optionError,
    InvalidConfigs,
    testing::Values(
        config_error{std::string("remote wooden.box\n") + "mode server"
                         + "\n<ca>\n" + dummysecp256cert + "</ca>\n",
                     "option 'cert' not found"},
        config_error{minimalConfig + "mode", "Only 'mode p2p' supported"},
        config_error{minimalConfig + "mode server", "Only 'mode p2p' supported"},
        config_error{minimalConfig + "key-method 1", "Only 'key-method 2' is supported"},
        config_error{minimalConfig + "fragment", "sorry, 'fragment' directive is not supported"}));

TEST(Config, ParseUnknownOption)
{
    OVPN_EXPECT_THROW(
        load_client_config(minimalConfig + "bikeshed-color green"),
        ErrorCode,
        "UNKNOWN/UNSUPPORTED OPTIONS");
}

INSTANTIATE_TEST_SUITE_P(
    minimalConfigs,
    ValidConfigs,
    testing::Values(
        /* A duplicate option should not cause our parser to fail */
        minimalConfig + "cipher AES-192-CBC\ncipher AES-256-GCM\n",
        /* Bikeshed colour is ignored should throw no error */
        minimalConfig + "ignore-unknown-option bikeshed-colour bikeshed-color\n"
                        "ignore-unknown-option danish axe phk\n"
                        "bikeshed-colour green",
        minimalConfig + "setenv opt bikeshed-paint silver with sparkling",
        /* warnings, but no errors */
        minimalConfig + "tun-ipv6\n",
        minimalConfig + "opt-verify\n"));

TEST(Config, ParseManagement)
{
    OVPN_EXPECT_THROW(
        load_client_config(minimalConfig + "management-is-blue"),
        ErrorCode,
        "OpenVPN management interface is not supported by this client");

    OVPN_EXPECT_THROW(
        load_client_config(minimalConfig + "management"),
        ErrorCode,
        "OpenVPN management interface is not supported by this client");
}

TEST(Config, DuplicateOptionsSets)
{
    /* Do the whole dance to get a ClientOption object to access the list */
    OptionList options;
    ClientOptions::Config config;
    config.clientconf.dco = false;
    config.proto_context_options = new ProtoContextCompressionOptions();

    const ClientAPI::OpenVPNClientHelper client_helper;

    const ParseClientConfig conf = ParseClientConfig::parse(minimalConfig);

    auto parsed_config = ParseClientConfig::parse(minimalConfig, nullptr, options);

    const ClientOptions cliopt(options, config);

    const std::vector<std::unordered_set<std::string>> allsets = {
        cliopt.settings_feature_not_implemented_fatal,
        cliopt.settings_feature_not_implemented_warn,
        cliopt.settings_ignoreSilently,
        cliopt.settings_ignoreWithWarning,
        cliopt.settings_pushonlyoptions,
        cliopt.settings_removedOptions,
        cliopt.settings_serverOnlyOptions,
        cliopt.settings_standalone_options};

    std::unordered_set<std::string> allOptions;

    for (auto set : allsets)
    {
        for (const auto &optname : set)
        {
            /* Use an expection instead of an assert to get the name of the option
             * that is a duplicate */
            if (allOptions.contains(optname))
                throw std::runtime_error("duplicate element: " + optname);
            allOptions.insert(optname);
        }
    }
}

TEST(Config, DcoCompatibility)
{
    for (auto optname : ClientOptions::dco_incompatible_opts)
    {
        ClientAPI::Config api_config;

        /* If we just use http-proxy without argument, we will bail out for
         * missing parameter instead */
        if (optname == "http-proxy")
            optname = "proto tcp\nhttp-proxy 1.1.1.1 8080";

        api_config.dco = true;
        api_config.content = minimalConfig + optname;
        ClientAPI::OpenVPNClientHelper client_helper;
        auto eval = client_helper.eval_config(api_config);

        EXPECT_FALSE(eval.dcoCompatible);

        OVPN_EXPECT_THROW(
            load_client_config(minimalConfig + optname),
            option_error,
            "ERR_INVALID_CONFIG: option_error: dco_compatibility: config/options are not compatible with dco");
    }
}

TEST(Config, ServerCertInEval)
{
    ClientAPI::Config api_config;
    api_config.content = minimalConfig;

    ClientAPI::OpenVPNClientHelper client_helper;
    auto eval = client_helper.eval_config(api_config);

    EXPECT_FALSE(eval.vpnCa.empty());
}


TEST(Config, ServerOptionsPresentInErrorMsg)
{
    const std::vector<std::string> server_options = {"server 10.0.0.0 255.255.255.0",
                                                     "push \"foo bar\""};

    for (auto &option : server_options)
    {
        auto optname = option.substr(0, option.find(' '));
        auto expected_error_string = "Server only option: " + optname;

        OVPN_EXPECT_THROW(
            load_client_config(minimalConfig + option),
            ErrorCode,
            expected_error_string);
    }
}

TEST(Config, UnknownOptionsPresentInErrorMsg)
{
    const std::vector<std::string> server_options = {"make-a-lot-of-noise", "water-the-plants"};

    for (auto &option : server_options)
    {
        auto optname = option.substr(0, option.find(' '));
        auto expected_error_string = "UNKNOWN/UNSUPPORTED OPTIONS: " + optname;

        OVPN_EXPECT_THROW(
            load_client_config(minimalConfig + option),
            ErrorCode,
            expected_error_string);
    }
}

TEST(Config, MultipleOptionErrors)
{
    std::ostringstream os;
    os << "OpenVPN management interface is not supported by this client: management\n";
    os << "UNKNOWN/UNSUPPORTED OPTIONS: lol,lal";

    OVPN_EXPECT_THROW(
        load_client_config(minimalConfig + "management\nlol\nlal"),
        ErrorCode,
        os.str());
}

INSTANTIATE_TEST_SUITE_P(
    clientPull,
    ValidConfigs,
    testing::Values(
        /* Should not trigger an error, even without --client in place */
        certconfig + "\nremote 1.2.3.4\ntls-client\npull\n",
        /* Should not trigger an error. Redundant options are no problem */
        certconfig + "\nremote 1.2.3.4\ntls-client\npull\nclient\n",
        certconfig + "\nremote 1.2.3.4\npull\nclient\n",
        certconfig + "\nremote 1.2.3.4\nclient\ntls-client\n"));

INSTANTIATE_TEST_SUITE_P(
    clientPull,
    InvalidConfigs,
    testing::Values(
        config_error{certconfig + "\nremote 1.2.3.4\n",
                     "option_error: Neither 'client' nor both 'tls-client' and 'pull' options declared. OpenVPN3 client only supports --client mode."},
        config_error{certconfig + "\nremote 1.2.3.4\ntls-client\n",
                     "option_error: Neither 'client' nor both 'tls-client' and 'pull' options declared. OpenVPN3 client only supports --client mode."},
        config_error{certconfig + "\nremote 1.2.3.4\npull\n",
                     "option_error: Neither 'client' nor both 'tls-client' and 'pull' options declared. OpenVPN3 client only supports --client mode."}));

TEST(Config, MetaOptionInContent)
{
    OptionList options;
    auto cfg = minimalConfig + "\n# OVPN_ACCESS_SERVER_AAA=BBB";

    OptionList::KeyValueList kvl;
    kvl.push_back(new OptionList::KeyValue("OVPN_ACCESS_SERVER_CCC", "DDD"));

    auto parsed_config = ParseClientConfig::parse(cfg, &kvl, options);

    ClientOptions::Config config;
    config.clientconf.dco = true;
    config.proto_context_options.reset(new ProtoContextCompressionOptions());
    const ClientOptions cliopt(options, config);

    auto opt = options.get("AAA");
    ASSERT_TRUE(opt.meta());
    ASSERT_EQ(opt.get(1, 256), "BBB");

    opt = options.get("CCC");
    ASSERT_TRUE(opt.meta());
    ASSERT_EQ(opt.get(1, 256), "DDD");
}

INSTANTIATE_TEST_SUITE_P(
    localBind,
    InvalidConfigs,
    testing::Values(
        config_error{minimalConfig + "nobind\nbind\n", "bind and nobind can't be used together"},
        config_error{minimalConfig + "nobind\nlport 4000\n", "lport and nobind don't make sense when used together"},
        config_error{minimalConfig + "nobind\nlocal 192.0.2.1\n", "local and nobind don't make sense when used together"},
        config_error{minimalConfig + "lport 70000\n", "bad lport port number: 70000"},
        config_error{minimalConfig + "local vpn.example.com\n", "local vpn.example.com is not an IP address"}));

namespace {

/**
 * @brief Build ClientOptions the way ClientAPI does and return its source bind.
 * @param profile_extra Directives appended to the minimal profile.
 * @param api Settings as an app would pass them.
 * @return The bind the socket transports would apply.
 */
BindLocal::Config local_bind_for(const std::string &profile_extra, const ClientAPI::Config &api = {})
{
    OptionList options;
    ClientOptions::Config config;
    config.clientconf.import_client_settings(api);
    config.clientconf.dco = true;
    config.proto_context_options.reset(new ProtoContextCompressionOptions());

    ParseClientConfig::parse(minimalConfig + profile_extra, nullptr, options);

    const ClientOptions cliopt(options, config);
    return cliopt.local_bind_config();
}

} // namespace

TEST(LocalBind, NoDirectiveLeavesTheSocketUnbound)
{
    EXPECT_FALSE(local_bind_for("").enabled);
    EXPECT_FALSE(local_bind_for("nobind\n").enabled);
}

TEST(LocalBind, ProfileDirectivesAreReflected)
{
    const BindLocal::Config both = local_bind_for("local 192.0.2.1\nlport 4000\n");
    EXPECT_TRUE(both.enabled);
    EXPECT_EQ(both.addr, "192.0.2.1");
    EXPECT_EQ(both.port, 4000);

    const BindLocal::Config bare = local_bind_for("bind\n");
    EXPECT_TRUE(bare.enabled);
    EXPECT_EQ(bare.addr, "");
    EXPECT_EQ(bare.port, 0);
}

TEST(LocalBind, ApiSettingsReplaceTheProfile)
{
    ClientAPI::Config api;
    api.bindLocalPort = "5000";

    const BindLocal::Config result = local_bind_for("local 192.0.2.1\nlport 4000\n", api);
    EXPECT_TRUE(result.enabled);
    EXPECT_EQ(result.addr, "192.0.2.1");
    EXPECT_EQ(result.port, 5000);
}

TEST(LocalBind, ApiSettingsEnableABindTheProfileLacks)
{
    ClientAPI::Config api;
    api.bindLocalAddress = "2001:db8::1";

    const BindLocal::Config result = local_bind_for("", api);
    EXPECT_TRUE(result.enabled);
    EXPECT_EQ(result.addr, "2001:db8::1");
    EXPECT_EQ(result.port, 0);
}

// Profiles written for OpenVPN 2 nearly always carry nobind.
TEST(LocalBind, ApiSettingsOverrideProfileNobind)
{
    ClientAPI::Config api;
    api.bindLocalPort = "5000";

    const BindLocal::Config result = local_bind_for("nobind\n", api);
    EXPECT_TRUE(result.enabled);
    EXPECT_EQ(result.port, 5000);
}

TEST(LocalBind, ApiSettingsOverrideAConflictingProfileNobind)
{
    ClientAPI::Config api;
    api.bindLocalPort = "33512";

    const BindLocal::Config result = local_bind_for("nobind\nlport 33505\n", api);
    EXPECT_TRUE(result.enabled);
    EXPECT_EQ(result.port, 33512);
}

TEST(LocalBind, ProfileLocalSurvivesAnApiPortOverNobind)
{
    ClientAPI::Config api;
    api.bindLocalPort = "5000";

    const BindLocal::Config result = local_bind_for("nobind\nlocal 192.0.2.1\n", api);
    EXPECT_TRUE(result.enabled);
    EXPECT_EQ(result.addr, "192.0.2.1");
    EXPECT_EQ(result.port, 5000);
}

TEST(LocalBind, ForceNobindIgnoresTheProfile)
{
    ClientAPI::Config api;
    api.forceNobind = true;

    EXPECT_FALSE(local_bind_for("local 192.0.2.1\nlport 4000\nbind\n", api).enabled);
    // the profile's own conflicts no longer matter once the app has decided
    EXPECT_FALSE(local_bind_for("nobind\nlport 4000\n", api).enabled);
}

TEST(LocalBind, ForceNobindConflictsWithApiSettings)
{
    ClientAPI::Config api;
    api.forceNobind = true;
    api.bindLocalPort = "5000";

    OVPN_EXPECT_THROW(local_bind_for("", api),
                      option_error,
                      "forceNobind can't be used with bindLocalAddress or bindLocalPort");
}

TEST(LocalBind, InvalidApiSettingsAreRejected)
{
    ClientAPI::Config port;
    port.bindLocalPort = "banana";
    OVPN_EXPECT_THROW(local_bind_for("", port), option_error, "bad bindLocalPort port number: banana");

    ClientAPI::Config addr;
    addr.bindLocalAddress = "vpn.example.com";
    OVPN_EXPECT_THROW(local_bind_for("", addr), option_error, "bindLocalAddress vpn.example.com is not an IP address");
}

TEST(LocalBind, EvalConfigReportsBindErrors)
{
    ClientAPI::OpenVPNClientHelper client_helper;

    ClientAPI::Config conflict;
    conflict.content = minimalConfig + "nobind\nlport 4000\n";
    ClientAPI::EvalConfig eval = client_helper.eval_config(conflict);
    EXPECT_TRUE(eval.error);
    EXPECT_NE(eval.message.find("lport and nobind don't make sense when used together"), std::string::npos) << eval.message;

    ClientAPI::Config overridden = std::move(conflict);
    overridden.bindLocalPort = "5000";
    eval = client_helper.eval_config(overridden);
    EXPECT_FALSE(eval.error) << eval.message;

    ClientAPI::Config bad_port;
    bad_port.content = minimalConfig;
    bad_port.bindLocalPort = "banana";
    eval = client_helper.eval_config(bad_port);
    EXPECT_TRUE(eval.error);
    EXPECT_NE(eval.message.find("bad bindLocalPort port number: banana"), std::string::npos) << eval.message;
}

TEST(LocalBind, ConnectionBlockDirectivesAreReported)
{
    testLog->startCollecting();
    local_bind_for("<connection>\nremote 192.0.2.5 1194\nlport 4000\nlocal 192.0.2.1\nbind\nnobind\n</connection>\n");
    const std::string log = testLog->stopCollecting();

    for (const char *directive : {"lport", "local", "bind", "nobind"})
    {
        const std::string note = std::string("NOTE: ") + directive + " directive is not currently supported in <connection> blocks";
        EXPECT_NE(log.find(note), std::string::npos) << note;
    }
}
