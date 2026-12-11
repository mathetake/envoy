#include "envoy/extensions/filters/http/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/http/router/v3/router.pb.h"
#include "envoy/extensions/filters/network/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"
#include "envoy/extensions/filters/network/tcp_proxy/v3/tcp_proxy.pb.h"

#include "source/common/protobuf/utility.h"

#include "test/integration/integration.h"
#include "test/test_common/environment.h"
#include "test/test_common/utility.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace {

using DynamicModuleNetworkFilterProto =
    envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter;
using HttpConnectionManagerProto =
    envoy::extensions::filters::network::http_connection_manager::v3::HttpConnectionManager;
using TcpProxyProto = envoy::extensions::filters::network::tcp_proxy::v3::TcpProxy;

// HCM v2 (https://github.com/mathetake/hcmv2), statically linked as the "hcm_v2" module and
// configured with an HttpConnectionManager as is. Until it is a terminal filter, it sends requests
// upstream through tcp_proxy. Its HTTP filter is the dynamic modules filter running the recorder, a
// shared object built against the v2 ABI, which adds x-recorder to requests and x-recorder-resp to
// responses, and replies 403 to x-deny.
constexpr absl::string_view HcmConfig = R"EOF(
stat_prefix: hcm_v2
route_config:
  virtual_hosts:
  - name: all
    domains: ["*"]
    routes:
    - match: {prefix: "/"}
      route: {cluster: cluster_0}
http_filters:
- name: recorder
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
    dynamic_module_config: {name: hcm_v2_recorder_v2}
    filter_name: recorder
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
)EOF";

class HcmV2IntegrationTest : public testing::TestWithParam<Network::Address::IpVersion>,
                             public BaseIntegrationTest {
public:
  HcmV2IntegrationTest() : BaseIntegrationTest(GetParam(), ConfigHelper::tcpProxyConfig()) {
    skip_tag_extraction_rule_check_ = true;
  }

  void initialize() override {
    TestEnvironment::setEnvVar(
        "ENVOY_DYNAMIC_MODULES_SEARCH_PATH",
        TestEnvironment::substitute("{{ test_rundir }}/test/extensions/dynamic_modules/hcm_v2"), 1);
    config_helper_.addConfigModifier([](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* filter_chain =
          bootstrap.mutable_static_resources()->mutable_listeners(0)->mutable_filter_chains(0);
      auto tcp_proxy = filter_chain->filters(0);
      auto tcp_proxy_config = MessageUtil::anyConvert<TcpProxyProto>(tcp_proxy.typed_config());
      // HCM v2 hands the request to tcp_proxy as early data, before the upstream connects.
      tcp_proxy_config.mutable_max_early_data_bytes()->set_value(65536);
      std::ignore = tcp_proxy.mutable_typed_config()->PackFrom(tcp_proxy_config);

      DynamicModuleNetworkFilterProto hcm_v2;
      hcm_v2.mutable_dynamic_module_config()->set_name("hcm_v2");
      hcm_v2.set_filter_name("hcm_v2");
      HttpConnectionManagerProto hcm_config;
      TestUtility::loadFromYaml(std::string(HcmConfig), hcm_config);
      std::ignore = hcm_v2.mutable_filter_config()->PackFrom(hcm_config);

      filter_chain->clear_filters();
      auto* filter = filter_chain->add_filters();
      filter->set_name("envoy.filters.network.dynamic_modules");
      std::ignore = filter->mutable_typed_config()->PackFrom(hcm_v2);
      filter_chain->add_filters()->CopyFrom(tcp_proxy);
    });
    BaseIntegrationTest::initialize();
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HcmV2IntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                         TestUtility::ipTestParamsToString);

TEST_P(HcmV2IntegrationTest, RequestAndResponseGoThroughTheFilter) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET /path HTTP/1.1\r\nhost: example.com\r\n\r\n"));

  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  std::string request;
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n"), &request));
  EXPECT_THAT(request, testing::StartsWith("GET /path HTTP/1.1\r\n"));
  EXPECT_THAT(request, testing::HasSubstr("\r\nx-recorder: 1\r\n"));

  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nx-recorder-resp: 1\r\n"));
  client->close();
}

TEST_P(HcmV2IntegrationTest, FilterSendsALocalReply) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\nx-deny: 1\r\n\r\n"));
  client->waitForData("\r\n\r\ndenied", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 403 Forbidden\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nx-denied: yes\r\n"));
  client->close();
}

TEST_P(HcmV2IntegrationTest, MalformedRequestGetsABadRequestAndTheConnectionCloses) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("NOT A REQUEST\r\n\r\n"));
  client->waitForDisconnect();
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 400 Bad Request\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nconnection: close\r\n"));
}

} // namespace
} // namespace Envoy
