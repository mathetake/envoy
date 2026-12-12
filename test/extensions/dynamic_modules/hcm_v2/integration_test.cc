#include "envoy/extensions/filters/http/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/http/router/v3/router.pb.h"
#include "envoy/extensions/filters/network/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"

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

// HCM v2 (https://github.com/mathetake/hcmv2), statically linked as the "hcm_v2" module and
// configured with an HttpConnectionManager as is. It is the terminal filter and takes upstream
// connections from the TCP connection pool of cluster_0. Its HTTP filter is the dynamic modules
// filter running the recorder, a shared object built against the v2 ABI, which adds x-recorder to
// requests and x-recorder-resp to responses, and replies 403 to x-deny.
constexpr absl::string_view HcmConfig = R"EOF(
stat_prefix: hcm_v2
route_config:
  virtual_hosts:
  - name: only
    domains: ["only.example.com"]
    routes:
    - match: {path: "/only"}
      route: {cluster: cluster_0}
  - name: all
    domains: ["*"]
    routes:
    - match: {safe_regex: {regex: "/redirect/[0-9]+"}}
      redirect: {host_redirect: new.example.com}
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
  HcmV2IntegrationTest() : BaseIntegrationTest(GetParam(), ConfigHelper::baseConfig()) {
    skip_tag_extraction_rule_check_ = true;
  }

  void initialize() override {
    TestEnvironment::setEnvVar(
        "ENVOY_DYNAMIC_MODULES_SEARCH_PATH",
        TestEnvironment::substitute("{{ test_rundir }}/test/extensions/dynamic_modules/hcm_v2"), 1);
    config_helper_.addConfigModifier([](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* filter_chain =
          bootstrap.mutable_static_resources()->mutable_listeners(0)->add_filter_chains();
      DynamicModuleNetworkFilterProto hcm_v2;
      hcm_v2.mutable_dynamic_module_config()->set_name("hcm_v2");
      hcm_v2.set_filter_name("hcm_v2");
      hcm_v2.set_terminal_filter(true);
      HttpConnectionManagerProto hcm_config;
      TestUtility::loadFromYaml(std::string(HcmConfig), hcm_config);
      std::ignore = hcm_v2.mutable_filter_config()->PackFrom(hcm_config);

      auto* filter = filter_chain->add_filters();
      filter->set_name("envoy.filters.network.dynamic_modules");
      std::ignore = filter->mutable_typed_config()->PackFrom(hcm_v2);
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

  // The upstream connection went back to the pool and carries the next request.
  client->clearData();
  ASSERT_TRUE(client->write("GET /next HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  ASSERT_TRUE(upstream->waitForData(
      FakeRawConnection::waitForInexactMatch("GET /next HTTP/1.1\r\n"), &request));
  ASSERT_TRUE(upstream->write("HTTP/1.1 204 No Content\r\n\r\n"));
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 204 No Content\r\n"));
  client->close();
}

TEST_P(HcmV2IntegrationTest, UpstreamResetGetsTheRoutersReply) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));

  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->close());
  client->waitForData("reset reason: connection termination", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 503 Service Unavailable\r\n"));

  // The downstream connection stays open, and the next request gets a new upstream connection.
  client->clearData();
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr next;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(next));
  ASSERT_TRUE(next->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(next->write("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"));
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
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

TEST_P(HcmV2IntegrationTest, RouteConfigurationSelectsTheReply) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET /redirect/42?q=1 HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 301 Moved Permanently\r\n"));
  EXPECT_THAT(client->data(),
              testing::HasSubstr("\r\nlocation: http://new.example.com/redirect/42?q=1\r\n"));
  client->clearData();
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: only.example.com\r\n\r\n"));
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 404 Not Found\r\n"));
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
