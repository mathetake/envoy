#include "envoy/extensions/access_loggers/file/v3/file.pb.h"
#include "envoy/extensions/access_loggers/grpc/v3/als.pb.h"
#include "envoy/extensions/compression/brotli/compressor/v3/brotli.pb.h"
#include "envoy/extensions/compression/zstd/compressor/v3/zstd.pb.h"
#include "envoy/extensions/filters/http/compressor/v3/compressor.pb.h"
#include "envoy/extensions/filters/http/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/http/lua/v3/lua.pb.h"
#include "envoy/extensions/filters/http/router/v3/router.pb.h"
#include "envoy/extensions/filters/network/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/filters/network/http_connection_manager/v3/http_connection_manager.pb.h"
#include "envoy/service/accesslog/v3/als.pb.h"

#include "source/common/protobuf/utility.h"

#include "test/common/http/http2/http2_frame.h"
#include "test/integration/base_overload_integration_test.h"
#include "test/integration/integration.h"
#include "test/integration/socket_interface_swap.h"
#include "test/test_common/environment.h"
#include "test/test_common/utility.h"

#include "brotli/decode.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "zstd.h"

namespace Envoy {
namespace {

using Http::Http2::Http2Frame;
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

  void createUpstreams() override {
    BaseIntegrationTest::createUpstreams();
    if (grpc_access_log_) {
      addFakeUpstream(Http::CodecType::HTTP2);
    }
  }

  void initialize() override {
    TestEnvironment::setEnvVar(
        "ENVOY_DYNAMIC_MODULES_SEARCH_PATH",
        TestEnvironment::substitute("{{ test_rundir }}/test/extensions/dynamic_modules/hcm_v2"), 1);
    config_helper_.addConfigModifier([this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      if (grpc_access_log_) {
        auto* cluster = bootstrap.mutable_static_resources()->add_clusters();
        cluster->MergeFrom(bootstrap.static_resources().clusters(0));
        cluster->set_name("accesslog");
        ConfigHelper::setHttp2(*cluster);
      }
      auto* filter_chain =
          bootstrap.mutable_static_resources()->mutable_listeners(0)->add_filter_chains();
      DynamicModuleNetworkFilterProto hcm_v2;
      hcm_v2.mutable_dynamic_module_config()->set_name("hcm_v2");
      hcm_v2.set_filter_name("hcm_v2");
      hcm_v2.set_terminal_filter(true);
      HttpConnectionManagerProto hcm_config;
      TestUtility::loadFromYaml(std::string(HcmConfig), hcm_config);
      if (tracing_) {
        hcm_config.mutable_tracing();
        hcm_config.mutable_route_config()
            ->mutable_virtual_hosts(1)
            ->mutable_routes(1)
            ->mutable_decorator()
            ->set_operation("hcm-v2-op");
      }
      if (keepalive_) {
        auto* keepalive =
            hcm_config.mutable_http2_protocol_options()->mutable_connection_keepalive();
        keepalive->mutable_interval()->CopyFrom(
            Protobuf::util::TimeUtil::MillisecondsToDuration(100));
        keepalive->mutable_timeout()->CopyFrom(
            Protobuf::util::TimeUtil::MillisecondsToDuration(100));
        keepalive->mutable_interval_jitter()->set_value(0);
      }
      if (stream_flush_timeout_.has_value()) {
        hcm_config.mutable_stream_flush_timeout()->CopyFrom(
            Protobuf::util::TimeUtil::MillisecondsToDuration(stream_flush_timeout_->count()));
      }
      if (drain_timeout_.has_value()) {
        hcm_config.mutable_drain_timeout()->CopyFrom(
            Protobuf::util::TimeUtil::MillisecondsToDuration(drain_timeout_->count()));
      }
      if (!access_log_path_.empty()) {
        envoy::extensions::access_loggers::file::v3::FileAccessLog file_log;
        file_log.set_path(access_log_path_);
        file_log.mutable_log_format()->mutable_text_format_source()->set_inline_string(
            "%GRPC_STATUS% %GRPC_STATUS_NUMBER% %QUERY_PARAMS(DECODED)% %UPSTREAM_PROTOCOL% "
            "%COMMON_DURATION(DS_RX_BEG:DS_CX_END)% "
            R"(%COALESCE({"operators":[{"command":"REQ","param":"x-missing"},"RESPONSE_CODE"]}))"
            "% %ROUTE_RESOLUTION_COUNT% %UPSTREAM_DETECTED_CLOSE_TYPE%\n");
        auto* access_log = hcm_config.add_access_log();
        access_log->set_name("file");
        std::ignore = access_log->mutable_typed_config()->PackFrom(file_log);
      }
      if (grpc_access_log_) {
        envoy::extensions::access_loggers::grpc::v3::HttpGrpcAccessLogConfig grpc_log;
        auto* common = grpc_log.mutable_common_config();
        common->set_log_name("hcm_v2");
        common->set_transport_api_version(envoy::config::core::v3::ApiVersion::V3);
        common->mutable_grpc_service()->mutable_envoy_grpc()->set_cluster_name("accesslog");
        common->mutable_buffer_size_bytes()->set_value(1);
        grpc_log.add_additional_request_headers_to_log("x-logged");
        auto* access_log = hcm_config.add_access_log();
        access_log->set_name("grpc");
        std::ignore = access_log->mutable_typed_config()->PackFrom(grpc_log);
      }
      if (!compressor_.empty()) {
        envoy::extensions::filters::http::compressor::v3::Compressor compressor;
        auto* library = compressor.mutable_compressor_library();
        library->set_name(compressor_);
        if (compressor_ == "zstd") {
          envoy::extensions::compression::zstd::compressor::v3::Zstd zstd;
          zstd.set_enable_checksum(true);
          std::ignore = library->mutable_typed_config()->PackFrom(zstd);
        } else {
          envoy::extensions::compression::brotli::compressor::v3::Brotli brotli;
          std::ignore = library->mutable_typed_config()->PackFrom(brotli);
        }
        auto* filters = hcm_config.mutable_http_filters();
        auto* filter = filters->Add();
        filter->set_name("compressor");
        std::ignore = filter->mutable_typed_config()->PackFrom(compressor);
        // The router stays the last one.
        filters->SwapElements(filters->size() - 1, filters->size() - 2);
      }
      if (lua_) {
        envoy::extensions::filters::http::lua::v3::Lua lua;
        lua.mutable_default_source_code()->set_inline_string(R"(
          function envoy_on_request(handle)
            local body = handle:body()
            handle:headers():add("x-lua-body", body:getBytes(0, body:length()))
            body:setBytes(string.upper(body:getBytes(0, body:length())))
          end
          function envoy_on_response(handle)
            handle:headers():add("x-lua-version", jit.version)
          end
        )");
        auto* filters = hcm_config.mutable_http_filters();
        auto* filter = filters->Add();
        filter->set_name("envoy.filters.http.lua");
        std::ignore = filter->mutable_typed_config()->PackFrom(lua);
        // The router stays the last one.
        filters->SwapElements(filters->size() - 1, filters->size() - 2);
      }
      if (!upstream_log_path_.empty()) {
        auto* router = hcm_config.mutable_http_filters(hcm_config.http_filters_size() - 1);
        envoy::extensions::filters::http::router::v3::Router router_config;
        envoy::extensions::access_loggers::file::v3::FileAccessLog file_log;
        file_log.set_path(upstream_log_path_);
        file_log.mutable_log_format()->mutable_text_format_source()->set_inline_string(
            "%ACCESS_LOG_TYPE% %RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% %PROTOCOL% "
            "%UPSTREAM_CLUSTER%\n");
        auto* upstream_log = router_config.add_upstream_log();
        upstream_log->set_name("upstream");
        std::ignore = upstream_log->mutable_typed_config()->PackFrom(file_log);
        std::ignore = router->mutable_typed_config()->PackFrom(router_config);
      }
      std::ignore = hcm_v2.mutable_filter_config()->PackFrom(hcm_config);

      auto* filter = filter_chain->add_filters();
      filter->set_name("envoy.filters.network.dynamic_modules");
      std::ignore = filter->mutable_typed_config()->PackFrom(hcm_v2);
    });
    BaseIntegrationTest::initialize();
  }

  std::optional<std::chrono::milliseconds> drain_timeout_;
  std::optional<std::chrono::milliseconds> stream_flush_timeout_;
  std::string access_log_path_;
  std::string upstream_log_path_;
  bool tracing_{};
  bool keepalive_{};
  // The library of a compressor filter before the router: "zstd" or "brotli".
  std::string compressor_;

  // The body of a response that the compressor filter compresses with `encoding`, and what it
  // compresses.
  std::pair<std::string, std::string> compressedResponse(const std::string& encoding) {
    compressor_ = encoding == "br" ? "brotli" : encoding;
    initialize();
    IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
    EXPECT_TRUE(client->write(fmt::format(
        "GET /text HTTP/1.1\r\nhost: example.com\r\naccept-encoding: {}\r\n\r\n", encoding)));
    FakeRawConnectionPtr upstream;
    EXPECT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
    std::string request;
    EXPECT_TRUE(
        upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n"), &request));
    std::string body;
    for (int i = 0; i < 2000; i++) {
      body += fmt::format("line {} of a body of text\n", i % 37);
    }
    EXPECT_TRUE(upstream->write(
        fmt::format("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{}",
                    body.size(), body)));
    client->waitForData("\r\n0\r\n\r\n", false);
    const std::string response = client->data();
    client->close();
    EXPECT_THAT(response, testing::StartsWith("HTTP/1.1 200 OK\r\n"));
    EXPECT_THAT(response,
                testing::HasSubstr(fmt::format("\r\ncontent-encoding: {}\r\n", encoding)));
    EXPECT_THAT(response, testing::HasSubstr("\r\ntransfer-encoding: chunked\r\n"));
    // The chunks of the body make the compressed stream.
    std::string compressed;
    size_t at = response.find("\r\n\r\n") + 4;
    while (true) {
      const size_t line_end = response.find("\r\n", at);
      if (line_end == std::string::npos) {
        ADD_FAILURE() << "an unfinished chunk";
        break;
      }
      const size_t size = std::stoul(response.substr(at, line_end - at), nullptr, 16);
      if (size == 0) {
        break;
      }
      compressed += response.substr(line_end + 2, size);
      at = line_end + 2 + size + 2;
    }
    EXPECT_LT(compressed.size(), body.size() / 4);
    return {compressed, body};
  }
  bool lua_{};
  bool grpc_access_log_{};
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

// The access log sends each entry to a gRPC access log service, on one stream whose first message
// names the server's node.
TEST_P(HcmV2IntegrationTest, TheAccessLogSendsEntriesToAGrpcService) {
  grpc_access_log_ = true;
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  FakeRawConnectionPtr upstream;
  FakeHttpConnectionPtr log_connection;
  FakeStreamPtr log_stream;
  for (const std::string path : {"/first", "/second"}) {
    ASSERT_TRUE(client->write(
        absl::StrCat("GET ", path, " HTTP/1.1\r\nhost: example.com\r\nx-logged: yes\r\n\r\n")));
    if (upstream == nullptr) {
      ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
    }
    ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch(path.c_str())));
    upstream->clearData();
    ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
    client->waitForData("\r\n\r\nok", false);
    client->clearData();

    if (log_stream == nullptr) {
      ASSERT_TRUE(fake_upstreams_[1]->waitForHttpConnection(*dispatcher_, log_connection));
      ASSERT_TRUE(log_connection->waitForNewStream(*dispatcher_, log_stream));
    }
    envoy::service::accesslog::v3::StreamAccessLogsMessage message;
    ASSERT_TRUE(log_stream->waitForGrpcMessage(*dispatcher_, message));
    if (path == "/first") {
      EXPECT_EQ(log_stream->headers().getPathValue(),
                "/envoy.service.accesslog.v3.AccessLogService/StreamAccessLogs");
      EXPECT_TRUE(TestUtility::protoEqual(message.identifier().node(),
                                          test_server_->server().localInfo().node()));
      EXPECT_EQ(message.identifier().log_name(), "hcm_v2");
    } else {
      EXPECT_FALSE(message.has_identifier());
    }
    ASSERT_EQ(message.http_logs().log_entry_size(), 1);
    const auto& entry = message.http_logs().log_entry(0);
    EXPECT_EQ(entry.request().path(), path);
    EXPECT_EQ(entry.request().request_headers().at("x-logged"), "yes");
    EXPECT_EQ(entry.response().response_code().value(), 200);
    EXPECT_EQ(entry.common_properties().upstream_cluster(), "cluster_0");
  }
  test_server_->waitForCounter("dynamicmodulescustom.access_logs.grpc_access_log.logs_written", testing::Eq(2));
  client->close();
  ASSERT_TRUE(log_connection->close());
  ASSERT_TRUE(log_connection->waitForDisconnect());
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

TEST_P(HcmV2IntegrationTest, RequestsGoUpstreamOverHttp2ToAnHttp2Cluster) {
  setUpstreamProtocol(Http::CodecType::HTTP2);
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(
      client->write("POST /h2 HTTP/1.1\r\nhost: example.com\r\ncontent-length: 2\r\n\r\nhi"));

  FakeHttpConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForHttpConnection(*dispatcher_, upstream));
  FakeStreamPtr stream;
  ASSERT_TRUE(upstream->waitForNewStream(*dispatcher_, stream));
  ASSERT_TRUE(stream->waitForEndStream(*dispatcher_));
  EXPECT_EQ(stream->headers().getMethodValue(), "POST");
  EXPECT_EQ(stream->headers().getPathValue(), "/h2");
  EXPECT_EQ(stream->headers().getHostValue(), "example.com");
  EXPECT_FALSE(stream->headers().get(Http::LowerCaseString("x-recorder")).empty());
  EXPECT_EQ(stream->body().toString(), "hi");

  stream->encodeHeaders(Http::TestResponseHeaderMapImpl{{":status", "200"}}, false);
  stream->encodeData("ok", false);
  stream->encodeTrailers(Http::TestResponseTrailerMapImpl{{"x-t", "1"}});
  client->waitForData("\r\n0\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nx-recorder-resp: 1\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\n\r\n2\r\nok\r\n0\r\n\r\n"));

  // The upstream connection goes back to the pool with its HTTP/2 session, and carries the next
  // request as its next stream.
  client->clearData();
  ASSERT_TRUE(client->write("GET /again HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeStreamPtr next;
  ASSERT_TRUE(upstream->waitForNewStream(*dispatcher_, next));
  ASSERT_TRUE(next->waitForEndStream(*dispatcher_));
  EXPECT_EQ(next->headers().getPathValue(), "/again");
  next->encodeHeaders(Http::TestResponseHeaderMapImpl{{":status", "204"}}, true);
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 204 No Content\r\n"));
  EXPECT_EQ(test_server_->counter("cluster.cluster_0.upstream_cx_total")->value(), 1);
  client->close();
}

TEST_P(HcmV2IntegrationTest, APooledHttp2ConnectionTheUpstreamGoesAwayFromIsReplaced) {
  setUpstreamProtocol(Http::CodecType::HTTP2);
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET /h2 HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeHttpConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForHttpConnection(*dispatcher_, upstream));
  FakeStreamPtr stream;
  ASSERT_TRUE(upstream->waitForNewStream(*dispatcher_, stream));
  ASSERT_TRUE(stream->waitForEndStream(*dispatcher_));
  stream->encodeHeaders(Http::TestResponseHeaderMapImpl{{":status", "204"}}, true);
  client->waitForData("\r\n\r\n", false);

  // The pool closes the idle connection that the upstream goes away from.
  upstream->encodeGoAway();
  ASSERT_TRUE(upstream->waitForDisconnect());

  client->clearData();
  ASSERT_TRUE(client->write("GET /again HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeHttpConnectionPtr another;
  ASSERT_TRUE(fake_upstreams_[0]->waitForHttpConnection(*dispatcher_, another));
  ASSERT_TRUE(another->waitForNewStream(*dispatcher_, stream));
  ASSERT_TRUE(stream->waitForEndStream(*dispatcher_));
  EXPECT_EQ(stream->headers().getPathValue(), "/again");
  stream->encodeHeaders(Http::TestResponseHeaderMapImpl{{":status", "200"}}, true);
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  EXPECT_EQ(test_server_->counter("cluster.cluster_0.upstream_cx_total")->value(), 2);
  client->close();
}

// HCM v2's Lua filter runs its scripts in the LuaJIT Envoy is built with.
TEST_P(HcmV2IntegrationTest, ALuaScriptRewritesTheBody) {
  lua_ = true;
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(
      client->write("POST /lua HTTP/1.1\r\nhost: example.com\r\ncontent-length: 5\r\n\r\nhello"));

  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  std::string request;
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("HELLO"), &request));
  EXPECT_THAT(request, testing::HasSubstr("\r\nx-lua-body: hello\r\n"));
  EXPECT_THAT(request, testing::HasSubstr("\r\ncontent-length: 5\r\n"));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nx-lua-version: LuaJIT 2.1"));
  client->close();
}

// HCM v2 is linked with the zstd that Envoy is built with, through bindings to another release
// of it: what its compressor filter writes is a frame that this zstd reads back.
TEST_P(HcmV2IntegrationTest, AResponseIsCompressedWithZstandard) {
  const auto [frame, body] = compressedResponse("zstd");
  std::string plain(body.size() + 1, '\0');
  const size_t decoded = ZSTD_decompress(plain.data(), plain.size(), frame.data(), frame.size());
  ASSERT_FALSE(ZSTD_isError(decoded)) << ZSTD_getErrorName(decoded);
  plain.resize(decoded);
  EXPECT_EQ(plain, body);
}

// So is it with the Brotli that Envoy is built with.
TEST_P(HcmV2IntegrationTest, AResponseIsCompressedWithBrotli) {
  const auto [stream, body] = compressedResponse("br");
  std::string plain(body.size() + 1, '\0');
  size_t decoded = plain.size();
  ASSERT_EQ(BrotliDecoderDecompress(stream.size(), reinterpret_cast<const uint8_t*>(stream.data()),
                                    &decoded, reinterpret_cast<uint8_t*>(plain.data())),
            BROTLI_DECODER_RESULT_SUCCESS);
  plain.resize(decoded);
  EXPECT_EQ(plain, body);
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

// A connection of a listener that drains closes after its next response, once the drain timeout
// has passed.
// With tracing on, a request is sampled by its request ID, which carries the decision upstream, and
// the response names the route decorator's operation.
TEST_P(HcmV2IntegrationTest, TracingSamplesRequestsAndDecoratesResponses) {
  tracing_ = true;
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET /path HTTP/1.1\r\nhost: example.com\r\n"
                            "x-request-id: 12345678-1234-4234-1234-123456789012\r\n\r\n"));

  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  std::string request;
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n"), &request));
  EXPECT_THAT(request,
              testing::HasSubstr("\r\nx-request-id: 12345678-1234-9234-1234-123456789012\r\n"));
  EXPECT_THAT(request, testing::Not(testing::HasSubstr("x-envoy-decorator-operation")));

  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nx-envoy-decorator-operation: hcm-v2-op\r\n"));
  test_server_->waitForCounter("dynamicmodulescustom.http.hcm_v2.tracing.random_sampling", testing::Eq(1));
  client->close();
}

TEST_P(HcmV2IntegrationTest, ListenerDrainClosesTheConnectionAfterItsNextResponse) {
  drain_strategy_ = Server::DrainStrategy::Immediate;
  drain_time_ = std::chrono::seconds(999);
  drain_timeout_ = std::chrono::milliseconds(100);
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET /before HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  std::string request;
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n"), &request));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::Not(testing::HasSubstr("connection: close")));

  BufferingStreamDecoderPtr admin_response =
      IntegrationUtil::makeSingleRequest(lookupPort("admin"), "POST", "/drain_listeners?graceful",
                                         "", Http::CodecType::HTTP1, version_);
  EXPECT_EQ(admin_response->headers().getStatusValue(), "200");

  client->clearData();
  ASSERT_TRUE(client->write("GET /after HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  ASSERT_TRUE(upstream->waitForData(
      FakeRawConnection::waitForInexactMatch("GET /after HTTP/1.1\r\n"), &request));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  client->waitForDisconnect(true);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nconnection: close\r\n"));
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_cx_drain_close")->value(), 1);
}

// The router's upstream log has a line for each try, as of its end.
TEST_P(HcmV2IntegrationTest, TheRouterLogsEachTry) {
  upstream_log_path_ = TestEnvironment::temporaryPath(TestUtility::uniqueFilename());
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_EQ(waitForAccessLog(upstream_log_path_), "UpstreamEnd 200 - 2 HTTP/1.1 cluster_0");
  client->close();
}

// The access log formats a gRPC request's status, its decoded query, the upstream protocol, the
// first value of several commands, how often the route was picked and how the upstream closed.
TEST_P(HcmV2IntegrationTest, TheAccessLogFormatsGrpcStatusesAndQueries) {
  access_log_path_ = TestEnvironment::temporaryPath(TestUtility::uniqueFilename());
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("POST /s/m?a=%41%2F HTTP/1.1\r\nhost: example.com\r\n"
                            "content-type: application/grpc\r\ncontent-length: 0\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\n"
                              "grpc-status: 5\r\ncontent-length: 0\r\n\r\n"));
  client->waitForData("grpc-status: 5", false);
  EXPECT_EQ(waitForAccessLog(access_log_path_), "NotFound 5 a=A/ HTTP/1.1 - 200 1 Normal");
  client->close();
}

// A try whose upstream closes before it answers is logged with its flag.
TEST_P(HcmV2IntegrationTest, TheRouterLogsATryTheUpstreamCutShort) {
  upstream_log_path_ = TestEnvironment::temporaryPath(TestUtility::uniqueFilename());
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->close());
  client->waitForData("HTTP/1.1 503", false);
  EXPECT_EQ(waitForAccessLog(upstream_log_path_), "UpstreamEnd 0 UC 0 HTTP/1.1 cluster_0");
  client->close();
}

// Reads frames until one of the given type on the given stream.
AssertionResult readFrameUntil(IntegrationTcpClient& client, Http2Frame::Type type,
                               uint32_t stream_id, Http2Frame& found) {
  for (int i = 0; i < 16; ++i) {
    AssertionResult header = client.waitForData(Http2Frame::HeaderSize);
    if (!header) {
      return header;
    }
    Http2Frame frame;
    frame.setHeader(client.data());
    client.clearData(Http2Frame::HeaderSize);
    const uint32_t size = frame.payloadSize();
    if (size > 0) {
      AssertionResult payload = client.waitForData(size);
      if (!payload) {
        return payload;
      }
      frame.setPayload(client.data());
      client.clearData(size);
    }
    // Http2Frame::streamId() gives 0 for frames without a payload.
    const std::string bytes(frame);
    const uint32_t id = (static_cast<uint32_t>(static_cast<uint8_t>(bytes[5]) & 0x7f) << 24) |
                        (static_cast<uint32_t>(static_cast<uint8_t>(bytes[6])) << 16) |
                        (static_cast<uint32_t>(static_cast<uint8_t>(bytes[7])) << 8) |
                        static_cast<uint32_t>(static_cast<uint8_t>(bytes[8]));
    if (frame.type() == type && id == stream_id) {
      found = frame;
      return AssertionSuccess();
    }
  }
  return AssertionFailure() << "no such frame in the first 16";
}

// A client that opens with the HTTP/2 connection preface gets HTTP/2, and its streams are served
// on their own, going upstream over HTTP/1.1.
TEST_P(HcmV2IntegrationTest, Http2StreamsAreServedOnTheirOwn) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write(Http2Frame::Preamble, false, false));
  ASSERT_TRUE(client->write(std::string(Http2Frame::makeEmptySettingsFrame()), false, false));
  const uint32_t first = Http2Frame::makeClientStreamId(0);
  ASSERT_TRUE(client->write(std::string(Http2Frame::makeRequest(first, "example.com", "/h2")),
                            false, false));

  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  std::string request;
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n"), &request));
  EXPECT_THAT(request, testing::StartsWith("GET /h2 HTTP/1.1\r\n"));
  EXPECT_THAT(request, testing::HasSubstr("\r\nx-recorder: 1\r\n"));

  // The filter answers the second stream while the first waits for the upstream.
  const uint32_t second = Http2Frame::makeClientStreamId(1);
  ASSERT_TRUE(client->write(
      std::string(Http2Frame::makeRequest(second, "example.com", "/deny", {{"x-deny", "1"}})),
      false, false));
  Http2Frame frame;
  ASSERT_TRUE(readFrameUntil(*client, Http2Frame::Type::Data, second, frame));
  EXPECT_EQ(std::string(frame).substr(Http2Frame::HeaderSize), "denied");
  EXPECT_TRUE(frame.endStream());

  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  ASSERT_TRUE(readFrameUntil(*client, Http2Frame::Type::Headers, first, frame));
  EXPECT_EQ(frame.responseStatus(), Http2Frame::ResponseStatus::Ok);
  EXPECT_FALSE(frame.endStream());
  // The body and the end of the stream can come in separate frames.
  std::string body;
  do {
    ASSERT_TRUE(readFrameUntil(*client, Http2Frame::Type::Data, first, frame));
    body += std::string(frame).substr(Http2Frame::HeaderSize);
  } while (!frame.endStream());
  EXPECT_EQ(body, "ok");
  client->close();
}

// The HTTP/2 codec stats are named in the server's scope, as Envoy's codec names them.
TEST_P(HcmV2IntegrationTest, AStreamTheClientResetsCountsInTheHttp2CodecStats) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write(Http2Frame::Preamble, false, false));
  ASSERT_TRUE(client->write(std::string(Http2Frame::makeEmptySettingsFrame()), false, false));
  const uint32_t stream = Http2Frame::makeClientStreamId(0);
  ASSERT_TRUE(client->write(std::string(Http2Frame::makePostRequest(stream, "example.com", "/")),
                            false, false));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));

  ASSERT_TRUE(client->write(
      std::string(Http2Frame::makeResetStreamFrame(stream, Http2Frame::ErrorCode::Cancel)), false,
      false));
  test_server_->waitForCounter("dynamicmodulescustom.http2.rx_reset", testing::Eq(1));
  test_server_->waitForCounter("dynamicmodulescustom.http.hcm_v2.downstream_rq_rx_reset", testing::Eq(1));
  ASSERT_TRUE(upstream->waitForDisconnect());
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http2.tx_reset")->value(), 0);
  client->close();
}

TEST_P(HcmV2IntegrationTest, AnUnansweredHttp2KeepaliveClosesTheConnection) {
  keepalive_ = true;
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write(Http2Frame::Preamble, false, false));
  ASSERT_TRUE(client->write(std::string(Http2Frame::makeEmptySettingsFrame()), false, false));
  Http2Frame frame;
  ASSERT_TRUE(readFrameUntil(*client, Http2Frame::Type::Ping, 0, frame));
  EXPECT_EQ(frame.payloadSize(), 8);
  test_server_->waitForCounter("dynamicmodulescustom.http2.keepalive_timeout", testing::Eq(1));
  client->waitForDisconnect();
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_cx_destroy_local")->value(), 1);
}

// A response whose end the client's window holds back is reset at the stream flush timeout.
TEST_P(HcmV2IntegrationTest, AResponseTheClientsWindowHoldsBackIsResetAtTheFlushTimeout) {
  stream_flush_timeout_ = std::chrono::milliseconds(100);
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write(Http2Frame::Preamble, false, false));
  // SETTINGS_INITIAL_WINDOW_SIZE: each stream may get 4 bytes.
  ASSERT_TRUE(client->write(
      std::string(Http2Frame::makeSettingsFrame(Http2Frame::SettingsFlags::None, {{0x4, 4}})),
      false, false));
  const uint32_t stream = Http2Frame::makeClientStreamId(0);
  ASSERT_TRUE(client->write(std::string(Http2Frame::makeRequest(stream, "example.com", "/")), false,
                            false));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123456789"));

  Http2Frame frame;
  ASSERT_TRUE(readFrameUntil(*client, Http2Frame::Type::RstStream, stream, frame));
  test_server_->waitForCounter("dynamicmodulescustom.http2.tx_flush_timeout", testing::Eq(1));
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_rq_rx_reset")->value(), 0);
  client->close();
}

// Writes to the matched connection return EAGAIN until they are resumed, so that its write buffer
// backs up past the 1024 byte limit.
class HcmV2FlowControlIntegrationTest : public SocketInterfaceSwap, public HcmV2IntegrationTest {
public:
  HcmV2FlowControlIntegrationTest() : SocketInterfaceSwap(Network::Socket::Type::Stream) {
    config_helper_.setBufferLimits(1024, 1024);
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HcmV2FlowControlIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                         TestUtility::ipTestParamsToString);

TEST_P(HcmV2FlowControlIntegrationTest, UpstreamReadsStopWhileTheClientIsBackedUp) {
  initialize();
  write_matcher_->setSourcePort(lookupPort("listener_0"));
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));

  write_matcher_->setWriteReturnsEgain();
  ASSERT_TRUE(
      upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 8192\r\n\r\n" + std::string(4096, 'a')));
  test_server_->waitForCounter("cluster.cluster_0.upstream_flow_control_paused_reading_total",
                               testing::Ge(1));
  write_matcher_->setResumeWrites();
  test_server_->waitForCounter("cluster.cluster_0.upstream_flow_control_resumed_reading_total",
                               testing::Ge(1));
  ASSERT_TRUE(upstream->write(std::string(4096, 'b')));
  client->waitForData(std::string(4096, 'a') + std::string(4096, 'b'), false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  client->close();
}

TEST_P(HcmV2FlowControlIntegrationTest, ClientReadsStopWhileTheUpstreamIsBackedUp) {
  initialize();
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(
      client->write("POST / HTTP/1.1\r\nhost: example.com\r\ncontent-length: 8192\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));

  write_matcher_->setDestinationPort(fake_upstreams_[0]->localAddress()->ip()->port());
  write_matcher_->setWriteReturnsEgain();
  ASSERT_TRUE(client->write(std::string(4096, 'a')));
  test_server_->waitForCounter("cluster.cluster_0.upstream_flow_control_backed_up_total",
                               testing::Ge(1));
  test_server_->waitForCounter("dynamicmodulescustom.http.hcm_v2.downstream_flow_control_paused_reading_total",
                               testing::Ge(1));
  write_matcher_->setResumeWrites();
  test_server_->waitForCounter("cluster.cluster_0.upstream_flow_control_drained_total",
                               testing::Ge(1));
  test_server_->waitForCounter("dynamicmodulescustom.http.hcm_v2.downstream_flow_control_resumed_reading_total",
                               testing::Ge(1));
  ASSERT_TRUE(client->write(std::string(4096, 'b')));
  const std::string body = std::string(4096, 'a') + std::string(4096, 'b');
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch(body.c_str())));

  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"));
  client->waitForData("\r\n\r\n", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  client->close();
}

// The overload manager reads the fake resource monitor, whose pressure the test sets.
class HcmV2OverloadIntegrationTest : public BaseOverloadIntegrationTest,
                                     public HcmV2IntegrationTest {
public:
  void initializeWith(absl::string_view action) {
    setupOverloadManagerConfig(TestUtility::parseYaml<envoy::config::overload::v3::OverloadAction>(
        absl::StrCat("name: ", action, R"EOF(
triggers:
- name: envoy.resource_monitors.testonly.fake_resource_monitor
  threshold: {value: 0.9}
)EOF")));
    config_helper_.addConfigModifier([this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      *bootstrap.mutable_overload_manager() = overload_manager_config_;
    });
    initialize();
    updateResource(0);
  }

  void initializeWithPoint(absl::string_view point) {
    setupOverloadManagerConfig(TestUtility::parseYaml<envoy::config::overload::v3::LoadShedPoint>(
        absl::StrCat("name: ", point, R"EOF(
triggers:
- name: envoy.resource_monitors.testonly.fake_resource_monitor
  threshold: {value: 0.9}
)EOF")));
    config_helper_.addConfigModifier([this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      *bootstrap.mutable_overload_manager() = overload_manager_config_;
    });
    initialize();
    updateResource(0);
  }

  void setPointPressure(absl::string_view point, double pressure) {
    updateResource(pressure);
    test_server_->waitForGauge(absl::StrCat("overload.", point, ".scale_percent"),
                               testing::Eq(pressure >= 0.9 ? 100 : 0));
  }

  void setPressure(absl::string_view action, double pressure) {
    updateResource(pressure);
    test_server_->waitForGauge(absl::StrCat("overload.", action, ".active"),
                               testing::Eq(pressure >= 0.9 ? 1 : 0));
  }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, HcmV2OverloadIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                         TestUtility::ipTestParamsToString);

TEST_P(HcmV2OverloadIntegrationTest, RequestsAreShedWhileTheServerStopsAcceptingThem) {
  constexpr absl::string_view action = "envoy.overload_actions.stop_accepting_requests";
  initializeWith(action);
  setPressure(action, 0.9);
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  client->waitForData("envoy overloaded", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 503 Service Unavailable\r\n"));
  EXPECT_THAT(client->data(), testing::Not(testing::HasSubstr("x-envoy-local-overloaded")));
  EXPECT_THAT(client->data(), testing::Not(testing::HasSubstr("x-recorder-resp")));
  client->close();
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_rq_overload_close")->value(), 1);
  EXPECT_EQ(test_server_->counter("cluster.cluster_0.upstream_cx_total")->value(), 0);

  setPressure(action, 0);
  client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  client->close();
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_rq_overload_close")->value(), 1);
}

// As for a draining listener, the connection closes once the drain timeout has passed.
TEST_P(HcmV2OverloadIntegrationTest, ConnectionsCloseAfterTheirResponseWhileKeepAliveIsDisabled) {
  constexpr absl::string_view action = "envoy.overload_actions.disable_http_keepalive";
  drain_timeout_ = std::chrono::milliseconds(100);
  initializeWith(action);
  setPressure(action, 0.9);
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  client->waitForDisconnect(true);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  EXPECT_THAT(client->data(), testing::HasSubstr("\r\nconnection: close\r\n"));
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_cx_overload_disable_keepalive")->value(),
            1);
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_cx_drain_close")->value(), 1);
}

TEST_P(HcmV2OverloadIntegrationTest, AnHttp1ConnectionGetsA500WhileItsDispatchIsAborted) {
  constexpr absl::string_view point = "envoy.load_shed_points.http1_server_abort_dispatch";
  initializeWithPoint(point);
  setPointPressure(point, 0.9);
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  client->waitForData("Internal Server Error", false);
  client->waitForDisconnect(true);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 500 Internal Server Error\r\n"));
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.downstream_rq_overload_close")->value(), 1);
  EXPECT_EQ(test_server_->counter("cluster.cluster_0.upstream_cx_total")->value(), 0);

  setPointPressure(point, 0);
  client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  FakeRawConnectionPtr upstream;
  ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(upstream));
  ASSERT_TRUE(upstream->waitForData(FakeRawConnection::waitForInexactMatch("\r\n\r\n")));
  ASSERT_TRUE(upstream->write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
  client->waitForData("\r\n\r\nok", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 200 OK\r\n"));
  client->close();
}

TEST_P(HcmV2OverloadIntegrationTest, TheRouterReplies503WhileTheFilterCheckSheds) {
  constexpr absl::string_view point = "envoy.load_shed_points.http_downstream_filter_check";
  initializeWithPoint(point);
  setPointPressure(point, 0.9);
  IntegrationTcpClientPtr client = makeTcpConnection(lookupPort("listener_0"));
  ASSERT_TRUE(client->write("GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
  client->waitForData("envoy overloaded", false);
  EXPECT_THAT(client->data(), testing::StartsWith("HTTP/1.1 503 Service Unavailable\r\n"));
  EXPECT_EQ(test_server_->counter("dynamicmodulescustom.http.hcm_v2.rq_overload_local_reply")->value(), 1);
  EXPECT_EQ(test_server_->counter("cluster.cluster_0.upstream_cx_total")->value(), 0);
  client->close();
}

} // namespace
} // namespace Envoy
