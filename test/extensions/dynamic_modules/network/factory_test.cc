#include "envoy/config/route/v3/route.pb.h"
#include "envoy/config/trace/v3/http_tracer.pb.h"
#include "envoy/extensions/filters/network/dynamic_modules/v3/dynamic_modules.pb.h"
#include "envoy/extensions/transport_sockets/tls/v3/secret.pb.h"

#include "source/common/stats/custom_stat_namespaces_impl.h"
#include "source/extensions/dynamic_modules/abi/abi.h"
#include "source/extensions/dynamic_modules/dynamic_modules.h"
#include "source/extensions/filters/network/dynamic_modules/factory.h"

#include "test/extensions/dynamic_modules/util.h"
#include "test/mocks/config/mocks.h"
#include "test/mocks/event/mocks.h"
#include "test/mocks/init/mocks.h"
#include "test/mocks/network/mocks.h"
#include "test/mocks/server/factory_context.h"
#include "test/mocks/server/tracer_factory.h"
#include "test/mocks/tracing/mocks.h"
#include "test/test_common/environment.h"
#include "test/test_common/registry.h"
#include "test/test_common/status_utility.h"
#include "test/test_common/test_runtime.h"
#include "test/test_common/utility.h"

namespace Envoy {
namespace Server {
namespace Configuration {

using ::Envoy::StatusHelpers::HasStatusMessage;
using ::Envoy::StatusHelpers::IsOk;
using ::testing::_;
using ::testing::Not;
using ::testing::Return;

class DynamicModuleNetworkFilterFactoryTest : public testing::Test {
public:
  void SetUp() override {
    TestEnvironment::setEnvVar("ENVOY_DYNAMIC_MODULES_SEARCH_PATH",
                               TestEnvironment::substitute(
                                   "{{ test_rundir }}/test/extensions/dynamic_modules/test_data/c"),
                               1);
  }

  NiceMock<MockFactoryContext> context_;
  DynamicModuleNetworkFilterConfigFactory factory_;
};

// Pull the shared dynamic-modules test helper into scope.
using ::Envoy::Extensions::DynamicModules::failureCounter;

TEST_F(DynamicModuleNetworkFilterFactoryTest, ValidConfig) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);

  // The happy path emits no load-failure counters.
  auto& server_scope = context_.server_factory_context_.serverScope();
  EXPECT_EQ(0U, failureCounter(server_scope, "module_load_error", "test_filter"));
  EXPECT_EQ(0U, failureCounter(server_scope, "config_init_error", "test_filter"));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, ValidConfigWithAccessLogs) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  TestUtility::loadFromYaml(R"EOF(
dynamic_module_config:
  name: network_no_op
filter_name: test_filter
access_log:
- name: envoy.access_loggers.stdout
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
    log_format:
      text_format_source:
        inline_string: "%ACCESS_LOG_TYPE%\n"
access_log_options:
  access_log_flush_interval: 1s
  flush_access_log_on_start: true
)EOF",
                            config);

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  ASSERT_OK(result);

  // The filter is the access log handler of its connection.
  testing::StrictMock<Network::MockFilterManager> filter_manager;
  Network::FilterSharedPtr filter;
  AccessLog::InstanceSharedPtr access_log_handler;
  EXPECT_CALL(filter_manager, addFilter(testing::_)).WillOnce(testing::SaveArg<0>(&filter));
  EXPECT_CALL(filter_manager, addAccessLogHandler(testing::_))
      .WillOnce(testing::SaveArg<0>(&access_log_handler));
  result.value()(filter_manager);
  ASSERT_NE(nullptr, filter);
  EXPECT_EQ(dynamic_cast<AccessLog::Instance*>(filter.get()), access_log_handler.get());

  // The filter takes its stream ID from the server's random generator, writes the start record and
  // arms the flush timer with the configured interval.
  NiceMock<Event::MockDispatcher> worker_dispatcher{"worker_0"};
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks;
  ON_CALL(read_callbacks.connection_, dispatcher())
      .WillByDefault(testing::ReturnRef(worker_dispatcher));
  auto* timer = new NiceMock<Event::MockTimer>(&worker_dispatcher);
  EXPECT_CALL(*timer, enableTimer(std::chrono::milliseconds(1000), testing::_));
  EXPECT_CALL(context_.server_factory_context_.api_.random_, uuid());
  EXPECT_CALL(read_callbacks.connection_.stream_info_, setStreamIdProvider(testing::_));
  EXPECT_CALL(*context_.server_factory_context_.access_log_manager_.file_,
              write(absl::string_view("TcpConnectionStart\n")));
  filter->initializeReadFilterCallbacks(read_callbacks);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
}

// QUIC connections never flush the access logs of their network filters, so a QUIC listener rejects
// them.
TEST_F(DynamicModuleNetworkFilterFactoryTest, AccessLogsRejectedOnQuicListener) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");
  config.add_access_log()->set_name("envoy.access_loggers.stdout");
  ON_CALL(context_, isQuic()).WillByDefault(testing::Return(true));

  EXPECT_THAT(factory_.createFilterFactoryFromProto(config, context_),
              HasStatusMessage("access_log is not supported on QUIC listeners"));
  config.clear_access_log();
  EXPECT_OK(factory_.createFilterFactoryFromProto(config, context_));
}

// Load the module via the ``module.local.filename`` data source instead of by name.
TEST_F(DynamicModuleNetworkFilterFactoryTest, ValidConfigWithLocalFile) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->mutable_module()->mutable_local()->set_filename(
      Extensions::DynamicModules::testSharedObjectPath("network_no_op", "c"));
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);
}

// Remote module sources are not supported for network filters (no init manager is wired up).
TEST_F(DynamicModuleNetworkFilterFactoryTest, RemoteSourceRejected) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  auto* remote = config.mutable_dynamic_module_config()->mutable_module()->mutable_remote();
  remote->mutable_http_uri()->set_uri("https://example.com/module.so");
  remote->mutable_http_uri()->set_cluster("cluster_1");
  remote->mutable_http_uri()->mutable_timeout()->set_seconds(5);
  remote->set_sha256("abc123");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_THAT(result, Not(IsOk()));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, ValidConfigWithFilterConfig) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");
  std::ignore =
      config.mutable_filter_config()->PackFrom(ValueUtil::stringValue("test_config_value"));

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, InvalidModuleName) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("nonexistent_module");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_THAT(result, HasStatusMessage(testing::HasSubstr("Failed to load dynamic module")));

  EXPECT_EQ(1U, failureCounter(context_.server_factory_context_.serverScope(), "module_load_error",
                               "test_filter"));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, MissingNetworkFilterSymbols) {
  // Use the HTTP-only no_op module which lacks network filter symbols.
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("no_op");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_THAT(result, HasStatusMessage(testing::HasSubstr("Failed to create filter config")));

  // The module loads fine but lacks the network filter ABI symbols, so the failure is counted as
  // config_init_error, not module_load_error.
  auto& server_scope = context_.server_factory_context_.serverScope();
  EXPECT_EQ(1U, failureCounter(server_scope, "config_init_error", "test_filter"));
  EXPECT_EQ(0U, failureCounter(server_scope, "module_load_error", "test_filter"));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, ConfigInitializationFailure) {
  // Use a module that returns nullptr from config_new.
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_config_new_fail");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_THAT(result, HasStatusMessage(testing::HasSubstr("Failed to create filter config")));

  EXPECT_EQ(1U, failureCounter(context_.server_factory_context_.serverScope(), "config_init_error",
                               "test_filter"));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, MalformedFilterConfig) {
  // The module loads fine, but the filter_config Any cannot be unpacked, so the failure is counted
  // as config_init_error (not module_load_error). A malformed Any must be built programmatically
  // because a filter_config parsed from YAML is always valid.
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");
  auto* any = config.mutable_filter_config();
  any->set_type_url("type.googleapis.com/google.protobuf.StringValue");
  any->set_value("invalid_binary_data_that_cannot_be_unpacked_as_string_value");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_THAT(result, Not(IsOk()));

  auto& server_scope = context_.server_factory_context_.serverScope();
  EXPECT_EQ(1U, failureCounter(server_scope, "config_init_error", "test_filter"));
  EXPECT_EQ(0U, failureCounter(server_scope, "module_load_error", "test_filter"));
}

class DynamicModuleNetworkFilterTracerTest : public DynamicModuleNetworkFilterFactoryTest {
public:
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter
  config(const std::string& provider) {
    envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
    config.mutable_dynamic_module_config()->set_name("network_tracer");
    config.set_filter_name("test_filter");
    Protobuf::BytesValue bytes;
    bytes.set_value(provider);
    std::ignore = config.mutable_filter_config()->PackFrom(bytes);
    return config;
  }

  // The mock tracer factory takes a Struct.
  std::string provider(const std::string& name, const Protobuf::Message& typed_config) {
    envoy::config::trace::v3::Tracing_Http provider;
    provider.set_name(name);
    std::ignore = provider.mutable_typed_config()->PackFrom(typed_config);
    std::string serialized;
    std::ignore = provider.SerializeToString(&serialized);
    return serialized;
  }

  NiceMock<Server::Configuration::MockTracerFactory> tracer_factory_{"envoy.tracers.mock"};
  Registry::InjectFactory<Server::Configuration::TracerFactory> registered_tracer_factory_{
      tracer_factory_};
};

TEST_F(DynamicModuleNetworkFilterTracerTest, TheTracerIsTheOneOfTheProvider) {
  // Two filters with one provider share a tracer, as two HTTP connection managers do.
  EXPECT_CALL(tracer_factory_, createTracerDriver(_, _)).WillOnce([] {
    return std::make_shared<NiceMock<Tracing::MockDriver>>();
  });
  const std::string mock = provider("envoy.tracers.mock", Protobuf::Struct());
  auto first = factory_.createFilterFactoryFromProto(config(mock), context_);
  EXPECT_OK(first);
  auto second = factory_.createFilterFactoryFromProto(config(mock), context_);
  EXPECT_OK(second);
}

TEST_F(DynamicModuleNetworkFilterTracerTest, AProviderWithoutATracerFailsTheConfig) {
  EXPECT_CALL(tracer_factory_, createTracerDriver(_, _)).Times(0);
  const std::string unknown = provider("envoy.tracers.unknown", Protobuf::BytesValue());
  EXPECT_THROW_WITH_REGEX(
      factory_.createFilterFactoryFromProto(config(unknown), context_).IgnoreError(),
      EnvoyException, "envoy.tracers.unknown");
  // The module fails its configuration when Envoy does not take the provider.
  EXPECT_FALSE(factory_.createFilterFactoryFromProto(config("\xff"), context_).ok());
}

class DynamicModuleNetworkFilterRouteConfigurationTest
    : public DynamicModuleNetworkFilterFactoryTest {
public:
  void SetUp() override {
    DynamicModuleNetworkFilterFactoryTest::SetUp();
    ON_CALL(context_.init_manager_, add(_)).WillByDefault([this](const Init::Target& target) {
      init_target_handle_ = target.createHandle("test");
    });
  }

  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter
  config(const std::string& filter_config) {
    envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
    config.mutable_dynamic_module_config()->set_name("network_route_config");
    config.set_filter_name("test_filter");
    Protobuf::BytesValue bytes;
    bytes.set_value(filter_config);
    std::ignore = config.mutable_filter_config()->PackFrom(bytes);
    return config;
  }

  std::string adsSource() {
    envoy::config::core::v3::ConfigSource source;
    source.mutable_ads();
    std::string serialized;
    std::ignore = source.SerializeToString(&serialized);
    return serialized;
  }

  // Creates the filter factory, and returns the subscription's callbacks.
  Config::SubscriptionCallbacks* subscribe() {
    Config::SubscriptionCallbacks* callbacks = nullptr;
    EXPECT_CALL(context_.server_factory_context_.cluster_manager_.subscription_factory_,
                subscriptionFromConfigSource(
                    _, "type.googleapis.com/envoy.config.route.v3.RouteConfiguration", _, _, _, _))
        .WillOnce([&](const envoy::config::core::v3::ConfigSource& source, absl::string_view,
                      Stats::Scope&, Config::SubscriptionCallbacks& c,
                      Config::OpaqueResourceDecoderSharedPtr, const Config::SubscriptionOptions&) {
          EXPECT_TRUE(source.has_ads());
          callbacks = &c;
          auto subscription = std::make_unique<NiceMock<Config::MockSubscription>>();
          EXPECT_CALL(*subscription, start(absl::flat_hash_set<std::string>{"routes"}));
          return subscription;
        });
    factory_cb_ = factory_.createFilterFactoryFromProto(config(adsSource()), context_);
    EXPECT_OK(factory_cb_);
    return callbacks;
  }

  envoy::config::route::v3::RouteConfiguration routes(const std::string& name) {
    envoy::config::route::v3::RouteConfiguration route_config;
    route_config.set_name(name);
    return route_config;
  }

  absl::StatusOr<Network::FilterFactoryCb> factory_cb_;
  Init::TargetHandlePtr init_target_handle_;
  Init::ExpectableWatcherImpl init_watcher_;
};

TEST_F(DynamicModuleNetworkFilterRouteConfigurationTest, UpdatesHoldTheListenerUntilTheFirst) {
  Config::SubscriptionCallbacks* callbacks = subscribe();
  ASSERT_NE(nullptr, callbacks);
  ASSERT_NE(nullptr, init_target_handle_);
  init_target_handle_->initialize(init_watcher_);

  EXPECT_CALL(init_watcher_, ready());
  const auto decoded = TestUtility::decodeResources({routes("routes")});
  EXPECT_OK(callbacks->onConfigUpdate(decoded.refvec_, "1"));
  EXPECT_OK(callbacks->onConfigUpdate(decoded.refvec_, "2"));
  // The module rejects the version "reject".
  EXPECT_THAT(callbacks->onConfigUpdate(decoded.refvec_, "reject"),
              HasStatusMessage("The module rejected the route configuration routes"));
  // Delta updates pass on what they add, and a removal leaves the module as it is.
  EXPECT_OK(callbacks->onConfigUpdate(decoded.refvec_, {}, "3"));
  Protobuf::RepeatedPtrField<std::string> removed;
  removed.Add("routes");
  EXPECT_OK(callbacks->onConfigUpdate({}, removed, "4"));
}

TEST_F(DynamicModuleNetworkFilterRouteConfigurationTest, MalformedUpdatesAreRejected) {
  Config::SubscriptionCallbacks* callbacks = subscribe();
  ASSERT_NE(nullptr, callbacks);
  init_target_handle_->initialize(init_watcher_);

  EXPECT_CALL(init_watcher_, ready()).Times(0);
  const auto other = TestUtility::decodeResources({routes("other")});
  EXPECT_THAT(callbacks->onConfigUpdate(other.refvec_, "1"),
              HasStatusMessage("Unexpected RDS configuration (expecting routes): other"));
  const auto two = TestUtility::decodeResources({routes("routes"), routes("routes")});
  EXPECT_THAT(callbacks->onConfigUpdate(two.refvec_, "1"),
              HasStatusMessage("Unexpected RDS resource length: 2"));
}

TEST_F(DynamicModuleNetworkFilterRouteConfigurationTest, EmptyUpdatesAndFailuresEndTheWait) {
  Config::SubscriptionCallbacks* callbacks = subscribe();
  ASSERT_NE(nullptr, callbacks);
  init_target_handle_->initialize(init_watcher_);
  EXPECT_CALL(init_watcher_, ready());
  EXPECT_OK(callbacks->onConfigUpdate({}, "1"));

  Config::SubscriptionCallbacks* failing = subscribe();
  ASSERT_NE(nullptr, failing);
  Init::ExpectableWatcherImpl watcher;
  init_target_handle_->initialize(watcher);
  EXPECT_CALL(watcher, ready());
  failing->onConfigUpdateFailed(Config::ConfigUpdateFailureReason::FetchTimedout, nullptr);
}

TEST_F(DynamicModuleNetworkFilterRouteConfigurationTest, SubscriptionErrorsFailTheConfig) {
  EXPECT_CALL(context_.server_factory_context_.cluster_manager_.subscription_factory_,
              subscriptionFromConfigSource(_, _, _, _, _, _))
      .WillOnce(Return(absl::InvalidArgumentError("bad config source")));
  EXPECT_THAT(factory_.createFilterFactoryFromProto(config(adsSource()), context_),
              HasStatusMessage("bad config source"));

  // The module fails its config when a malformed config source cannot be subscribed to.
  EXPECT_THAT(factory_.createFilterFactoryFromProto(config("\xff"), context_), Not(IsOk()));
}

class DynamicModuleNetworkFilterGenericSecretTest : public DynamicModuleNetworkFilterFactoryTest {
public:
  using Secret = envoy::extensions::transport_sockets::tls::v3::Secret;
  using GenericSecret = envoy::extensions::transport_sockets::tls::v3::GenericSecret;

  void SetUp() override {
    DynamicModuleNetworkFilterFactoryTest::SetUp();
    ON_CALL(context_.init_manager_, add(_)).WillByDefault([this](const Init::Target& target) {
      init_target_handle_ = target.createHandle("test");
    });
    // The module is the one the factory loads, so the test reads what its hook got.
    auto module = Extensions::DynamicModules::newDynamicModule(
        Extensions::DynamicModules::testSharedObjectPath("network_generic_secret", "c"), false);
    ASSERT_OK(module);
    module_ = std::move(module.value());
  }

  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter
  config(const std::string& filter_config) {
    envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
    config.mutable_dynamic_module_config()->set_name("network_generic_secret");
    config.set_filter_name("test_filter");
    Protobuf::BytesValue bytes;
    bytes.set_value(filter_config);
    std::ignore = config.mutable_filter_config()->PackFrom(bytes);
    return config;
  }

  std::string secretConfig(const std::string& name, bool sds) {
    envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig config;
    config.set_name(name);
    if (sds) {
      config.mutable_sds_config()->mutable_ads();
    }
    std::string serialized;
    std::ignore = config.SerializeToString(&serialized);
    return serialized;
  }

  Secret secret(const std::string& yaml) {
    Secret secret;
    TestUtility::loadFromYaml(yaml, secret);
    return secret;
  }

  absl::Status deliver(const std::string& yaml, const std::string& version) {
    const auto decoded = TestUtility::decodeResources({secret(yaml)});
    return context_.server_factory_context_.cluster_manager_.subscription_factory_.callbacks_
        ->onConfigUpdate(decoded.refvec_, version);
  }

  template <class T> T function(const std::string& name) {
    return module_->getFunctionPointer<T>(name).value();
  }
  int updates() { return function<int (*)()>("getGenericSecretUpdates")(); }
  uint64_t configSubscriptionId() { return function<uint64_t (*)()>("getConfigSubscriptionId")(); }
  uint64_t lastSubscriptionId() { return function<uint64_t (*)()>("getLastSubscriptionId")(); }
  GenericSecret lastSecret() {
    const char* bytes = nullptr;
    const size_t length = function<size_t (*)(const char**)>("getLastGenericSecret")(&bytes);
    GenericSecret secret;
    EXPECT_TRUE(secret.ParseFromArray(bytes, length));
    return secret;
  }
  uint64_t subscribe(const std::string& config, envoy_dynamic_module_type_envoy_buffer* secret) {
    return function<uint64_t (*)(const char*, size_t, envoy_dynamic_module_type_envoy_buffer*)>(
        "subscribeGenericSecret")(config.data(), config.size(), secret);
  }
  void unsubscribe(uint64_t id) { function<void (*)(uint64_t)>("unsubscribeGenericSecret")(id); }

  Extensions::DynamicModules::DynamicModulePtr module_;
  Init::TargetHandlePtr init_target_handle_;
  Init::ExpectableWatcherImpl init_watcher_;
};

TEST_F(DynamicModuleNetworkFilterGenericSecretTest, StaticSecretsComeWithTheConfig) {
  ASSERT_OK(context_.server_factory_context_.secretManager().addStaticSecret(secret(R"EOF(
name: static
generic_secret:
  secret:
    inline_string: value
  secrets:
    other:
      inline_string: more
)EOF")));
  auto factory_cb =
      factory_.createFilterFactoryFromProto(config(secretConfig("static", false)), context_);
  EXPECT_OK(factory_cb);
  // A static secret takes no init target, and the module has it as it subscribes.
  EXPECT_EQ(nullptr, init_target_handle_);
  EXPECT_EQ(0, updates());
  EXPECT_NE(0, configSubscriptionId());
  EXPECT_EQ("value", lastSecret().secret().inline_bytes());
  EXPECT_EQ("more", lastSecret().secrets().at("other").inline_bytes());

  // A subscription made later has it too.
  envoy_dynamic_module_type_envoy_buffer current = {nullptr, 0};
  const uint64_t later = subscribe(secretConfig("static", false), &current);
  EXPECT_NE(0, later);
  EXPECT_NE(configSubscriptionId(), later);
  GenericSecret read;
  ASSERT_TRUE(read.ParseFromArray(current.ptr, current.length));
  EXPECT_EQ("value", read.secret().inline_bytes());
  EXPECT_EQ(0, updates());
  EXPECT_NE(0, subscribe(secretConfig("static", false), nullptr));

  // What cannot be subscribed to.
  EXPECT_EQ(0, subscribe(secretConfig("unknown", false), &current));
  EXPECT_EQ(0, current.length);
  EXPECT_EQ(0, subscribe("\xff", &current));
  unsubscribe(later);
  unsubscribe(later);
  unsubscribe(12345);
}

TEST_F(DynamicModuleNetworkFilterGenericSecretTest, SecretsOverSdsHoldTheListenerUntilTheFirst) {
  auto factory_cb =
      factory_.createFilterFactoryFromProto(config(secretConfig("dynamic", true)), context_);
  EXPECT_OK(factory_cb);
  ASSERT_NE(nullptr, init_target_handle_);
  init_target_handle_->initialize(init_watcher_);
  // The secret is not known yet.
  EXPECT_EQ(0, updates());
  EXPECT_FALSE(lastSecret().has_secret());

  EXPECT_CALL(init_watcher_, ready());
  EXPECT_OK(deliver(R"EOF(
name: dynamic
generic_secret:
  secret:
    inline_string: first
)EOF",
                    "1"));
  EXPECT_EQ(1, updates());
  EXPECT_EQ(configSubscriptionId(), lastSubscriptionId());
  EXPECT_EQ("first", lastSecret().secret().inline_bytes());

  // A later subscription to the same secret has it, and both get its updates.
  envoy_dynamic_module_type_envoy_buffer current = {nullptr, 0};
  const uint64_t later = subscribe(secretConfig("dynamic", true), &current);
  EXPECT_NE(0, later);
  GenericSecret read;
  ASSERT_TRUE(read.ParseFromArray(current.ptr, current.length));
  EXPECT_EQ("first", read.secret().inline_bytes());
  EXPECT_EQ(1, updates());

  EXPECT_OK(deliver(R"EOF(
name: dynamic
generic_secret:
  secrets:
    key:
      inline_string: second
)EOF",
                    "2"));
  EXPECT_EQ(3, updates());
  EXPECT_FALSE(lastSecret().has_secret());
  EXPECT_EQ("second", lastSecret().secrets().at("key").inline_bytes());

  // One that ended gets no more.
  unsubscribe(later);
  EXPECT_OK(deliver(R"EOF(
name: dynamic
generic_secret:
  secret:
    inline_string: third
)EOF",
                    "3"));
  EXPECT_EQ(4, updates());
  EXPECT_EQ(configSubscriptionId(), lastSubscriptionId());
  EXPECT_EQ("third", lastSecret().secret().inline_bytes());
}

TEST_F(DynamicModuleNetworkFilterGenericSecretTest, LaterSubscriptionsStartAtOnce) {
  auto factory_cb = factory_.createFilterFactoryFromProto(config(""), context_);
  EXPECT_OK(factory_cb);
  EXPECT_EQ(0, configSubscriptionId());

  // There is no init manager to wait with, and no secret yet.
  EXPECT_CALL(context_.init_manager_, add(_)).Times(0);
  envoy_dynamic_module_type_envoy_buffer current = {"x", 1};
  const uint64_t later = subscribe(secretConfig("dynamic", true), &current);
  EXPECT_NE(0, later);
  EXPECT_EQ(0, current.length);
  EXPECT_EQ(0, updates());

  EXPECT_OK(deliver(R"EOF(
name: dynamic
generic_secret:
  secret:
    inline_string: value
)EOF",
                    "1"));
  EXPECT_EQ(1, updates());
  EXPECT_EQ(later, lastSubscriptionId());
  EXPECT_EQ("value", lastSecret().secret().inline_bytes());
}

TEST_F(DynamicModuleNetworkFilterGenericSecretTest, WhatCannotBeSubscribedToFailsTheConfig) {
  // The module fails its config when it cannot subscribe: to a static secret that the bootstrap
  // does not have, with a config source that Envoy cannot subscribe with, with a malformed secret
  // config, and to a static secret whose data source cannot be read.
  EXPECT_THAT(
      factory_.createFilterFactoryFromProto(config(secretConfig("unknown", false)), context_),
      Not(IsOk()));

  EXPECT_CALL(context_.server_factory_context_.cluster_manager_.subscription_factory_,
              subscriptionFromConfigSource(_, _, _, _, _, _))
      .WillOnce(Return(absl::InvalidArgumentError("bad config source")));
  EXPECT_THAT(
      factory_.createFilterFactoryFromProto(config(secretConfig("dynamic", true)), context_),
      Not(IsOk()));

  EXPECT_THAT(factory_.createFilterFactoryFromProto(config("\xff"), context_), Not(IsOk()));

  ASSERT_OK(context_.server_factory_context_.secretManager().addStaticSecret(secret(R"EOF(
name: unreadable
generic_secret:
  secret:
    filename: /does/not/exist
)EOF")));
  EXPECT_THAT(
      factory_.createFilterFactoryFromProto(config(secretConfig("unreadable", false)), context_),
      Not(IsOk()));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, FactoryName) {
  EXPECT_EQ("envoy.filters.network.dynamic_modules", factory_.name());
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, IsTerminalFilterDefaultFalse) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  NiceMock<MockServerFactoryContext> server_context;

  // Network dynamic modules are not terminal by default.
  EXPECT_FALSE(factory_.isTerminalFilterByProto(config, server_context));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, IsTerminalFilterExplicitTrue) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.set_terminal_filter(true);
  NiceMock<MockServerFactoryContext> server_context;

  EXPECT_TRUE(factory_.isTerminalFilterByProto(config, server_context));
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, ValidConfigWithTerminalFilter) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");
  config.set_terminal_filter(true);

  // Terminal filter configuration should be accepted and create filter factory successfully.
  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);

  // Verify the filter can still be added to filter manager.
  NiceMock<Network::MockFilterManager> filter_manager;
  EXPECT_CALL(filter_manager, addFilter(testing::_));
  result.value()(filter_manager);
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, FilterFactoryCallbackAddsFilter) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  ASSERT_OK(result);

  // Test that the filter factory callback correctly adds a filter.
  NiceMock<Network::MockFilterManager> filter_manager;
  EXPECT_CALL(filter_manager, addFilter(testing::_));
  EXPECT_CALL(filter_manager, addAccessLogHandler(testing::_)).Times(0);
  result.value()(filter_manager);
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, DoNotCloseOption) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.mutable_dynamic_module_config()->set_do_not_close(true);
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);
}

TEST_F(DynamicModuleNetworkFilterFactoryTest, LoadGloballyOption) {
  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.mutable_dynamic_module_config()->set_load_globally(true);
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);
}

// Test that the legacy behavior registers the custom stat namespace when the runtime guard is
// enabled.
TEST_F(DynamicModuleNetworkFilterFactoryTest, LegacyBehaviorWithRuntimeGuard) {
  TestScopedRuntime scoped_runtime;
  scoped_runtime.mergeValues(
      {{"envoy.reloadable_features.dynamic_modules_strip_custom_stat_prefix", "true"}});

  // Set up mock to expect the registerStatNamespace call.
  Stats::CustomStatNamespacesImpl custom_stat_namespaces;
  ON_CALL(context_.server_factory_context_.api_, customStatNamespaces())
      .WillByDefault(testing::ReturnRef(custom_stat_namespaces));

  envoy::extensions::filters::network::dynamic_modules::v3::DynamicModuleNetworkFilter config;
  config.mutable_dynamic_module_config()->set_name("network_no_op");
  config.mutable_dynamic_module_config()->set_metrics_namespace("custom_namespace");
  config.set_filter_name("test_filter");

  auto result = factory_.createFilterFactoryFromProto(config, context_);
  EXPECT_OK(result);

  // Verify the custom namespace was registered.
  EXPECT_TRUE(custom_stat_namespaces.registered("custom_namespace"));
}

} // namespace Configuration
} // namespace Server
} // namespace Envoy
