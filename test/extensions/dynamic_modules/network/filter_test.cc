#include <functional>

#include "envoy/config/route/v3/route_components.pb.h"
#include "envoy/extensions/retry/priority/previous_priorities/v3/previous_priorities_config.pb.h"

#include "source/common/grpc/context_impl.h"
#include "source/common/http/context_impl.h"
#include "source/common/http/message_impl.h"
#include "source/common/network/socket_option_factory.h"
#include "source/common/network/upstream_server_name.h"
#include "source/common/network/upstream_socket_options_filter_state.h"
#include "source/common/router/context_impl.h"
#include "source/common/stats/isolated_store_impl.h"
#include "source/common/stream_info/stream_id_provider_impl.h"
#include "source/extensions/dynamic_modules/abi/abi.h"
#include "source/extensions/filters/network/dynamic_modules/filter.h"

#include "test/common/stats/stat_test_utility.h"
#include "test/extensions/dynamic_modules/util.h"
#include "test/mocks/access_log/mocks.h"
#include "test/mocks/common.h"
#include "test/mocks/event/mocks.h"
#include "test/mocks/http/mocks.h"
#include "test/mocks/network/mocks.h"
#include "test/mocks/server/server_factory_context.h"
#include "test/mocks/ssl/mocks.h"
#include "test/mocks/tracing/mocks.h"
#include "test/mocks/upstream/cluster_manager.h"
#include "test/mocks/upstream/priority_set.h"
#include "test/mocks/upstream/thread_local_cluster.h"
#include "test/test_common/simulated_time_system.h"
#include "test/test_common/status_utility.h"
#include "test/test_common/test_runtime.h"
#include "test/test_common/thread_factory_for_test.h"
#include "test/test_common/utility.h"

#include "gmock/gmock.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace NetworkFilters {

using ::Envoy::StatusHelpers::HasStatusMessage;
using ::Envoy::StatusHelpers::IsOk;
using ::testing::Not;

class DynamicModuleNetworkFilterTest : public Event::TestUsingSimulatedTime, public testing::Test {
public:
  void SetUp() override {
    auto dynamic_module = newDynamicModule(testSharedObjectPath("network_no_op", "c"), false);
    EXPECT_OK(dynamic_module);

    auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
        "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
        cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
    EXPECT_OK(filter_config_or_status);
    filter_config_ = filter_config_or_status.value();
    // Re-open stat creation so tests can call `define_*` from the test thread.
    filter_config_->stat_creation_frozen_ = false;

    ON_CALL(connection_, dispatcher()).WillByDefault(testing::ReturnRef(worker_thread_dispatcher_));
    ON_CALL(read_callbacks_, connection()).WillByDefault(testing::ReturnRef(connection_));
    ON_CALL(read_callbacks_, readBuffer())
        .WillByDefault(testing::Return(makeOptRef<Buffer::Instance>(connection_read_buffer_)));
  }

  // Runs the reentrancy probe with an inline callout completion and returns how many times the
  // module observed on_http_callout_done. The gate must keep this at zero for inline completions.
  uint64_t runInlineCalloutProbe(
      std::function<void(Http::AsyncClient::Callbacks&, Http::AsyncClient::Request&)> complete) {
    auto dynamic_module =
        newDynamicModule(testSharedObjectPath("network_integration_test", "rust"), false);
    EXPECT_OK(dynamic_module);
    auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
        "http_callout_reentrancy_probe", "", DefaultMetricsNamespace,
        std::move(dynamic_module.value()), cluster_manager_, *stats_.rootScope(),
        main_thread_dispatcher_);
    EXPECT_OK(filter_config_or_status);

    auto cluster = std::make_shared<NiceMock<Upstream::MockThreadLocalCluster>>();
    EXPECT_CALL(cluster_manager_, getThreadLocalCluster(absl::string_view{"callout_cluster"}))
        .WillOnce(testing::Return(cluster.get()));
    EXPECT_CALL(cluster->async_client_, send_(testing::_, testing::_, testing::_))
        .WillOnce([&](Http::RequestMessagePtr&, Http::AsyncClient::Callbacks& callbacks,
                      const Http::AsyncClient::RequestOptions&) -> Http::AsyncClient::Request* {
          testing::NiceMock<Http::MockAsyncClientRequest> req{&cluster->async_client_};
          complete(callbacks, req);
          return nullptr;
        });

    auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_or_status.value());
    filter->initializeReadFilterCallbacks(read_callbacks_);
    EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

    auto counter = TestUtility::findCounter(stats_, "dynamicmodulescustom.callout_done_total");
    EXPECT_NE(counter, nullptr);
    return counter == nullptr ? 0 : counter->value();
  }

  Stats::TestUtil::TestStore stats_;
  NiceMock<Event::MockDispatcher> main_thread_dispatcher_;
  DynamicModuleNetworkFilterConfigSharedPtr filter_config_;
  NiceMock<Upstream::MockClusterManager> cluster_manager_;
  NiceMock<Event::MockDispatcher> worker_thread_dispatcher_{"worker_0"};
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks_;
  NiceMock<Network::MockConnection> connection_;
  Buffer::OwnedImpl connection_read_buffer_;
};

TEST_F(DynamicModuleNetworkFilterTest, BasicDataFlow) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);

  NiceMock<Network::MockWriteFilterCallbacks> write_callbacks;

  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->initializeWriteFilterCallbacks(write_callbacks);

  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  Buffer::OwnedImpl read_data("hello");
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(read_data, false));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(read_data, true));

  Buffer::OwnedImpl write_data("world");
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onWrite(write_data, false));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onWrite(write_data, true));

  // The read buffer is the connection buffer and persists for access from on_scheduled and other
  // callbacks. The write buffer is only valid during on_write, so it is cleared once the call
  // returns.
  EXPECT_NE(nullptr, filter->currentReadBuffer());
  EXPECT_EQ(nullptr, filter->currentWriteBuffer());
}

TEST_F(DynamicModuleNetworkFilterTest, DeferredReadBufferResolvesConnectionBuffer) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  // injectReadDataToFilterChain delivers on_read a transient buffer that is freed when the
  // injecting frame returns. Scope it so it is gone before the deferred access below.
  {
    Buffer::OwnedImpl transient("transient");
    EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(transient, false));
  }

  // Outside on_read, deferred access resolves the connection read buffer, never the freed transient
  // one.
  EXPECT_EQ(&connection_read_buffer_, filter->currentReadBuffer());
}

TEST_F(DynamicModuleNetworkFilterTest, AllConnectionEvents) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);

  filter->initializeReadFilterCallbacks(read_callbacks_);

  // Test all connection events.
  filter->onEvent(Network::ConnectionEvent::Connected);
  filter->onEvent(Network::ConnectionEvent::RemoteClose);
  filter->onEvent(Network::ConnectionEvent::LocalClose);
  filter->onEvent(Network::ConnectionEvent::ConnectedZeroRtt);
}

TEST_F(DynamicModuleNetworkFilterTest, WatermarkCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // These should not crash.
  filter->onAboveWriteBufferHighWatermark();
  filter->onBelowWriteBufferLowWatermark();
}

class DynamicModuleNetworkFilterDrainTest : public DynamicModuleNetworkFilterTest {
public:
  void SetUp() override {
    DynamicModuleNetworkFilterTest::SetUp();
    drains() = 0;
    filter_config_->on_network_filter_drain_ =
        [](void*, envoy_dynamic_module_type_network_filter_module_ptr) { drains()++; };
    filter_config_->server_context_ = server_context_;
    ON_CALL(server_context_.options_, drainTime())
        .WillByDefault(testing::Return(std::chrono::seconds(600)));
    filter_ = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
    filter_->initializeReadFilterCallbacks(read_callbacks_);
  }

  static int& drains() { MUTABLE_CONSTRUCT_ON_FIRST_USE(int, 0); }

  Network::ConnectionDrainEvent drainEvent(Server::DrainStrategy strategy) {
    return {simTime().monotonicTime(), strategy};
  }

  NiceMock<Server::Configuration::MockServerFactoryContext> server_context_;
  std::shared_ptr<DynamicModuleNetworkFilter> filter_;
};

TEST_F(DynamicModuleNetworkFilterDrainTest, TheFirstDrainIsReported) {
  filter_->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  filter_->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  EXPECT_EQ(1, drains());
}

TEST_F(DynamicModuleNetworkFilterDrainTest, TheDrainHookIsOptional) {
  filter_config_->on_network_filter_drain_ = nullptr;
  filter_->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  EXPECT_EQ(0, drains());
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, ADrainWithoutTheModuleFilterIsKept) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_filter_new_fail", "c"), false);
  EXPECT_OK(dynamic_module);
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  EXPECT_OK(filter_config_or_status);
  auto filter_config = filter_config_or_status.value();
  filter_config->on_network_filter_drain_ = filter_config_->on_network_filter_drain_;
  filter_config->server_context_ = server_context_;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  EXPECT_EQ(0, drains());
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter.get(), 1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, AConnectionDrainsCloseOnceItIsDraining) {
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
  filter_->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, AGradualDrainRampsOverPartOfTheDrainTime) {
  ON_CALL(server_context_.api_.random_, random()).WillByDefault(testing::Return(150));
  filter_->onDrain(drainEvent(Server::DrainStrategy::Gradual));
  simTime().advanceTimeWait(std::chrono::seconds(100));
  // 100s into a ramp of 300s, the random value 150 does not drain the connection.
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 0.5));
  simTime().advanceTimeWait(std::chrono::seconds(100));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 0.5));
  // A ramp factor out of range is clamped.
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), -1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, AFailingHealthCheckDrainsClose) {
  ON_CALL(server_context_, healthCheckFailed()).WillByDefault(testing::Return(true));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, WithoutTheServerContextNothingDrains) {
  filter_config_->server_context_.reset();
  filter_->onDrain(drainEvent(Server::DrainStrategy::Immediate));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
                   filter_.get(), 5000, 2.0 / 3.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, WithoutCallbacksNothingDrains) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter.get(), 1.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, TheListenerDecidesWithoutConnectionEventDrains) {
  TestScopedRuntime runtime;
  runtime.mergeValues({{"envoy.reloadable_features.use_connection_event_drain", "false"}});
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));

  NiceMock<Network::MockDrainDecision> drain_decision;
  filter_config_->drain_decision_ = drain_decision;
  filter_config_->direction_ = envoy::config::core::v3::INBOUND;
  EXPECT_CALL(drain_decision, drainClose(Network::DrainDirection::InboundOnly))
      .WillOnce(testing::Return(true));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));
  filter_config_->direction_ = envoy::config::core::v3::OUTBOUND;
  EXPECT_CALL(drain_decision, drainClose(Network::DrainDirection::All))
      .WillOnce(testing::Return(false));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_should_drain_close(filter_.get(), 1.0));

  filter_->onDrain(drainEvent(Server::DrainStrategy::Gradual));
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
                   filter_.get(), 5000, 2.0 / 3.0));
}

TEST_F(DynamicModuleNetworkFilterDrainTest, AProactiveDrainIsSpreadOverTheEndOfTheDrainTime) {
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
                   filter_.get(), 5000, 2.0 / 3.0));
  ON_CALL(server_context_.api_.random_, random()).WillByDefault(testing::Return(1000));
  filter_->onDrain(drainEvent(Server::DrainStrategy::Gradual));
  simTime().advanceTimeWait(std::chrono::seconds(10));
  // The window runs from 400s to 595s into the drain.
  EXPECT_EQ(391000, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
                        filter_.get(), 5000, 2.0 / 3.0));
  // A window start factor out of range is clamped.
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(filter_.get(),
                                                                                      5000, 2.0));
  // So is a connection told after the window opened.
  simTime().advanceTimeWait(std::chrono::seconds(400));
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
                   filter_.get(), 5000, 2.0 / 3.0));
}

TEST_F(DynamicModuleNetworkFilterTest, FilterDestroyWithIsDestroyedCheck) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_FALSE(filter->isDestroyed());

  // Explicitly destroy the filter by letting it go out of scope.
  filter.reset();
}

TEST_F(DynamicModuleNetworkFilterTest, FilterDestroyWithoutInitialization) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  // We are deliberately not calling initializeInModuleFilter().

  EXPECT_FALSE(filter->isDestroyed());

  // Destroy the filter without ever initializing it.
  filter.reset();
}

TEST_F(DynamicModuleNetworkFilterTest, FilterWithoutInModuleFilter) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_filter_new_fail", "c"), false);
  EXPECT_OK(dynamic_module);

  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  EXPECT_OK(filter_config_or_status);
  auto filter_config = filter_config_or_status.value();
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  // These should return StopIteration and close connection when in_module_filter_ is null.
  EXPECT_CALL(connection_, close(Network::ConnectionCloseType::NoFlush));
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onNewConnection());

  Buffer::OwnedImpl read_data("hello");
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(read_data, false));

  Buffer::OwnedImpl write_data("world");
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onWrite(write_data, false));

  // onEvent should not crash with null in_module_filter_.
  filter->onEvent(Network::ConnectionEvent::Connected);
}

TEST_F(DynamicModuleNetworkFilterTest, ContinueReadingNullCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // Without initializing callbacks, continueReading should not crash.
  filter->continueReading();
}

TEST_F(DynamicModuleNetworkFilterTest, WriteNullCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // Without initializing callbacks, write should not crash.
  Buffer::OwnedImpl data("test");
  filter->write(data, false);
}

TEST_F(DynamicModuleNetworkFilterTest, CloseNullCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // Without initializing callbacks, close should not crash.
  filter->close(Network::ConnectionCloseType::NoFlush);
}

TEST_F(DynamicModuleNetworkFilterTest, ContinueReadingWithCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(read_callbacks_, continueReading());
  filter->continueReading();
}

TEST_F(DynamicModuleNetworkFilterTest, WriteWithCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  Buffer::OwnedImpl data("test data");
  EXPECT_CALL(connection_, write(testing::_, false));
  filter->write(data, false);
}

TEST_F(DynamicModuleNetworkFilterTest, CloseWithCallbacks) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(connection_, close(Network::ConnectionCloseType::NoFlush));
  filter->close(Network::ConnectionCloseType::NoFlush);
}

TEST_F(DynamicModuleNetworkFilterTest, ConnectionAccessor) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  // Verify connection() accessor works.
  EXPECT_EQ(&connection_, &filter->connection());
}

TEST_F(DynamicModuleNetworkFilterTest, GetFilterConfig) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // Verify getFilterConfig() returns the correct config.
  const auto& config = filter->getFilterConfig();
  EXPECT_NE(nullptr, config.in_module_config_);
}

TEST_F(DynamicModuleNetworkFilterTest, CallbackAccessors) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);

  // Before initialization, callbacks should be null.
  EXPECT_EQ(nullptr, filter->readCallbacks());
  EXPECT_EQ(nullptr, filter->writeCallbacks());

  NiceMock<Network::MockWriteFilterCallbacks> write_callbacks;

  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->initializeWriteFilterCallbacks(write_callbacks);

  // After initialization, callbacks should be set.
  EXPECT_EQ(&read_callbacks_, filter->readCallbacks());
  EXPECT_EQ(&write_callbacks, filter->writeCallbacks());
}

TEST(DynamicModuleNetworkFilterConfigTest, ConfigInitialization) {
  auto dynamic_module = newDynamicModule(testSharedObjectPath("network_no_op", "c"), false);
  EXPECT_OK(dynamic_module);

  Stats::IsolatedStoreImpl stats;
  NiceMock<Upstream::MockClusterManager> cluster_manager;
  NiceMock<Event::MockDispatcher> main_thread_dispatcher;
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "some_config", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager, *stats.rootScope(), main_thread_dispatcher);
  EXPECT_OK(filter_config_or_status);

  auto config = filter_config_or_status.value();
  EXPECT_NE(nullptr, config->in_module_config_);
  EXPECT_NE(nullptr, config->on_network_filter_config_destroy_);
  EXPECT_NE(nullptr, config->on_network_filter_new_);
  EXPECT_NE(nullptr, config->on_network_filter_new_connection_);
  EXPECT_NE(nullptr, config->on_network_filter_read_);
  EXPECT_NE(nullptr, config->on_network_filter_write_);
  EXPECT_NE(nullptr, config->on_network_filter_event_);
  EXPECT_NE(nullptr, config->on_network_filter_destroy_);
}

TEST(DynamicModuleNetworkFilterConfigTest, MissingSymbols) {
  // Use the HTTP-only no_op module which lacks network filter symbols.
  auto dynamic_module = newDynamicModule(testSharedObjectPath("no_op", "c"), false);
  EXPECT_OK(dynamic_module);

  Stats::IsolatedStoreImpl stats;
  NiceMock<Upstream::MockClusterManager> cluster_manager;
  NiceMock<Event::MockDispatcher> main_thread_dispatcher;
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager, *stats.rootScope(), main_thread_dispatcher);
  EXPECT_THAT(filter_config_or_status, Not(IsOk()));
}

TEST(DynamicModuleNetworkFilterConfigTest, ConfigInitializationFailure) {
  // Use a module that returns nullptr from config_new.
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_config_new_fail", "c"), false);
  EXPECT_OK(dynamic_module);

  Stats::IsolatedStoreImpl stats;
  NiceMock<Upstream::MockClusterManager> cluster_manager;
  NiceMock<Event::MockDispatcher> main_thread_dispatcher;
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager, *stats.rootScope(), main_thread_dispatcher);
  EXPECT_THAT(filter_config_or_status,
              HasStatusMessage(testing::HasSubstr("Failed to initialize")));
}

TEST(DynamicModuleNetworkFilterConfigTest, StopIterationStatus) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_stop_iteration", "c"), false);
  EXPECT_OK(dynamic_module);

  Stats::IsolatedStoreImpl stats;
  NiceMock<Upstream::MockClusterManager> cluster_manager;
  NiceMock<Event::MockDispatcher> main_thread_dispatcher;
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager, *stats.rootScope(), main_thread_dispatcher);
  EXPECT_OK(filter_config_or_status);
  auto config = filter_config_or_status.value();

  NiceMock<Event::MockDispatcher> worker_thread_dispatcher{"worker_0"};
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks;
  NiceMock<Network::MockConnection> connection;
  ON_CALL(connection, dispatcher()).WillByDefault(testing::ReturnRef(worker_thread_dispatcher));
  ON_CALL(read_callbacks, connection()).WillByDefault(testing::ReturnRef(connection));

  auto filter = std::make_shared<DynamicModuleNetworkFilter>(config);
  filter->initializeReadFilterCallbacks(read_callbacks);

  // All filter operations should return StopIteration.
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onNewConnection());

  Buffer::OwnedImpl data("test");
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onData(data, false));
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onWrite(data, false));
}

// -----------------------------------------------------------------------------
// Worker index tests
// -----------------------------------------------------------------------------

// The filter publishes the worker index parsed from its dispatcher name. Malformed names are
// covered by the shared helper unit test.
TEST_F(DynamicModuleNetworkFilterTest, WorkerIndexParsedFromDispatcherName) {
  NiceMock<Event::MockDispatcher> worker_dispatcher{"worker_7"};
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks;
  NiceMock<Network::MockConnection> connection;
  ON_CALL(connection, dispatcher()).WillByDefault(testing::ReturnRef(worker_dispatcher));
  ON_CALL(read_callbacks, connection()).WillByDefault(testing::ReturnRef(connection));

  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks);
  EXPECT_EQ(7U, filter->workerIndex());
}

// -----------------------------------------------------------------------------
// Access Log Tests
// -----------------------------------------------------------------------------

// The connection logs through the filter, which forwards each record to every configured log.
TEST_F(DynamicModuleNetworkFilterTest, AccessLogForwardsToConfiguredLogs) {
  auto first_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  auto second_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {first_log, second_log};
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);

  const Formatter::Context log_context{
      nullptr, nullptr, nullptr, {}, AccessLog::AccessLogType::TcpConnectionEnd};
  EXPECT_CALL(*first_log, log(testing::Ref(log_context), testing::Ref(connection_.stream_info_)));
  EXPECT_CALL(*second_log, log(testing::Ref(log_context), testing::Ref(connection_.stream_info_)));
  filter->log(log_context, connection_.stream_info_);
}

// A new connection gets a stream ID for its records, and no flush timer without an interval.
TEST_F(DynamicModuleNetworkFilterTest, AccessLogsSetStreamIdOnNewConnection) {
  filter_config_->access_logs_ = {std::make_shared<testing::StrictMock<AccessLog::MockInstance>>()};
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(worker_thread_dispatcher_, createTimer_(testing::_)).Times(0);
  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_))
      .WillOnce([&random](StreamInfo::StreamIdProviderSharedPtr provider) {
        EXPECT_EQ(random.uuid_, provider->toStringView().value());
      });
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
}

// A stream ID that the connection already has, such as one from an earlier filter, is kept.
TEST_F(DynamicModuleNetworkFilterTest, AccessLogsKeepExistingStreamId) {
  filter_config_->access_logs_ = {std::make_shared<testing::StrictMock<AccessLog::MockInstance>>()};
  testing::StrictMock<Random::MockRandomGenerator> random;
  filter_config_->random_generator_ = random;
  const StreamInfo::StreamIdProviderImpl existing_stream_id("existing-stream-id");
  ON_CALL(connection_.stream_info_, getStreamIdProvider())
      .WillByDefault(
          testing::Return(makeOptRef<const StreamInfo::StreamIdProvider>(existing_stream_id)));
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_)).Times(0);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
}

// Without access logs the filter leaves the connection as it was, even with a flush interval.
TEST_F(DynamicModuleNetworkFilterTest, NoAccessLogStateWithoutAccessLogs) {
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(worker_thread_dispatcher_, createTimer_(testing::_)).Times(0);
  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_)).Times(0);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
  filter->onEvent(Network::ConnectionEvent::RemoteClose);
  EXPECT_FALSE(connection_.stream_info_.downstream_timing_.downstreamConnectionEnd().has_value());
}

// A connection that is closing or closed gets no stream ID, start record or flush timer.
TEST_F(DynamicModuleNetworkFilterTest, NoAccessLogStateOnClosedConnection) {
  filter_config_->access_logs_ = {std::make_shared<testing::StrictMock<AccessLog::MockInstance>>()};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  filter_config_->flush_access_log_on_start_ = true;
  testing::StrictMock<Random::MockRandomGenerator> random;
  filter_config_->random_generator_ = random;
  EXPECT_CALL(worker_thread_dispatcher_, createTimer_(testing::_)).Times(0);
  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_)).Times(0);
  for (const Network::Connection::State state :
       {Network::Connection::State::Closing, Network::Connection::State::Closed}) {
    SCOPED_TRACE(static_cast<int>(state));
    connection_.state_ = state;
    auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
    filter->initializeReadFilterCallbacks(read_callbacks_);
    EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
  }
}

// A start flush logs the new connection after it gets its stream ID and before the module can
// report on it.
TEST_F(DynamicModuleNetworkFilterTest, FlushAccessLogOnStart) {
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {access_log};
  filter_config_->flush_access_log_on_start_ = true;
  testing::StrictMock<Random::MockRandomGenerator> random;
  filter_config_->random_generator_ = random;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  testing::InSequence s;
  EXPECT_CALL(random, uuid());
  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_));
  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([&filter](const Formatter::Context& log_context, const StreamInfo::StreamInfo&) {
        EXPECT_EQ(AccessLog::AccessLogType::TcpConnectionStart, log_context.accessLogType());
        EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_add_custom_flag(filter.get(),
                                                                                  {"early", 5}));
      });
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
}

// The flush timer logs a periodic record and then snapshots the bytes meters that exist.
TEST_F(DynamicModuleNetworkFilterTest, PeriodicAccessLog) {
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {access_log};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_CALL(*timer, enableTimer(std::chrono::milliseconds(100), testing::_)).Times(3);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  // Without bytes meters the flush only logs.
  connection_.stream_info_.upstream_bytes_meter_ = nullptr;
  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([](const Formatter::Context& log_context, const StreamInfo::StreamInfo&) {
        EXPECT_EQ(AccessLog::AccessLogType::TcpPeriodic, log_context.accessLogType());
      });
  timer->invokeCallback();

  auto downstream_bytes_meter = std::make_shared<StreamInfo::BytesMeter>();
  auto upstream_bytes_meter = std::make_shared<StreamInfo::BytesMeter>();
  connection_.stream_info_.downstream_bytes_meter_ = downstream_bytes_meter;
  connection_.stream_info_.upstream_bytes_meter_ = upstream_bytes_meter;
  downstream_bytes_meter->addWireBytesReceived(10);
  upstream_bytes_meter->addWireBytesSent(20);
  simTime().advanceTimeWait(std::chrono::seconds(1));
  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([&](const Formatter::Context& log_context, const StreamInfo::StreamInfo&) {
        EXPECT_EQ(AccessLog::AccessLogType::TcpPeriodic, log_context.accessLogType());
        EXPECT_EQ(nullptr, downstream_bytes_meter->bytesAtLastDownstreamPeriodicLog());
        EXPECT_EQ(nullptr, upstream_bytes_meter->bytesAtLastDownstreamPeriodicLog());
      });
  timer->invokeCallback();
  const StreamInfo::BytesMeter::BytesSnapshot* downstream_snapshot =
      downstream_bytes_meter->bytesAtLastDownstreamPeriodicLog();
  ASSERT_NE(nullptr, downstream_snapshot);
  EXPECT_EQ(10, downstream_snapshot->wire_bytes_received);
  EXPECT_EQ(simTime().systemTime(), downstream_snapshot->snapshot_time);
  const StreamInfo::BytesMeter::BytesSnapshot* upstream_snapshot =
      upstream_bytes_meter->bytesAtLastDownstreamPeriodicLog();
  ASSERT_NE(nullptr, upstream_snapshot);
  EXPECT_EQ(20, upstream_snapshot->wire_bytes_sent);
  EXPECT_EQ(simTime().systemTime(), upstream_snapshot->snapshot_time);
}

// A connected event, such as the end of a downstream TLS handshake, keeps the flush timer and does
// not end the connection.
TEST_F(DynamicModuleNetworkFilterTest, ConnectedEventsKeepAccessLogState) {
  filter_config_->access_logs_ = {std::make_shared<testing::StrictMock<AccessLog::MockInstance>>()};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  timer->timer_destroyed_ = &timer_destroyed;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  filter->onEvent(Network::ConnectionEvent::Connected);
  filter->onEvent(Network::ConnectionEvent::ConnectedZeroRtt);
  EXPECT_FALSE(timer_destroyed);
  EXPECT_FALSE(connection_.stream_info_.downstream_timing_.downstreamConnectionEnd().has_value());
}

// Either close records when the connection ended and destroys the flush timer.
TEST_F(DynamicModuleNetworkFilterTest, CloseRecordsConnectionEndAndStopsPeriodicAccessLogs) {
  filter_config_->access_logs_ = {std::make_shared<testing::StrictMock<AccessLog::MockInstance>>()};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid()).Times(2);
  filter_config_->random_generator_ = random;
  for (const Network::ConnectionEvent event :
       {Network::ConnectionEvent::RemoteClose, Network::ConnectionEvent::LocalClose}) {
    SCOPED_TRACE(static_cast<int>(event));
    connection_.stream_info_.downstream_timing_ = {};
    auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
    bool timer_destroyed = false;
    timer->timer_destroyed_ = &timer_destroyed;
    auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
    filter->initializeReadFilterCallbacks(read_callbacks_);
    EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

    simTime().advanceTimeWait(std::chrono::seconds(1));
    filter->onEvent(event);
    EXPECT_TRUE(timer_destroyed);
    EXPECT_EQ(simTime().monotonicTime(),
              connection_.stream_info_.downstream_timing_.downstreamConnectionEnd());
  }
}

// Without a module filter the connection still starts its access logs before the filter closes it,
// and the close records the end and destroys the flush timer.
TEST_F(DynamicModuleNetworkFilterTest, AccessLogsWithoutInModuleFilter) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_filter_new_fail", "c"), false);
  EXPECT_OK(dynamic_module);
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "test_filter", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  EXPECT_OK(filter_config_or_status);
  auto filter_config = filter_config_or_status.value();
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config->access_logs_ = {access_log};
  filter_config->access_log_flush_interval_ = std::chrono::milliseconds(100);
  filter_config->flush_access_log_on_start_ = true;
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config->random_generator_ = random;
  auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  timer->timer_destroyed_ = &timer_destroyed;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(connection_.stream_info_, setStreamIdProvider(testing::_));
  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([](const Formatter::Context& log_context, const StreamInfo::StreamInfo&) {
        EXPECT_EQ(AccessLog::AccessLogType::TcpConnectionStart, log_context.accessLogType());
      });
  // The mock connection raises the close event when the filter closes it.
  EXPECT_CALL(connection_, close(Network::ConnectionCloseType::NoFlush));
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onNewConnection());
  EXPECT_TRUE(timer_destroyed);
  EXPECT_EQ(simTime().monotonicTime(),
            connection_.stream_info_.downstream_timing_.downstreamConnectionEnd());
}

// An access logger that closes the connection during a periodic flush destroys the flush timer,
// which the flush then leaves alone.
TEST_F(DynamicModuleNetworkFilterTest, ConnectionClosedDuringPeriodicAccessLog) {
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {access_log};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  timer->timer_destroyed_ = &timer_destroyed;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([this](const Formatter::Context&, const StreamInfo::StreamInfo&) {
        connection_.close(Network::ConnectionCloseType::NoFlush);
      });
  timer->invokeCallback();
  EXPECT_TRUE(timer_destroyed);
}

// An access logger that closes the connection while the filter writes the start record destroys
// the flush timer, and the module does not see the new connection after the close.
TEST_F(DynamicModuleNetworkFilterTest, ConnectionClosedDuringStartAccessLog) {
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {access_log};
  filter_config_->access_log_flush_interval_ = std::chrono::milliseconds(100);
  filter_config_->flush_access_log_on_start_ = true;
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto* timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  timer->timer_destroyed_ = &timer_destroyed;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([this](const Formatter::Context&, const StreamInfo::StreamInfo&) {
        // The mock connection is closed when it raises the close event.
        connection_.close(Network::ConnectionCloseType::NoFlush);
      });
  // The network_no_op module would continue the new connection.
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onNewConnection());
  EXPECT_TRUE(timer_destroyed);
  // The module never got the connection, so it cannot report on it.
  EXPECT_FALSE(
      envoy_dynamic_module_callback_network_filter_add_custom_flag(filter.get(), {"late", 4}));
}

// An access logger that starts a flushed close during the start record also keeps the module from
// seeing the new connection.
TEST_F(DynamicModuleNetworkFilterTest, ConnectionClosingDuringStartAccessLog) {
  auto access_log = std::make_shared<testing::StrictMock<AccessLog::MockInstance>>();
  filter_config_->access_logs_ = {access_log};
  filter_config_->flush_access_log_on_start_ = true;
  testing::StrictMock<Random::MockRandomGenerator> random;
  EXPECT_CALL(random, uuid());
  filter_config_->random_generator_ = random;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);

  EXPECT_CALL(*access_log, log(testing::_, testing::Ref(connection_.stream_info_)))
      .WillOnce([this](const Formatter::Context&, const StreamInfo::StreamInfo&) {
        // A flushed close that waits for pending data raises no close event yet.
        connection_.state_ = Network::Connection::State::Closing;
      });
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onNewConnection());
}

// -----------------------------------------------------------------------------
// Metrics Tests
// -----------------------------------------------------------------------------

TEST_F(DynamicModuleNetworkFilterTest, DefineAndIncrementCounter) {
  // Define a counter on the config.
  size_t counter_id = 0;
  envoy_dynamic_module_type_module_buffer name = {"test_counter", 12};
  auto result = envoy_dynamic_module_callback_network_filter_config_define_counter(
      filter_config_.get(), name, &counter_id);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);
  EXPECT_EQ(counter_id, 1);

  // Create filter and increment counter.
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  result =
      envoy_dynamic_module_callback_network_filter_increment_counter(filter.get(), counter_id, 5);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);

  // Verify counter value.
  auto counter = filter_config_->metrics().getCounterById(counter_id);
  EXPECT_TRUE(counter.has_value());
}

TEST_F(DynamicModuleNetworkFilterTest, DefineAndManipulateGauge) {
  // Define a gauge on the config.
  size_t gauge_id = 0;
  envoy_dynamic_module_type_module_buffer name = {"test_gauge", 10};
  auto result = envoy_dynamic_module_callback_network_filter_config_define_gauge(
      filter_config_.get(), name, &gauge_id);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);
  EXPECT_EQ(gauge_id, 1);

  // Create filter and manipulate gauge.
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  result = envoy_dynamic_module_callback_network_filter_set_gauge(filter.get(), gauge_id, 100);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);

  result = envoy_dynamic_module_callback_network_filter_increment_gauge(filter.get(), gauge_id, 50);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);

  result = envoy_dynamic_module_callback_network_filter_decrement_gauge(filter.get(), gauge_id, 25);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);

  // Verify gauge exists.
  auto gauge = filter_config_->metrics().getGaugeById(gauge_id);
  EXPECT_TRUE(gauge.has_value());
}

TEST_F(DynamicModuleNetworkFilterTest, DefineAndRecordHistogram) {
  // Define a histogram on the config.
  size_t histogram_id = 0;
  envoy_dynamic_module_type_module_buffer name = {"test_histogram", 14};
  auto result = envoy_dynamic_module_callback_network_filter_config_define_histogram(
      filter_config_.get(), name, &histogram_id);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);
  EXPECT_EQ(histogram_id, 1);

  // Create filter and record histogram value.
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  result = envoy_dynamic_module_callback_network_filter_record_histogram_value(filter.get(),
                                                                               histogram_id, 42);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_Success);

  // Verify histogram exists.
  auto histogram = filter_config_->metrics().getHistogramById(histogram_id);
  EXPECT_TRUE(histogram.has_value());
}

TEST_F(DynamicModuleNetworkFilterTest, MetricNotFound) {
  // Create filter without defining metrics.
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  filter->setCallbacksForTest(nullptr);

  // Try to use invalid metric IDs.
  auto result =
      envoy_dynamic_module_callback_network_filter_increment_counter(filter.get(), 999, 1);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_MetricNotFound);

  result = envoy_dynamic_module_callback_network_filter_set_gauge(filter.get(), 999, 1);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_MetricNotFound);

  result = envoy_dynamic_module_callback_network_filter_increment_gauge(filter.get(), 999, 1);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_MetricNotFound);

  result = envoy_dynamic_module_callback_network_filter_decrement_gauge(filter.get(), 999, 1);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_MetricNotFound);

  result =
      envoy_dynamic_module_callback_network_filter_record_histogram_value(filter.get(), 999, 1);
  EXPECT_EQ(result, envoy_dynamic_module_type_metrics_result_MetricNotFound);
}

// The async client can complete a callout inline, before send returns a request handle, while the
// module is still inside the hook that issued the callout. The filter must not call back into the
// module in that window. An inline reset exercises the onFailure gate.
TEST_F(DynamicModuleNetworkFilterTest, HttpCalloutInlineFailureDoesNotReenterModule) {
  EXPECT_EQ(0, runInlineCalloutProbe(
                   [](Http::AsyncClient::Callbacks& callbacks, Http::AsyncClient::Request& req) {
                     callbacks.onFailure(req, Http::AsyncClient::FailureReason::Reset);
                   }));
}

// An inline response, such as a local reply from a cluster with no healthy hosts, exercises the
// onSuccess gate on the same inline window.
TEST_F(DynamicModuleNetworkFilterTest, HttpCalloutInlineSuccessDoesNotReenterModule) {
  EXPECT_EQ(
      0, runInlineCalloutProbe([](Http::AsyncClient::Callbacks& callbacks,
                                  Http::AsyncClient::Request& req) {
        Http::ResponseMessagePtr response(new Http::ResponseMessageImpl(
            Http::ResponseHeaderMapPtr{new Http::TestResponseHeaderMapImpl{{":status", "503"}}}));
        callbacks.onSuccess(req, std::move(response));
      }));
}

MATCHER_P(BufferIs, expected, "") { return arg.toString() == expected; }

// Records the upstream hooks, which the tests install on the config of the no-op module.
std::vector<std::string>& upstreamHookCalls() {
  static std::vector<std::string> calls;
  return calls;
}

// Runs inside on_upstream_data, as a module calling back into Envoy would.
std::function<void(void*, uint64_t)>& upstreamDataAction() {
  static std::function<void(void*, uint64_t)> action;
  return action;
}

// Runs inside on_upstream_failure and on_upstream_close.
std::function<void(void*, uint64_t)>& upstreamEndAction() {
  static std::function<void(void*, uint64_t)> action;
  return action;
}

class DynamicModuleNetworkFilterUpstreamTest : public DynamicModuleNetworkFilterTest {
public:
  void SetUp() override {
    DynamicModuleNetworkFilterTest::SetUp();
    upstreamHookCalls().clear();
    upstreamDataAction() = nullptr;
    upstreamEndAction() = nullptr;
    filter_config_->on_network_filter_upstream_ready_ =
        [](void*, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id) {
          upstreamHookCalls().push_back(absl::StrCat("ready ", id));
        };
    filter_config_->on_network_filter_upstream_failure_ =
        [](void* filter_envoy_ptr, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id,
           envoy_dynamic_module_type_network_filter_upstream_failure_reason reason,
           envoy_dynamic_module_type_envoy_buffer transport_failure_reason) {
          upstreamHookCalls().push_back(absl::StrCat(
              "failure ", id, " ", reason, " ",
              absl::string_view(transport_failure_reason.ptr, transport_failure_reason.length)));
          if (upstreamEndAction()) {
            upstreamEndAction()(filter_envoy_ptr, id);
          }
        };
    filter_config_->on_network_filter_upstream_data_ =
        [](void* filter_envoy_ptr, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id,
           envoy_dynamic_module_type_envoy_buffer* chunks, size_t chunks_size, bool end_stream) {
          std::string data;
          for (size_t i = 0; i < chunks_size; ++i) {
            data.append(chunks[i].ptr, chunks[i].length);
          }
          upstreamHookCalls().push_back(absl::StrCat("data ", id, " ", data, " ", end_stream));
          if (upstreamDataAction()) {
            upstreamDataAction()(filter_envoy_ptr, id);
          }
        };
    filter_config_->on_network_filter_upstream_close_ =
        [](void* filter_envoy_ptr, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id,
           envoy_dynamic_module_type_network_connection_event event) {
          upstreamHookCalls().push_back(absl::StrCat("close ", id, " ", event));
          if (upstreamEndAction()) {
            upstreamEndAction()(filter_envoy_ptr, id);
          }
        };
    filter_config_->on_network_filter_upstream_above_write_buffer_high_watermark_ =
        [](void*, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id) {
          upstreamHookCalls().push_back(absl::StrCat("above ", id));
        };
    filter_config_->on_network_filter_upstream_below_write_buffer_low_watermark_ =
        [](void*, envoy_dynamic_module_type_network_filter_module_ptr, uint64_t id) {
          upstreamHookCalls().push_back(absl::StrCat("below ", id));
        };
    ON_CALL(cluster_manager_, getThreadLocalCluster(absl::string_view{"backend"}))
        .WillByDefault(testing::Return(&cluster_));
    // The pool releases the request it charged for a connection once the connection is released.
    ON_CALL(cluster_.tcp_conn_pool_, released(testing::_))
        .WillByDefault([this](Network::MockClientConnection&) { poolRequests().dec(); });
    filter_ = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
    filter_->initializeReadFilterCallbacks(read_callbacks_);
  }

  // The requests resource that the TCP pool charges for each connection it hands out.
  ResourceLimit& poolRequests() {
    return cluster_.tcp_conn_pool_.host_->cluster()
        .resourceManager(Upstream::ResourcePriority::Default)
        .requests();
  }

  // Hands out the pool's connection, charging the requests resource as the TCP pool does.
  void poolReady() {
    poolRequests().inc();
    cluster_.tcp_conn_pool_.poolReady(upstream_connection_);
  }

  // Deletes the deferred-deleted upstream connections while the pool they return to still exists.
  void TearDown() override {
    filter_.reset();
    worker_thread_dispatcher_.to_delete_.clear();
  }

  envoy_dynamic_module_type_network_filter_upstream_connect_result
  connect(uint64_t& id, envoy_dynamic_module_type_network_filter_upstream_failure_reason& reason,
          absl::string_view cluster = "backend") {
    return envoy_dynamic_module_callback_network_filter_upstream_connect(
        filter_.get(), {cluster.data(), cluster.size()}, nullptr, &id, &reason);
  }

  // Connects and makes the pool provide the connection later.
  uint64_t connectReady() {
    uint64_t id = 0;
    envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
    EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
              connect(id, reason));
    EXPECT_CALL(*cluster_.tcp_conn_pool_.connection_data_, addUpstreamCallbacks(testing::_))
        .WillOnce(SaveArgAddress(&upstream_callbacks_));
    poolReady();
    return id;
  }

  bool write(uint64_t id, absl::string_view data, bool end_stream = false) {
    envoy_dynamic_module_type_module_buffer piece = {data.data(), data.size()};
    return envoy_dynamic_module_callback_network_filter_write_pieces(filter_.get(), id, &piece, 1,
                                                                     nullptr, nullptr, end_stream);
  }
  bool release(uint64_t id, void* state = nullptr) {
    return envoy_dynamic_module_callback_network_filter_upstream_release(filter_.get(), id, state);
  }
  bool close(uint64_t id) {
    return envoy_dynamic_module_callback_network_filter_upstream_close(filter_.get(), id);
  }
  bool readDisable(uint64_t id, bool disable) {
    return envoy_dynamic_module_callback_network_filter_upstream_read_disable(filter_.get(), id,
                                                                              disable);
  }

  NiceMock<Upstream::MockThreadLocalCluster> cluster_;
  NiceMock<Network::MockClientConnection> upstream_connection_;
  Tcp::ConnectionPool::UpstreamCallbacks* upstream_callbacks_ = nullptr;
  std::shared_ptr<DynamicModuleNetworkFilter> filter_;
};

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ClusterChooseHost) {
  const absl::string_view backend = "backend";
  const absl::string_view unknown = "unknown";
  uint64_t host_id = 0;
  envoy_dynamic_module_type_envoy_buffer address{nullptr, 0};
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_choose_host(
      filter_.get(), {unknown.data(), unknown.size()}, nullptr, &host_id, &address));

  auto host = std::make_shared<NiceMock<Upstream::MockHost>>();
  ON_CALL(*host, address())
      .WillByDefault(testing::Return(*Network::Utility::resolveUrl("tcp://10.0.0.9:443")));
  struct CancelRecorder : public Upstream::AsyncHostSelectionHandle {
    explicit CancelRecorder(bool& canceled) : canceled_(canceled) {}
    void cancel() override { canceled_ = true; }
    bool& canceled_;
  };
  bool canceled = false;
  envoy_dynamic_module_type_network_filter_upstream_connect_options options{};
  options.has_hash_key = true;
  options.hash_key = 42;
  EXPECT_CALL(cluster_, chooseHost(testing::_))
      .WillOnce([&](Upstream::LoadBalancerContext* context) {
        EXPECT_EQ(42, context->computeHashKey().value());
        return Upstream::HostSelectionResponse{host};
      })
      .WillOnce(testing::Return(Upstream::HostSelectionResponse{nullptr}))
      .WillOnce([&](Upstream::LoadBalancerContext*) {
        return Upstream::HostSelectionResponse{nullptr, std::make_unique<CancelRecorder>(canceled)};
      });
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_cluster_choose_host(
      filter_.get(), {backend.data(), backend.size()}, &options, &host_id, &address));
  EXPECT_EQ(reinterpret_cast<uintptr_t>(static_cast<const Upstream::HostDescription*>(host.get())),
            host_id);
  EXPECT_EQ("10.0.0.9:443", absl::string_view(address.ptr, address.length));
  // No host, or one picked later, is no pick.
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_choose_host(
      filter_.get(), {backend.data(), backend.size()}, nullptr, &host_id, &address));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_choose_host(
      filter_.get(), {backend.data(), backend.size()}, nullptr, &host_id, &address));
  EXPECT_TRUE(canceled);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, UpstreamIsDraining) {
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_is_draining(filter_.get(), 7));
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  // Not ready yet.
  EXPECT_FALSE(
      envoy_dynamic_module_callback_network_filter_upstream_is_draining(filter_.get(), id));
  auto* data = cluster_.tcp_conn_pool_.connection_data_.get();
  EXPECT_CALL(*data, addUpstreamCallbacks(testing::_))
      .WillOnce(SaveArgAddress(&upstream_callbacks_));
  poolReady();
  EXPECT_CALL(*data, draining()).WillOnce(testing::Return(false)).WillOnce(testing::Return(true));
  EXPECT_FALSE(
      envoy_dynamic_module_callback_network_filter_upstream_is_draining(filter_.get(), id));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_is_draining(filter_.get(), id));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, UnknownClusterAndNoHosts) {
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_ClusterNotFound,
            connect(id, reason, "missing"));
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::_)).WillOnce(testing::Return(std::nullopt));
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_NoHealthyUpstream,
            connect(id, reason));
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, LoadBalancerContext) {
  auto host = std::make_shared<NiceMock<Upstream::MockHost>>();
  NiceMock<Upstream::MockHost> canary;
  NiceMock<Upstream::MockHost> other;
  ON_CALL(*host, address())
      .WillByDefault(testing::Return(cluster_.tcp_conn_pool_.host_->address()));
  ON_CALL(*host, hostname()).WillByDefault(testing::ReturnRefOfCopy(std::string()));
  ON_CALL(canary, canary()).WillByDefault(testing::Return(true));
  ON_CALL(cluster_.tcp_conn_pool_, host()).WillByDefault(testing::Return(host));
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  using Picked = std::tuple<std::optional<uint64_t>, bool, bool, bool, uint32_t>;
  std::vector<Picked> picked;
  EXPECT_CALL(cluster_, tcpConnPool(Upstream::ResourcePriority::Default, testing::NotNull()))
      .Times(3)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        EXPECT_EQ(&connection_, context->downstreamConnection());
        picked.emplace_back(context->computeHashKey(), context->shouldSelectAnotherHost(*host),
                            context->shouldSelectAnotherHost(canary),
                            context->shouldSelectAnotherHost(other),
                            context->hostSelectionRetryCount());
        return pool;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  envoy_dynamic_module_type_envoy_buffer address = {nullptr, 0};
  envoy_dynamic_module_type_envoy_buffer hostname = {nullptr, 0};
  uint64_t host_id = 0;
  bool tls = false;
  ASSERT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id, &address, &hostname, &host_id, &tls));

  envoy_dynamic_module_type_network_filter_upstream_connect_options selection = {};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &selection, &id, &reason));
  selection = {true, 42, &host_id, 1, true, 3};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &selection, &id, &reason));
  EXPECT_THAT(picked, testing::ElementsAre(Picked{std::nullopt, false, false, false, 1},
                                           Picked{std::nullopt, false, false, false, 0},
                                           Picked{42, true, true, false, 3}));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, UpstreamHostTls) {
  envoy_dynamic_module_type_envoy_buffer address = {nullptr, 0};
  envoy_dynamic_module_type_envoy_buffer hostname = {nullptr, 0};
  uint64_t host_id = 0;
  bool tls = true;
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), 7, &address, &hostname, &host_id, &tls));

  auto host = std::make_shared<NiceMock<Upstream::MockHost>>();
  NiceMock<Network::MockTransportSocketFactory> factory;
  ON_CALL(*host, address())
      .WillByDefault(
          testing::Return(Network::Utility::parseInternetAddressNoThrow("10.0.0.1", 443)));
  const std::string name = "backend.example.com";
  ON_CALL(*host, hostname()).WillByDefault(testing::ReturnRef(name));
  ON_CALL(*host, transportSocketFactory()).WillByDefault(testing::ReturnRef(factory));
  ON_CALL(cluster_.tcp_conn_pool_, host()).WillByDefault(testing::Return(host));
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  // A host is taken to be one that takes TLS by the SSL context of its transport socket factory.
  EXPECT_CALL(factory, sslCtx()).WillOnce(testing::Return(nullptr));
  ASSERT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id, &address, &hostname, &host_id, &tls));
  EXPECT_FALSE(tls);
  EXPECT_CALL(factory, sslCtx())
      .WillOnce(testing::Return(std::make_shared<NiceMock<Ssl::MockClientContext>>()));
  ASSERT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id, &address, &hostname, &host_id, &tls));
  EXPECT_TRUE(tls);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, RetryPriority) {
  const auto serialized = [](absl::string_view name, int32_t update_frequency) {
    envoy::config::route::v3::RetryPolicy::RetryPriority config;
    config.set_name(std::string(name));
    envoy::extensions::retry::priority::previous_priorities::v3::PreviousPrioritiesConfig previous;
    previous.set_update_frequency(update_frequency);
    EXPECT_TRUE(config.mutable_typed_config()->PackFrom(previous));
    return config.SerializeAsString();
  };
  const auto create = [&](absl::string_view config, uint32_t max_retries) {
    return envoy_dynamic_module_callback_network_filter_retry_priority_new(
        filter_.get(), {config.data(), config.size()}, max_retries);
  };
  // What does not parse, an extension that does not exist and a config the extension refuses.
  EXPECT_EQ(0, create("\xff\xff", 3));
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_retry_priority_new(filter_.get(),
                                                                               {nullptr, 0}, 3));
  envoy::config::route::v3::RetryPolicy::RetryPriority unknown;
  unknown.set_name("envoy.retry_priorities.none");
  EXPECT_TRUE(unknown.mutable_typed_config()->PackFrom(Protobuf::Struct()));
  EXPECT_EQ(0, create(unknown.SerializeAsString(), 3));
  EXPECT_EQ(0, create(serialized("envoy.retry_priorities.previous_priorities", 0), 3));

  const uint64_t retry_priority =
      create(serialized("envoy.retry_priorities.previous_priorities", 1), 3);
  ASSERT_NE(0, retry_priority);

  // Two priorities with a healthy host each: all of the load goes to the first.
  NiceMock<Upstream::MockPrioritySet> priority_set;
  for (const uint32_t priority : {0, 1}) {
    auto* host_set = priority_set.getMockHostSet(priority);
    host_set->hosts_.resize(1);
    host_set->healthy_hosts_.resize(1);
    host_set->runCallbacks({}, {});
  }
  const Upstream::HealthyAndDegradedLoad original{Upstream::HealthyLoad({100, 0}),
                                                  Upstream::DegradedLoad({0, 0})};
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  std::vector<std::vector<uint32_t>> loads;
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::NotNull()))
      .Times(4)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        loads.push_back(
            context
                ->determinePriorityLoad(
                    priority_set, original,
                    [](const Upstream::HostDescription&) -> std::optional<uint32_t> { return 0; })
                .healthy_priority_load_.get());
        return pool;
      });
  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  options.retry_priority_id = retry_priority;
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  const auto connect_with = [&](const auto& with) {
    EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
              envoy_dynamic_module_callback_network_filter_upstream_connect(
                  filter_.get(), {"backend", 7}, &with, &id, &reason));
  };
  const auto attempted = [&](uint64_t priority, uint64_t connection) {
    return envoy_dynamic_module_callback_network_filter_retry_priority_on_host_attempted(
        filter_.get(), priority, connection);
  };
  // Nothing was tried yet: the load is as it is.
  connect_with(options);
  // The retry priority is told of the host of the connection, in the first priority.
  EXPECT_FALSE(attempted(retry_priority, 99));
  EXPECT_FALSE(attempted(99, id));
  EXPECT_TRUE(attempted(retry_priority, id));
  // A retry avoids the priority of the host that was tried.
  connect_with(options);
  // A connection without the retry priority goes by the load as it is.
  envoy_dynamic_module_type_network_filter_upstream_connect_options none = {};
  connect_with(none);
  // So does one with a retry priority that was deleted, or never was.
  envoy_dynamic_module_callback_network_filter_retry_priority_delete(filter_.get(), retry_priority);
  envoy_dynamic_module_callback_network_filter_retry_priority_delete(filter_.get(), 99);
  EXPECT_FALSE(attempted(retry_priority, id));
  connect_with(options);
  EXPECT_THAT(loads,
              testing::ElementsAre(std::vector<uint32_t>{100, 0}, std::vector<uint32_t>{0, 100},
                                   std::vector<uint32_t>{100, 0}, std::vector<uint32_t>{100, 0}));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, MetadataMatchAndPriority) {
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  using Picked = std::pair<Upstream::ResourcePriority, std::vector<std::string>>;
  std::vector<Picked> picked;
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::NotNull()))
      .Times(6)
      .WillRepeatedly(
          [&](Upstream::ResourcePriority priority, Upstream::LoadBalancerContext* context) {
            std::vector<std::string> criteria;
            if (const auto* match = context->metadataMatchCriteria(); match != nullptr) {
              for (const auto& criterion : match->metadataMatchCriteria()) {
                criteria.push_back(absl::StrCat(criterion->name(), "=",
                                                criterion->value().value().string_value()));
              }
            }
            picked.emplace_back(priority, criteria);
            return pool;
          });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));

  Protobuf::Struct route;
  (*route.mutable_fields())["version"].set_string_value("v1");
  (*route.mutable_fields())["stage"].set_string_value("prod");
  std::string serialized;
  ASSERT_TRUE(route.SerializeToString(&serialized));
  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  options.metadata_match = {serialized.data(), serialized.size()};
  options.high_priority = true;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));

  // Bytes that do not parse are no metadata.
  options.metadata_match = {"\xff", 1};
  options.high_priority = false;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));

  // The connection's envoy.lb metadata merges over the module's.
  Protobuf::Struct connection;
  (*connection.mutable_fields())["version"].set_string_value("v2");
  (*connection.mutable_fields())["zone"].set_string_value("a");
  (*connection_.streamInfo().dynamicMetadata().mutable_filter_metadata())["envoy.lb"] = connection;
  options.metadata_match = {serialized.data(), serialized.size()};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));

  // The request's metadata merges over the connection's.
  Protobuf::Struct request;
  (*request.mutable_fields())["zone"].set_string_value("b");
  std::string serialized_request;
  ASSERT_TRUE(request.SerializeToString(&serialized_request));
  options.request_metadata_match = {serialized_request.data(), serialized_request.size()};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));
  options.metadata_match = {nullptr, 0};
  options.request_metadata_match = {"\xff", 1};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));
  EXPECT_THAT(
      picked,
      testing::ElementsAre(
          Picked{Upstream::ResourcePriority::Default, {}},
          Picked{Upstream::ResourcePriority::High, {"stage=prod", "version=v1"}},
          Picked{Upstream::ResourcePriority::Default, {}},
          Picked{Upstream::ResourcePriority::Default, {"stage=prod", "version=v2", "zone=a"}},
          Picked{Upstream::ResourcePriority::Default, {"stage=prod", "version=v2", "zone=b"}},
          Picked{Upstream::ResourcePriority::Default, {"version=v2", "zone=a"}}));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, TransportSocketOptions) {
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  struct Seen {
    std::optional<std::string> server_name;
    std::vector<std::string> sans;
    std::vector<std::string> alpn;
  };
  std::vector<Seen> seen;
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::NotNull()))
      .Times(3)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        const auto options = context->upstreamTransportSocketOptions();
        if (options == nullptr) {
          seen.push_back({});
        } else {
          seen.push_back({options->serverNameOverride(),
                          options->verifySubjectAltNameListOverride(),
                          options->applicationProtocolFallback()});
        }
        return pool;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));

  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  options.server_name = {"example.com", 11};
  options.verify_san = {"san.example.com,alt.example.com", 31};
  options.alpn = {"h2,http/1.1", 11};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));

  // Empty buffers leave the options as they are.
  options = {};
  options.server_name = {"", 0};
  options.alpn = {"h2", 2};
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));

  ASSERT_EQ(3, seen.size());
  EXPECT_FALSE(seen[0].server_name.has_value());
  EXPECT_TRUE(seen[0].sans.empty());
  EXPECT_TRUE(seen[0].alpn.empty());
  EXPECT_EQ("example.com", seen[1].server_name);
  EXPECT_THAT(seen[1].sans, testing::ElementsAre("san.example.com", "alt.example.com"));
  EXPECT_THAT(seen[1].alpn, testing::ElementsAre("h2", "http/1.1"));
  EXPECT_FALSE(seen[2].server_name.has_value());
  EXPECT_TRUE(seen[2].sans.empty());
  EXPECT_THAT(seen[2].alpn, testing::ElementsAre("h2"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, TransportSocketOptionsAreSharedForTheSameOptions) {
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  std::vector<Network::TransportSocketOptionsConstSharedPtr> seen;
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::NotNull()))
      .Times(9)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        seen.push_back(context->upstreamTransportSocketOptions());
        return pool;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  const auto connect_with = [&](absl::string_view alpn) {
    options.alpn = {alpn.data(), alpn.size()};
    EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
              envoy_dynamic_module_callback_network_filter_upstream_connect(
                  filter_.get(), {"backend", 7}, &options, &id, &reason));
  };
  connect_with("h2");
  connect_with("h2");
  connect_with("http/1.1");
  connect_with("http/1.1");
  options.verify_san = {"a.example.com", 13};
  connect_with("http/1.1");
  options.verify_san = {nullptr, 0};
  options.server_name = {"example.com", 11};
  connect_with("http/1.1");
  options.server_name = {nullptr, 0};
  connect_with("http/1.1");
  // With options of the connection's filter state, each connection has its own.
  connection_.streamInfo().filterState()->setData(
      Network::UpstreamServerName::key(),
      std::make_unique<Network::UpstreamServerName>("backend.example.com"),
      StreamInfo::FilterState::LifeSpan::Connection);
  connect_with("http/1.1");
  connect_with("http/1.1");

  ASSERT_EQ(9, seen.size());
  EXPECT_EQ(seen[0], seen[1]);
  EXPECT_THAT(seen[1]->applicationProtocolFallback(), testing::ElementsAre("h2"));
  EXPECT_NE(seen[1], seen[2]);
  EXPECT_EQ(seen[2], seen[3]);
  EXPECT_THAT(seen[3]->applicationProtocolFallback(), testing::ElementsAre("http/1.1"));
  EXPECT_FALSE(seen[3]->serverNameOverride().has_value());
  EXPECT_TRUE(seen[3]->verifySubjectAltNameListOverride().empty());
  EXPECT_NE(seen[3], seen[4]);
  EXPECT_THAT(seen[4]->verifySubjectAltNameListOverride(), testing::ElementsAre("a.example.com"));
  EXPECT_NE(seen[4], seen[5]);
  EXPECT_EQ("example.com", seen[5]->serverNameOverride());
  EXPECT_TRUE(seen[5]->verifySubjectAltNameListOverride().empty());
  EXPECT_NE(seen[5], seen[6]);
  EXPECT_FALSE(seen[6]->serverNameOverride().has_value());
  EXPECT_NE(seen[6], seen[7]);
  EXPECT_NE(seen[7], seen[8]);
  EXPECT_EQ("backend.example.com", seen[7]->serverNameOverride());
  EXPECT_EQ("backend.example.com", seen[8]->serverNameOverride());
  EXPECT_THAT(seen[8]->applicationProtocolFallback(), testing::ElementsAre("http/1.1"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, OverrideHost) {
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  using Picked = std::optional<std::pair<std::string, bool>>;
  std::vector<Picked> picked;
  EXPECT_CALL(cluster_, tcpConnPool(_, testing::NotNull()))
      .Times(3)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        const auto override_host = context->overrideHostToSelect();
        picked.push_back(override_host.has_value()
                             ? Picked{{override_host->host, override_host->strict}}
                             : std::nullopt);
        return pool;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  options.override_host = {"10.0.0.1:80", 11};
  options.override_host_strict = true;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));
  options.override_host = {"10.0.0.2:80", 11};
  options.override_host_strict = false;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));
  EXPECT_THAT(picked, testing::ElementsAre(std::nullopt, Picked{{"10.0.0.1:80", true}},
                                           Picked{{"10.0.0.2:80", false}}));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, SocketOptionsOfTheConnectionFilterState) {
  auto pool = cluster_.tcpConnPool(Upstream::ResourcePriority::Default, nullptr);
  bool with_filter_state = false;
  EXPECT_CALL(cluster_, tcpConnPool(Upstream::ResourcePriority::Default, testing::NotNull()))
      .Times(2)
      .WillRepeatedly([&](Upstream::ResourcePriority, Upstream::LoadBalancerContext* context) {
        if (!with_filter_state) {
          EXPECT_EQ(nullptr, context->upstreamSocketOptions());
          EXPECT_EQ(nullptr, context->upstreamTransportSocketOptions());
          return pool;
        }
        EXPECT_FALSE(context->upstreamSocketOptions()->empty());
        EXPECT_EQ("backend.example.com",
                  context->upstreamTransportSocketOptions()->serverNameOverride().value());
        return pool;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));

  auto& filter_state = *connection_.streamInfo().filterState();
  filter_state.setData(Network::UpstreamSocketOptionsFilterState::key(),
                       std::make_unique<Network::UpstreamSocketOptionsFilterState>(),
                       StreamInfo::FilterState::LifeSpan::Connection);
  filter_state
      .getDataMutable<Network::UpstreamSocketOptionsFilterState>(
          Network::UpstreamSocketOptionsFilterState::key())
      ->addOption(Network::SocketOptionFactory::buildIpTransparentOptions());
  filter_state.setData(Network::UpstreamServerName::key(),
                       std::make_unique<Network::UpstreamServerName>("backend.example.com"),
                       StreamInfo::FilterState::LifeSpan::Connection);
  with_filter_state = true;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, HostAndLocalAddress) {
  envoy_dynamic_module_type_envoy_buffer address = {nullptr, 0};
  envoy_dynamic_module_type_envoy_buffer hostname = {nullptr, 0};
  uint64_t host_id = 0;
  bool tls = false;
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  // The host is known once the pool is picked, the local address once the connection is ready.
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id, &address, &hostname, &host_id, &tls));
  EXPECT_EQ("10.0.0.1:443", absl::string_view(address.ptr, address.length));
  EXPECT_EQ("", absl::string_view(hostname.ptr, hostname.length));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_get_local_address(
      filter_.get(), id, &address));
  cluster_.tcp_conn_pool_.host_->hostname_ = "backend.example.com";
  EXPECT_CALL(*cluster_.tcp_conn_pool_.connection_data_, addUpstreamCallbacks(testing::_));
  poolReady();

  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id, &address, &hostname, &host_id, &tls));
  EXPECT_EQ("10.0.0.1:443", absl::string_view(address.ptr, address.length));
  EXPECT_EQ("backend.example.com", absl::string_view(hostname.ptr, hostname.length));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_get_local_address(
      filter_.get(), id, &address));
  EXPECT_EQ(upstream_connection_.connectionInfoProvider().localAddress()->asString(),
            absl::string_view(address.ptr, address.length));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_get_host(
      filter_.get(), id + 1, &address, &hostname, &host_id, &tls));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_get_local_address(
      filter_.get(), id + 1, &address));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, NegotiatedProtocolOfEitherConnection) {
  const uint64_t id = connectReady();
  envoy_dynamic_module_type_envoy_buffer protocol;

  // Nothing is negotiated by a connection without TLS, which has no protocol.
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(filter_.get(),
                                                                                    id, &protocol));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(filter_.get(),
                                                                                    0, &protocol));

  EXPECT_CALL(upstream_connection_, nextProtocol()).WillOnce(testing::Return("h2"));
  ASSERT_TRUE(envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(filter_.get(),
                                                                                   id, &protocol));
  EXPECT_EQ("h2", absl::string_view(protocol.ptr, protocol.length));

  EXPECT_CALL(connection_, nextProtocol()).WillOnce(testing::Return("http/1.1"));
  ASSERT_TRUE(envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(filter_.get(), 0,
                                                                                   &protocol));
  EXPECT_EQ("http/1.1", absl::string_view(protocol.ptr, protocol.length));

  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(
      filter_.get(), id + 1, &protocol));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, OutlierResultsGoToTheHostOfTheConnection) {
  using Upstream::Outlier::Result;
  auto& host = *cluster_.tcp_conn_pool_.host_;
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  EXPECT_CALL(host.outlier_detector_,
              putResult(Result::LocalOriginTimeout, std::optional<uint64_t>(504)));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
      filter_.get(), id,
      envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginTimeout, 504));
  EXPECT_CALL(
      host.health_checker_,
      setUnhealthy(Upstream::HealthCheckHostMonitor::UnhealthyType::ImmediateHealthCheckFail));
  EXPECT_TRUE(
      envoy_dynamic_module_callback_network_filter_upstream_set_host_unhealthy(filter_.get(), id));

  const std::vector<
      std::pair<envoy_dynamic_module_type_network_filter_upstream_outlier_result, Result>>
      results = {
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginTimeout,
           Result::LocalOriginTimeout},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectFailed,
           Result::LocalOriginConnectFailed},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectSuccess,
           Result::LocalOriginConnectSuccess},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectSuccessFinal,
           Result::LocalOriginConnectSuccessFinal},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_ExtOriginRequestFailed,
           Result::ExtOriginRequestFailed},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_ExtOriginRequestSuccess,
           Result::ExtOriginRequestSuccess},
          {envoy_dynamic_module_type_network_filter_upstream_outlier_result_ExtOriginRequestDegraded,
           Result::ExtOriginRequestDegraded},
      };
  for (const auto& [abi_result, result] : results) {
    EXPECT_CALL(host.outlier_detector_, putResult(result, std::optional<uint64_t>()));
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
        filter_.get(), id, abi_result, 0));
  }

  EXPECT_CALL(host.outlier_detector_, putResult(testing::_, testing::_)).Times(0);
  EXPECT_CALL(host.health_checker_, setUnhealthy(testing::_)).Times(0);
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
      filter_.get(), id,
      static_cast<envoy_dynamic_module_type_network_filter_upstream_outlier_result>(100), 0));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
      filter_.get(), id + 1,
      envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginTimeout, 0));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_set_host_unhealthy(
      filter_.get(), id + 1));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, HostStatsGoToTheHostOfTheConnection) {
  auto& host = *cluster_.tcp_conn_pool_.host_;
  const uint64_t id = connectReady();
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id, envoy_dynamic_module_type_network_filter_upstream_host_stat_RqSuccess));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id, envoy_dynamic_module_type_network_filter_upstream_host_stat_RqError));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id, envoy_dynamic_module_type_network_filter_upstream_host_stat_RqError));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id, envoy_dynamic_module_type_network_filter_upstream_host_stat_RqTimeout));
  EXPECT_EQ(1, host.stats_.rqSuccess().value());
  EXPECT_EQ(2, host.stats_.rqError().value());
  EXPECT_EQ(1, host.stats_.rq_timeout_.value());

  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id,
      static_cast<envoy_dynamic_module_type_network_filter_upstream_host_stat>(100)));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_increment_host_stat(
      filter_.get(), id + 1,
      envoy_dynamic_module_type_network_filter_upstream_host_stat_RqSuccess));
  EXPECT_EQ(1, host.stats_.rqSuccess().value());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ClusterTrafficStatsAreCountersByName) {
  Upstream::ClusterTrafficStats& stats = *cluster_.cluster_.info_->trafficStats();
  const std::vector<std::pair<absl::string_view, std::reference_wrapper<Stats::Counter>>> counters =
      {
          {"upstream_rq_timeout", stats.upstream_rq_timeout_},
          {"upstream_rq_per_try_timeout", stats.upstream_rq_per_try_timeout_},
          {"upstream_rq_per_try_idle_timeout", stats.upstream_rq_per_try_idle_timeout_},
          {"upstream_rq_retry", stats.upstream_rq_retry_},
          {"upstream_rq_retry_success", stats.upstream_rq_retry_success_},
          {"upstream_rq_retry_overflow", stats.upstream_rq_retry_overflow_},
          {"upstream_rq_retry_limit_exceeded", stats.upstream_rq_retry_limit_exceeded_},
          {"upstream_rq_retry_backoff_exponential", stats.upstream_rq_retry_backoff_exponential_},
          {"upstream_rq_retry_backoff_ratelimited", stats.upstream_rq_retry_backoff_ratelimited_},
          {"upstream_rq_max_duration_reached", stats.upstream_rq_max_duration_reached_},
          {"upstream_internal_redirect_succeeded_total",
           stats.upstream_internal_redirect_succeeded_total_},
          {"upstream_internal_redirect_failed_total",
           stats.upstream_internal_redirect_failed_total_},
          {"retry_or_shadow_abandoned", stats.retry_or_shadow_abandoned_},
          {"upstream_flow_control_paused_reading_total",
           stats.upstream_flow_control_paused_reading_total_},
          {"upstream_flow_control_resumed_reading_total",
           stats.upstream_flow_control_resumed_reading_total_},
          {"upstream_flow_control_backed_up_total", stats.upstream_flow_control_backed_up_total_},
          {"upstream_flow_control_drained_total", stats.upstream_flow_control_drained_total_},
      };
  for (const auto& [name, counter] : counters) {
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_cluster_increment_counter(
        filter_.get(), {"backend", 7}, {name.data(), name.size()}, 1));
    EXPECT_EQ(1, counter.get().value()) << name;
  }
}

class DynamicModuleNetworkFilterClusterResponseStatsTest
    : public DynamicModuleNetworkFilterUpstreamTest {
public:
  void SetUp() override {
    DynamicModuleNetworkFilterUpstreamTest::SetUp();
    filter_config_->http_context_ = http_context_;
    // The router's stats share one symbol table, so the cluster's are in the same store here.
    ON_CALL(*cluster_.cluster_.info_, statsScope())
        .WillByDefault(testing::ReturnRef(*stats_.rootScope()));
  }

  static envoy_dynamic_module_type_module_buffer buffer(absl::string_view s) {
    return {s.data(), s.size()};
  }

  bool chargeCode(uint64_t id, absl::string_view prefix, uint32_t code, bool canary, bool internal,
                  absl::string_view virtual_host = "", absl::string_view virtual_cluster = "",
                  absl::string_view route = "", bool exclude = false,
                  absl::string_view cluster = "backend") {
    return envoy_dynamic_module_callback_network_filter_cluster_charge_response_code(
        filter_.get(), buffer(cluster), id, buffer(prefix), code, canary, internal,
        buffer(virtual_host), buffer(virtual_cluster), buffer(route), exclude);
  }

  bool chargeTime(uint64_t id, absl::string_view prefix, uint64_t ms, bool canary, bool internal,
                  absl::string_view virtual_host = "", absl::string_view virtual_cluster = "",
                  absl::string_view route = "", absl::string_view cluster = "backend") {
    return envoy_dynamic_module_callback_network_filter_cluster_charge_response_time(
        filter_.get(), buffer(cluster), id, buffer(prefix), ms, canary, internal,
        buffer(virtual_host), buffer(virtual_cluster), buffer(route));
  }

  uint64_t counter(const std::string& name) {
    Stats::CounterSharedPtr counter = TestUtility::findCounter(stats_, name);
    return counter == nullptr ? 0 : counter->value();
  }

  Http::ContextImpl http_context_{stats_.symbolTable()};
};

TEST_F(DynamicModuleNetworkFilterClusterResponseStatsTest, ResponseCodesAreChargedAsTheRouterDoes) {
  auto& host = *cluster_.tcp_conn_pool_.host_;
  ON_CALL(host, canary()).WillByDefault(testing::Return(false));
  const uint64_t id = connectReady();

  EXPECT_TRUE(chargeCode(id, "", 503, false, false, "vh", "vc", "rt"));
  EXPECT_EQ(1, counter("upstream_rq_503"));
  EXPECT_EQ(1, counter("upstream_rq_5xx"));
  EXPECT_EQ(1, counter("upstream_rq_completed"));
  EXPECT_EQ(1, counter("external.upstream_rq_503"));
  EXPECT_EQ(0, counter("canary.upstream_rq_503"));
  EXPECT_EQ(1, counter("vhost.vh.vcluster.vc.upstream_rq_503"));
  EXPECT_EQ(1, counter("vhost.vh.route.rt.upstream_rq_503"));

  // A canary host makes a canary response, and the prefix and the exclusion apply.
  ON_CALL(host, canary()).WillByDefault(testing::Return(true));
  EXPECT_TRUE(chargeCode(id, "alt", 200, false, true, "", "", "", true));
  EXPECT_EQ(1, counter("alt.upstream_rq_completed"));
  EXPECT_EQ(0, counter("alt.upstream_rq_200"));
  EXPECT_EQ(1, counter("alt.canary.upstream_rq_200"));
  EXPECT_EQ(1, counter("alt.internal.upstream_rq_2xx"));

  // So does the module's canary flag, without a connection or with an unknown one.
  ON_CALL(host, canary()).WillByDefault(testing::Return(false));
  EXPECT_TRUE(chargeCode(0, "", 204, true, false));
  EXPECT_TRUE(chargeCode(id + 1, "", 204, false, false));
  EXPECT_EQ(2, counter("upstream_rq_204"));
  EXPECT_EQ(1, counter("canary.upstream_rq_204"));

  // The router charges the code of a response it retries for under retry., by name: those are the
  // counters of Envoy's code stats under that prefix.
  for (absl::string_view name :
       {"retry.upstream_rq_503", "retry.upstream_rq_5xx", "retry.upstream_rq_completed"}) {
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_cluster_increment_counter(
        filter_.get(), buffer("backend"), buffer(name), 1));
  }
  const Stats::StatNameManagedStorage retry("retry", stats_.symbolTable());
  http_context_.codeStats().chargeBasicResponseStat(*stats_.rootScope(), retry.statName(),
                                                    Http::Code::ServiceUnavailable, false);
  EXPECT_EQ(2, counter("retry.upstream_rq_503"));
  EXPECT_EQ(2, counter("retry.upstream_rq_5xx"));
  EXPECT_EQ(2, counter("retry.upstream_rq_completed"));
  EXPECT_EQ(1, counter("upstream_rq_503"));
}

TEST_F(DynamicModuleNetworkFilterClusterResponseStatsTest, ResponseTimesAreChargedAsTheRouterDoes) {
  auto& host = *cluster_.tcp_conn_pool_.host_;
  ON_CALL(host, canary()).WillByDefault(testing::Return(true));
  const uint64_t id = connectReady();

  EXPECT_TRUE(chargeTime(id, "", 12, false, false, "vh", "vc", "rt"));
  EXPECT_TRUE(chargeTime(0, "alt", 34, false, true));
  EXPECT_EQ(std::vector<uint64_t>{12}, stats_.histogramValues("upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{12}, stats_.histogramValues("canary.upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{12}, stats_.histogramValues("external.upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{12},
            stats_.histogramValues("vhost.vh.vcluster.vc.upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{12},
            stats_.histogramValues("vhost.vh.route.rt.upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{34}, stats_.histogramValues("alt.upstream_rq_time", false));
  EXPECT_EQ(std::vector<uint64_t>{34},
            stats_.histogramValues("alt.internal.upstream_rq_time", false));
  EXPECT_FALSE(stats_.histogramRecordedValues("alt.canary.upstream_rq_time"));
}

TEST_F(DynamicModuleNetworkFilterClusterResponseStatsTest, ResponseStatsNeedTheClusterAndBuffers) {
  const envoy_dynamic_module_type_module_buffer invalid{nullptr, 1};
  EXPECT_FALSE(chargeCode(0, "", 200, false, false, "", "", "", false, "unknown"));
  EXPECT_FALSE(chargeTime(0, "", 1, false, false, "", "", "", "unknown"));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_charge_response_code(
      filter_.get(), buffer("backend"), 0, invalid, 200, false, false, buffer(""), buffer(""),
      buffer(""), false));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_charge_response_time(
      filter_.get(), buffer("backend"), 0, buffer(""), 1, false, false, buffer(""), invalid,
      buffer("")));

  filter_config_->http_context_ = {};
  EXPECT_FALSE(chargeCode(0, "", 200, false, false));
  EXPECT_FALSE(chargeTime(0, "", 1, false, false));
  EXPECT_EQ(0, counter("upstream_rq_completed"));
}

class DynamicModuleNetworkFilterClusterGrpcStatsTest
    : public DynamicModuleNetworkFilterClusterResponseStatsTest {
public:
  using Stat = envoy_dynamic_module_type_network_filter_cluster_grpc_stat;
  using Protocol = envoy_dynamic_module_type_network_filter_cluster_grpc_protocol;

  void SetUp() override {
    DynamicModuleNetworkFilterClusterResponseStatsTest::SetUp();
    filter_config_->grpc_context_ = grpc_context_;
  }

  bool
  charge(Stat stat, absl::string_view service = "", absl::string_view method = "",
         absl::string_view status = "", uint64_t value = 0,
         Protocol protocol = envoy_dynamic_module_type_network_filter_cluster_grpc_protocol_Grpc,
         bool configured = false, absl::string_view cluster = "backend") {
    return envoy_dynamic_module_callback_network_filter_cluster_charge_grpc_stat(
        filter_.get(), buffer(cluster), protocol, buffer(service), buffer(method), configured, stat,
        buffer(status), value);
  }

  static constexpr Stat Status = envoy_dynamic_module_type_network_filter_cluster_grpc_stat_Status;
  static constexpr Stat Success =
      envoy_dynamic_module_type_network_filter_cluster_grpc_stat_Success;
  static constexpr Stat Failure =
      envoy_dynamic_module_type_network_filter_cluster_grpc_stat_Failure;
  static constexpr Stat RequestMessages =
      envoy_dynamic_module_type_network_filter_cluster_grpc_stat_RequestMessageCount;
  static constexpr Stat ResponseMessages =
      envoy_dynamic_module_type_network_filter_cluster_grpc_stat_ResponseMessageCount;
  static constexpr Stat Time =
      envoy_dynamic_module_type_network_filter_cluster_grpc_stat_UpstreamRqTime;
  static constexpr Protocol Grpc =
      envoy_dynamic_module_type_network_filter_cluster_grpc_protocol_Grpc;
  static constexpr Protocol GrpcWeb =
      envoy_dynamic_module_type_network_filter_cluster_grpc_protocol_GrpcWeb;

  Envoy::Grpc::ContextImpl grpc_context_{stats_.symbolTable()};
};

TEST_F(DynamicModuleNetworkFilterClusterGrpcStatsTest, GrpcStatsAreChargedAsTheGrpcFiltersDo) {
  EXPECT_TRUE(charge(Status, "pkg.Service", "Method", "0"));
  EXPECT_TRUE(charge(Status, "pkg.Service", "Method", "7"));
  EXPECT_EQ(1, counter("grpc.pkg.Service.Method.0"));
  EXPECT_EQ(1, counter("grpc.pkg.Service.Method.7"));
  EXPECT_EQ(1, counter("grpc.pkg.Service.Method.success"));
  EXPECT_EQ(1, counter("grpc.pkg.Service.Method.failure"));
  EXPECT_EQ(2, counter("grpc.pkg.Service.Method.total"));

  // A status that gRPC does not define names its counter too.
  EXPECT_TRUE(charge(Status, "s", "m", "99"));
  EXPECT_EQ(1, counter("grpc.s.m.99"));
  EXPECT_EQ(1, counter("grpc.s.m.failure"));

  // Without a service and a method, and without a status.
  EXPECT_TRUE(charge(Success));
  EXPECT_TRUE(charge(Failure));
  EXPECT_TRUE(charge(Status, "", "", "0"));
  EXPECT_EQ(2, counter("grpc.success"));
  EXPECT_EQ(1, counter("grpc.failure"));
  EXPECT_EQ(3, counter("grpc.total"));
  EXPECT_EQ(1, counter("grpc.0"));

  EXPECT_TRUE(charge(RequestMessages, "s", "m", "", 3));
  EXPECT_TRUE(charge(ResponseMessages, "s", "m", "", 5));
  EXPECT_TRUE(charge(Time, "s", "m", "", 12));
  EXPECT_EQ(3, counter("grpc.s.m.request_message_count"));
  EXPECT_EQ(5, counter("grpc.s.m.response_message_count"));
  EXPECT_EQ(std::vector<uint64_t>{12}, stats_.histogramValues("grpc.s.m.upstream_rq_time", false));

  EXPECT_TRUE(charge(Status, "s", "m", "0", 0, GrpcWeb));
  EXPECT_TRUE(charge(Failure, "s", "m", "", 0, GrpcWeb));
  EXPECT_EQ(1, counter("grpc-web.s.m.0"));
  EXPECT_EQ(1, counter("grpc-web.s.m.success"));
  EXPECT_EQ(1, counter("grpc-web.s.m.failure"));
  EXPECT_EQ(2, counter("grpc-web.s.m.total"));
}

TEST_F(DynamicModuleNetworkFilterClusterGrpcStatsTest, GrpcStatsAreTheGrpcFiltersOnes) {
  const Upstream::ClusterInfo& info = *cluster_.cluster_.info_;
  // The filters name the service and the method of a request dynamically.
  const Http::TestRequestHeaderMapImpl headers{{":path", "/pkg.Service/Method"}};
  grpc_context_.chargeStat(info, grpc_context_.resolveDynamicServiceAndMethod(headers.Path()),
                           true);
  EXPECT_TRUE(charge(Success, "pkg.Service", "Method"));
  EXPECT_EQ(2, counter("grpc.pkg.Service.Method.success"));
  EXPECT_EQ(2, counter("grpc.pkg.Service.Method.total"));

  // The gRPC stats filter symbolizes the methods of its allowlist.
  Stats::StatNamePool pool(stats_.symbolTable());
  const std::optional<Envoy::Grpc::Context::RequestStatNames> configured{
      Envoy::Grpc::Context::RequestStatNames{pool.add("cfg.Service"), pool.add("Get")}};
  grpc_context_.chargeRequestMessageStat(info, configured, 2);
  EXPECT_TRUE(charge(RequestMessages, "cfg.Service", "Get", "", 3, Grpc, true));
  EXPECT_EQ(5, counter("grpc.cfg.Service.Get.request_message_count"));
}

TEST_F(DynamicModuleNetworkFilterClusterGrpcStatsTest, GrpcStatsNeedTheClusterAndTheNames) {
  const envoy_dynamic_module_type_module_buffer invalid{nullptr, 1};
  EXPECT_FALSE(charge(Success, "", "", "", 0, Grpc, false, "unknown"));
  EXPECT_FALSE(charge(Success, "s", ""));
  EXPECT_FALSE(charge(Success, "", "m"));
  // Envoy keeps the message counts and the time for gRPC only.
  EXPECT_FALSE(charge(RequestMessages, "s", "m", "", 1, GrpcWeb));
  EXPECT_FALSE(charge(ResponseMessages, "s", "m", "", 1, GrpcWeb));
  EXPECT_FALSE(charge(Time, "s", "m", "", 1, GrpcWeb));
  EXPECT_FALSE(charge(static_cast<Stat>(100)));
  EXPECT_FALSE(charge(Success, "", "", "", 0, static_cast<Protocol>(100)));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_charge_grpc_stat(
      filter_.get(), buffer("backend"), Grpc, invalid, buffer("m"), false, Success, buffer(""), 0));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_charge_grpc_stat(
      filter_.get(), buffer("backend"), Grpc, buffer(""), buffer(""), false, Status, invalid, 0));

  filter_config_->grpc_context_ = {};
  EXPECT_FALSE(charge(Success));
  EXPECT_EQ(0, counter("grpc.total"));
  EXPECT_EQ(0, counter("grpc-web.total"));
}

TEST_F(DynamicModuleNetworkFilterClusterResponseStatsTest, NamedCountersAreInTheClustersScope) {
  const auto increment = [&](absl::string_view name, uint64_t value,
                             absl::string_view cluster = "backend") {
    return envoy_dynamic_module_callback_network_filter_cluster_increment_counter(
        filter_.get(), buffer(cluster), buffer(name), value);
  };
  EXPECT_TRUE(increment("ext_authz.denied", 1));
  EXPECT_TRUE(increment("ext_authz.denied", 2));
  EXPECT_TRUE(increment("ratelimit.waf.over_limit", 1));
  EXPECT_EQ(3, counter("ext_authz.denied"));
  EXPECT_EQ(1, counter("ratelimit.waf.over_limit"));

  // It is the counter of a filter that symbolizes the name.
  Stats::StatNameManagedStorage name("ext_authz.denied", stats_.symbolTable());
  stats_.rootScope()->counterFromStatName(name.statName()).inc();
  EXPECT_EQ(4, counter("ext_authz.denied"));
  const std::vector<Stats::CounterSharedPtr> counters = stats_.counters();
  EXPECT_EQ(1,
            std::count_if(counters.begin(), counters.end(), [](const Stats::CounterSharedPtr& c) {
              return c->name() == "ext_authz.denied";
            }));

  EXPECT_FALSE(increment("", 1));
  EXPECT_FALSE(increment("ext_authz.ok", 1, "unknown"));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_cluster_increment_counter(
      filter_.get(), buffer("backend"), {nullptr, 3}, 1));
  EXPECT_EQ(0, counter("ext_authz.ok"));
}

TEST_F(DynamicModuleNetworkFilterClusterResponseStatsTest, RouteStatsAreTheRoutersOnes) {
  const Router::RouteStatNames route_stat_names(stats_.symbolTable());
  const Stats::StatNameManagedStorage virtual_host("vh", stats_.symbolTable());
  const Router::RouteStatsContextImpl route_context(stats_.rootScope(), route_stat_names,
                                                    virtual_host.statName(), "rt");
  const Router::RouteStats& route = route_context.stats();
  const auto increment = [this](envoy_dynamic_module_type_network_filter_route_stat stat,
                                absl::string_view virtual_cluster, absl::string_view route) {
    return envoy_dynamic_module_callback_network_filter_increment_route_stat(
        filter_.get(), buffer("vh"), buffer(virtual_cluster), buffer(route), stat);
  };
  const std::vector<std::tuple<envoy_dynamic_module_type_network_filter_route_stat,
                               const Stats::Counter&, std::string>>
      stats{{envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTotal,
             route.upstream_rq_total_, "upstream_rq_total"},
            {envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTimeout,
             route.upstream_rq_timeout_, "upstream_rq_timeout"},
            {envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqRetry,
             route.upstream_rq_retry_, "upstream_rq_retry"},
            {envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqRetrySuccess,
             route.upstream_rq_retry_success_, "upstream_rq_retry_success"},
            {envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqRetryOverflow,
             route.upstream_rq_retry_overflow_, "upstream_rq_retry_overflow"},
            {envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqRetryLimitExceeded,
             route.upstream_rq_retry_limit_exceeded_, "upstream_rq_retry_limit_exceeded"}};
  for (const auto& [stat, route_counter, name] : stats) {
    SCOPED_TRACE(name);
    EXPECT_TRUE(increment(stat, "vc", "rt"));
    EXPECT_EQ(1, route_counter.value());
    EXPECT_EQ(1, counter(absl::StrCat("vhost.vh.vcluster.vc.", name)));
  }

  Stats::CounterSharedPtr virtual_cluster =
      TestUtility::findCounter(stats_, "vhost.vh.vcluster.vc.upstream_rq_total");
  ASSERT_NE(nullptr, virtual_cluster);
  EXPECT_EQ("vhost.vcluster.upstream_rq_total", virtual_cluster->tagExtractedName());
  EXPECT_THAT(virtual_cluster->tags(),
              testing::UnorderedElementsAre(Stats::Tag{"envoy.virtual_host", "vh"},
                                            Stats::Tag{"envoy.virtual_cluster", "vc"}));

  EXPECT_TRUE(
      increment(envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTotal, "", "rt"));
  EXPECT_TRUE(
      increment(envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTotal, "other", ""));
  EXPECT_TRUE(
      increment(envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTotal, "", ""));
  EXPECT_EQ(2, route.upstream_rq_total_.value());
  EXPECT_EQ(1, virtual_cluster->value());
  EXPECT_EQ(1, counter("vhost.vh.vcluster.other.upstream_rq_total"));

  EXPECT_FALSE(
      increment(static_cast<envoy_dynamic_module_type_network_filter_route_stat>(100), "vc", "rt"));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_increment_route_stat(
      filter_.get(), buffer("vh"), {nullptr, 1}, buffer("rt"),
      envoy_dynamic_module_type_network_filter_route_stat_UpstreamRqTotal));
  EXPECT_EQ(2, route.upstream_rq_total_.value());
  EXPECT_EQ(1, virtual_cluster->value());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, OutlierResultsInTheFailureAndCloseHooks) {
  using Upstream::Outlier::Result;
  auto& host = *cluster_.tcp_conn_pool_.host_;
  std::vector<bool> reported;
  upstreamEndAction() = [&reported](void* filter_envoy_ptr, uint64_t id) {
    reported.push_back(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
        filter_envoy_ptr, id,
        envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectFailed,
        0));
    reported.push_back(envoy_dynamic_module_callback_network_filter_upstream_set_host_unhealthy(
        filter_envoy_ptr, id));
    reported.push_back(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
        filter_envoy_ptr, id + 1,
        envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectFailed,
        0));
  };
  EXPECT_CALL(host.outlier_detector_,
              putResult(Result::LocalOriginConnectFailed, std::optional<uint64_t>()))
      .Times(3);
  EXPECT_CALL(host.health_checker_, setUnhealthy(testing::_)).Times(3);

  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  cluster_.tcp_conn_pool_.poolFailure(ConnectionPool::PoolFailureReason::RemoteConnectionFailure);
  // Without a host from the pool, the result goes to the host the load balancer picked.
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  cluster_.tcp_conn_pool_.poolFailure(ConnectionPool::PoolFailureReason::Timeout, true);
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_put_outlier_result(
      filter_.get(), id,
      envoy_dynamic_module_type_network_filter_upstream_outlier_result_LocalOriginConnectFailed,
      0));

  const uint64_t ready = connectReady();
  upstream_callbacks_->onEvent(Network::ConnectionEvent::RemoteClose);
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_upstream_set_host_unhealthy(
      filter_.get(), ready));
  EXPECT_THAT(reported,
              testing::ElementsAre(true, true, false, true, true, false, true, true, false));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, PendingConnectionBecomesReady) {
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  EXPECT_EQ(1, id);
  // Nothing but a close works before the connection is ready.
  EXPECT_FALSE(write(id, "GET"));
  EXPECT_FALSE(readDisable(id, true));
  EXPECT_FALSE(release(id));
  EXPECT_TRUE(upstreamHookCalls().empty());

  EXPECT_CALL(*cluster_.tcp_conn_pool_.connection_data_, addUpstreamCallbacks(testing::_))
      .WillOnce(SaveArgAddress(&upstream_callbacks_));
  poolReady();
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1"));

  EXPECT_CALL(upstream_connection_, write(BufferIs("GET"), false));
  EXPECT_TRUE(write(id, "GET"));
  EXPECT_CALL(upstream_connection_, enableHalfClose(true));
  EXPECT_CALL(upstream_connection_, write(BufferIs(""), true));
  EXPECT_TRUE(write(id, "", true));

  Buffer::OwnedImpl response("HTTP/1.1 200 OK\r\n");
  upstream_callbacks_->onUpstreamData(response, false);
  EXPECT_EQ(0, response.length());
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1", "data 1 HTTP/1.1 200 OK\r\n 0"));
}

namespace {
int released_count = 0;
void countRelease(void* ctx) { released_count += *static_cast<int*>(ctx); }
} // namespace

TEST_F(DynamicModuleNetworkFilterUpstreamTest, WriteOwnedReferstoTheModuleMemoryUntilWritten) {
  const uint64_t id = connectReady();
  const std::string data(20000, 'x');
  int ctx = 1;
  released_count = 0;

  envoy_dynamic_module_type_module_buffer whole = {data.data(), data.size()};
  envoy_dynamic_module_type_module_buffer empty[] = {{data.data(), 0}, {nullptr, 5}};

  // Nothing is taken, so nothing is released, for an unknown connection or no data.
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id + 1, &whole, 1, countRelease, &ctx, false));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id, empty, 2, countRelease, &ctx, false));
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id, &whole, 0, countRelease, &ctx, false));
  EXPECT_EQ(0, released_count);

  // Without a release, the connection gets a copy.
  EXPECT_CALL(upstream_connection_, write(testing::_, false))
      .WillOnce([&](Buffer::Instance& buffer, bool) {
        EXPECT_EQ(data, buffer.toString());
        EXPECT_NE(data.data(), buffer.getRawSlices()[0].mem_);
        buffer.drain(buffer.length());
      });
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id, &whole, 1, nullptr, nullptr, false));

  // The connection gets the module's memory itself, the pieces in order without the empty ones;
  // the release comes once, when it is done with the last of them.
  envoy_dynamic_module_type_module_buffer pieces[] = {
      {data.data(), 4096}, {data.data() + 4096, 0}, {data.data() + 4096, data.size() - 4096}};
  EXPECT_CALL(upstream_connection_, write(testing::_, true))
      .WillOnce([&](Buffer::Instance& buffer, bool) {
        EXPECT_EQ(data.size(), buffer.length());
        const Buffer::RawSliceVector slices = buffer.getRawSlices();
        ASSERT_EQ(2, slices.size());
        EXPECT_EQ(data.data(), slices[0].mem_);
        EXPECT_EQ(4096, slices[0].len_);
        EXPECT_EQ(data.data() + 4096, slices[1].mem_);
        buffer.drain(4096);
        EXPECT_EQ(0, released_count);
        buffer.drain(buffer.length());
      });
  EXPECT_CALL(upstream_connection_, enableHalfClose(true));
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id, pieces, 3, countRelease, &ctx, true));
  EXPECT_EQ(1, released_count);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, WriteMovedTakesPiecesOfTheDataBeingRead) {
  const uint64_t id = connectReady();
  const std::string own(600, 'o');
  const std::string body(600, 'b');
  int ctx = 1;
  released_count = 0;
  envoy_dynamic_module_type_module_buffer mine = {own.data(), own.size()};
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_write_pieces(
      filter_.get(), id + 1, &mine, 1, countRelease, &ctx, false));
  EXPECT_CALL(upstream_connection_, write(testing::_, false))
      .WillOnce([&](Buffer::Instance& buffer, bool) {
        EXPECT_EQ(own, buffer.toString());
        buffer.drain(buffer.length());
      });
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_write_pieces(filter_.get(), id, &mine, 1,
                                                                        nullptr, nullptr, false));
  EXPECT_EQ(0, released_count);

  // During the data hook of a connection, its data is the read, which the write to another
  // connection, or this one, takes pieces of.
  Buffer::OwnedImpl response;
  response.appendSliceForTest("HTTP/1.1 200 OK\r\n\r\n" + body);
  const char* chunk = static_cast<const char*>(response.getRawSlices()[0].mem_);
  Buffer::OwnedImpl written;
  upstreamDataAction() = [&](void* filter_envoy_ptr, uint64_t id) {
    envoy_dynamic_module_type_module_buffer pieces[] = {{chunk + 19, 600}, {own.data(), 600}};
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_write_pieces(
        filter_envoy_ptr, id, pieces, 2, countRelease, &ctx, false));
  };
  EXPECT_CALL(upstream_connection_, write(testing::_, false))
      .WillOnce([&](Buffer::Instance& buffer, bool) { written.move(buffer); });
  upstream_callbacks_->onUpstreamData(response, false);
  EXPECT_EQ(0, response.length());
  EXPECT_EQ(body + own, written.toString());
  EXPECT_EQ(chunk + 19, written.getRawSlices()[0].mem_);
  EXPECT_EQ(own.data(), written.getRawSlices()[1].mem_);
  EXPECT_EQ(0, released_count);
  written.drain(written.length());
  EXPECT_EQ(1, released_count);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ClusterResourceTakesTheRetriesResource) {
  const absl::string_view backend = "backend";
  const absl::string_view unknown = "unknown";
  auto& retries =
      cluster_.cluster_.info_->resourceManager(Upstream::ResourcePriority::Default).retries();
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                         filter_.get(), {unknown.data(), unknown.size()},
                         envoy_dynamic_module_type_network_filter_cluster_resource_Retries, false));

  // The mock cluster allows one retry.
  void* first = envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
      filter_.get(), {backend.data(), backend.size()},
      envoy_dynamic_module_type_network_filter_cluster_resource_Retries, false);
  ASSERT_NE(nullptr, first);
  EXPECT_EQ(1, retries.count());
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                         filter_.get(), {backend.data(), backend.size()},
                         envoy_dynamic_module_type_network_filter_cluster_resource_Retries, false));
  EXPECT_EQ(1, retries.count());

  // The mock cluster has one circuit breaker for both priorities.
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                         filter_.get(), {backend.data(), backend.size()},
                         envoy_dynamic_module_type_network_filter_cluster_resource_Retries, true));

  envoy_dynamic_module_callback_network_filter_cluster_resource_release(first);
  EXPECT_EQ(0, retries.count());
  void* high = envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
      filter_.get(), {backend.data(), backend.size()},
      envoy_dynamic_module_type_network_filter_cluster_resource_Retries, true);
  ASSERT_NE(nullptr, high);
  EXPECT_EQ(1, retries.count());
  envoy_dynamic_module_callback_network_filter_cluster_resource_release(high);
  EXPECT_EQ(0, retries.count());
  envoy_dynamic_module_callback_network_filter_cluster_resource_release(nullptr);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ClusterResourceTakesTheRequestsResource) {
  const absl::string_view backend = "backend";
  const absl::string_view unknown = "unknown";
  auto& manager = cluster_.cluster_.info_->resourceManager(Upstream::ResourcePriority::Default);
  EXPECT_EQ(nullptr,
            envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                filter_.get(), {unknown.data(), unknown.size()},
                envoy_dynamic_module_type_network_filter_cluster_resource_Requests, false));

  // A resource that is not one of the enum takes nothing.
  EXPECT_EQ(nullptr,
            envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                filter_.get(), {backend.data(), backend.size()},
                static_cast<envoy_dynamic_module_type_network_filter_cluster_resource>(2), false));

  void* lease = envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
      filter_.get(), {backend.data(), backend.size()},
      envoy_dynamic_module_type_network_filter_cluster_resource_Requests, false);
  ASSERT_NE(nullptr, lease);
  EXPECT_EQ(1, manager.requests().count());
  EXPECT_EQ(0, manager.retries().count());
  envoy_dynamic_module_callback_network_filter_cluster_resource_release(lease);
  EXPECT_EQ(0, manager.requests().count());

  // An open breaker takes nothing.
  std::vector<void*> held;
  while (manager.requests().canCreate()) {
    held.push_back(envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
        filter_.get(), {backend.data(), backend.size()},
        envoy_dynamic_module_type_network_filter_cluster_resource_Requests, true));
  }
  const uint64_t overflows_before =
      cluster_.cluster_.info_->trafficStats()->upstream_rq_active_overflow_.value();
  EXPECT_EQ(nullptr,
            envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
                filter_.get(), {backend.data(), backend.size()},
                envoy_dynamic_module_type_network_filter_cluster_resource_Requests, false));
  EXPECT_EQ(overflows_before + 1,
            cluster_.cluster_.info_->trafficStats()->upstream_rq_active_overflow_.value());
  for (void* l : held) {
    envoy_dynamic_module_callback_network_filter_cluster_resource_release(l);
  }
  EXPECT_EQ(0, manager.requests().count());
}

// The module charges the requests resource for each request it sends, so a connection gives back
// the request the pool charged for it while the module has it, and charges it again before the
// pool releases it.
TEST_F(DynamicModuleNetworkFilterUpstreamTest, AConnectionGivesBackThePoolsRequestWhileHeld) {
  ResourceLimit& requests = poolRequests();
  const uint64_t released = connectReady();
  EXPECT_EQ(0, requests.count());
  EXPECT_CALL(cluster_.tcp_conn_pool_, released(testing::_)).Times(testing::AnyNumber());
  EXPECT_CALL(cluster_.tcp_conn_pool_, released(testing::_))
      .WillOnce([&](Network::MockClientConnection&) {
        EXPECT_EQ(1, requests.count());
        requests.dec();
      })
      .RetiresOnSaturation();
  EXPECT_TRUE(release(released));
  EXPECT_EQ(0, requests.count());

  // A closed connection charges it again before the pool can delete it.
  connectReady();
  EXPECT_EQ(0, requests.count());
  upstream_callbacks_->onEvent(Network::ConnectionEvent::RemoteClose);
  EXPECT_EQ(1, requests.count());
  worker_thread_dispatcher_.to_delete_.clear();
  EXPECT_EQ(0, requests.count());

  // So does one the module closes, and one the filter leaves when it is destroyed.
  EXPECT_TRUE(close(connectReady()));
  worker_thread_dispatcher_.to_delete_.clear();
  EXPECT_EQ(0, requests.count());
  connectReady();
  EXPECT_EQ(0, requests.count());
  filter_.reset();
  worker_thread_dispatcher_.to_delete_.clear();
  EXPECT_EQ(0, requests.count());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, HalfCloseIsEnabledOnlyWhenAsked) {
  EXPECT_CALL(upstream_connection_, enableHalfClose(testing::_)).Times(0);
  connectReady();
  testing::Mock::VerifyAndClearExpectations(&upstream_connection_);

  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  envoy_dynamic_module_type_network_filter_upstream_connect_options options = {};
  options.half_close = true;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                filter_.get(), {"backend", 7}, &options, &id, &reason));
  EXPECT_CALL(*cluster_.tcp_conn_pool_.connection_data_, addUpstreamCallbacks(testing::_))
      .WillOnce(SaveArgAddress(&upstream_callbacks_));
  EXPECT_CALL(upstream_connection_, enableHalfClose(true));
  poolReady();
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ReleaseUndoesReadDisables) {
  const uint64_t id = connectReady();
  EXPECT_FALSE(readDisable(id, false));
  EXPECT_CALL(upstream_connection_, readDisable(true)).Times(2);
  EXPECT_TRUE(readDisable(id, true));
  EXPECT_TRUE(readDisable(id, true));
  EXPECT_CALL(upstream_connection_, readDisable(false));
  EXPECT_TRUE(readDisable(id, false));

  testing::InSequence s;
  EXPECT_CALL(upstream_connection_, readDisable(false));
  EXPECT_CALL(cluster_.tcp_conn_pool_, released(testing::Ref(upstream_connection_)));
  EXPECT_TRUE(release(id));
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
  EXPECT_FALSE(release(id));
  EXPECT_FALSE(write(id, "GET"));
  EXPECT_FALSE(close(id));
}

// The pool keeps the state of a connection in pooled_state_, which the destroy hook records.
class DynamicModuleNetworkFilterTracingTest : public DynamicModuleNetworkFilterUpstreamTest {
public:
  using Headers = std::vector<std::pair<std::string, std::string>>;

  void SetUp() override {
    DynamicModuleNetworkFilterUpstreamTest::SetUp();
    filter_config_->tracer_ = tracer_;
  }

  static envoy_dynamic_module_type_module_buffer buffer(absl::string_view s) {
    return {s.data(), s.size()};
  }

  static std::vector<envoy_dynamic_module_type_module_http_header> views(const Headers& headers) {
    std::vector<envoy_dynamic_module_type_module_http_header> out;
    for (const auto& [key, value] : headers) {
      out.push_back({key.data(), key.size(), value.data(), value.size()});
    }
    return out;
  }

  void* start(const Headers& headers, bool egress = false, bool spawn_upstream_span = false,
              bool traced = true,
              envoy_dynamic_module_type_network_filter_trace_reason reason =
                  envoy_dynamic_module_type_network_filter_trace_reason_Sampling,
              uint64_t start_time_ns = 0) {
    const auto header_views = views(headers);
    return envoy_dynamic_module_callback_network_filter_start_span(
        filter_.get(), header_views.data(), header_views.size(), egress, spawn_upstream_span,
        traced, reason, start_time_ns);
  }

  // Starts a span that the tracer makes without looking at the request. The module owns it.
  NiceMock<Tracing::MockSpan>* startSpan() {
    auto* span = new NiceMock<Tracing::MockSpan>();
    EXPECT_CALL(*tracer_, startSpan_(testing::_, testing::_, testing::_, testing::_))
        .WillOnce(testing::Return(span));
    EXPECT_EQ(span, start({}));
    return span;
  }

  // The changes of the last trace context, with nullopt for a removal.
  std::vector<std::pair<std::string, std::optional<std::string>>> changes() {
    const size_t size =
        envoy_dynamic_module_callback_network_filter_get_trace_context_changes_size(filter_.get());
    std::vector<envoy_dynamic_module_type_envoy_http_header> raw(size);
    EXPECT_EQ(size, envoy_dynamic_module_callback_network_filter_get_trace_context_changes(
                        filter_.get(), raw.data()));
    std::vector<std::pair<std::string, std::optional<std::string>>> out;
    for (const auto& change : raw) {
      out.emplace_back(std::string(change.key_ptr, change.key_length),
                       change.value_ptr == nullptr ? std::nullopt
                                                   : std::make_optional<std::string>(
                                                         change.value_ptr, change.value_length));
    }
    return out;
  }

  static Headers all(const Tracing::TraceContext& trace_context) {
    Headers out;
    trace_context.forEach([&](absl::string_view key, absl::string_view value) {
      out.emplace_back(key, value);
      return true;
    });
    return out;
  }

  std::shared_ptr<NiceMock<Tracing::MockTracer>> tracer_{
      std::make_shared<NiceMock<Tracing::MockTracer>>()};
};

TEST_F(DynamicModuleNetworkFilterTracingTest, NoSpanWithoutATracerOrASpanOfIt) {
  // The tracer may start no span.
  EXPECT_CALL(*tracer_, startSpan_(testing::_, testing::_, testing::_, testing::_))
      .WillOnce(testing::Return(nullptr));
  EXPECT_EQ(nullptr, start({{":path", "/"}}));

  // Requests that Envoy cannot read start none.
  EXPECT_CALL(*tracer_, startSpan_(testing::_, testing::_, testing::_, testing::_)).Times(0);
  EXPECT_EQ(nullptr, start({}, false, false, true,
                           static_cast<envoy_dynamic_module_type_network_filter_trace_reason>(99)));
  const envoy_dynamic_module_type_module_http_header bad = {nullptr, 3, "v", 1};
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_start_span(
                         filter_.get(), &bad, 1, false, false, true,
                         envoy_dynamic_module_type_network_filter_trace_reason_Sampling, 0));
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_start_span(
                         filter_.get(), nullptr, 1, false, false, true,
                         envoy_dynamic_module_type_network_filter_trace_reason_Sampling, 0));

  filter_config_->tracer_ = nullptr;
  EXPECT_EQ(nullptr, start({{":path", "/"}}));

  // No span is no span for any of the calls.
  auto* f = filter_.get();
  envoy_dynamic_module_callback_network_filter_span_log(f, nullptr, 1, buffer("e"));
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_span_spawn_child(
                         f, nullptr, false, false, buffer("child"), 0));
  EXPECT_FALSE(
      envoy_dynamic_module_callback_network_filter_span_inject_context(f, nullptr, nullptr, 0, 0));
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      nullptr, buffer("k"), buffer("1"), envoy_dynamic_module_type_span_tag_type_Int);
  EXPECT_FALSE(envoy_dynamic_module_callback_http_span_use_local_decision(nullptr));
}

TEST_F(DynamicModuleNetworkFilterTracingTest, TheTracerReadsAndChangesTheRequestsHeaders) {
  const Headers headers = {{":method", "GET"},
                           {":path", "/a?b=c"},
                           {":authority", "example.com"},
                           {"x-b3-traceid", "0000000000000001"},
                           {"x-b3-flags", "1"},
                           {"x-dup", "1"},
                           {"x-dup", "2"}};
  auto* span = new NiceMock<Tracing::MockSpan>();
  EXPECT_CALL(*tracer_, startSpan_(testing::_, testing::_, testing::_, testing::_))
      .WillOnce([&](const Tracing::Config& config, Tracing::TraceContext& trace_context,
                    const StreamInfo::StreamInfo& stream_info, Tracing::Decision decision) {
        EXPECT_EQ(Tracing::OperationName::Egress, config.operationName());
        EXPECT_TRUE(config.spawnUpstreamSpan());
        EXPECT_FALSE(config.verbose());
        EXPECT_FALSE(config.noContextPropagation());
        EXPECT_EQ(Tracing::DefaultMaxPathTagLength, config.maxPathTagLength());
        EXPECT_EQ(Tracing::Reason::ClientForced, decision.reason);
        EXPECT_FALSE(decision.traced);
        EXPECT_EQ(SystemTime(std::chrono::microseconds(1700000000000123)), stream_info.startTime());

        EXPECT_EQ("GET", trace_context.method());
        EXPECT_EQ("/a?b=c", trace_context.path());
        EXPECT_EQ("example.com", trace_context.host());
        EXPECT_EQ("", trace_context.protocol());
        EXPECT_EQ("0000000000000001", trace_context.get("X-B3-TraceId").value());
        EXPECT_EQ("1", trace_context.get("x-dup").value());
        EXPECT_FALSE(trace_context.get("x-b3-spanid").has_value());
        EXPECT_EQ(headers, all(trace_context));

        // What the tracer changes, it sees.
        trace_context.set("X-B3-SpanId", "00000000000000aa");
        trace_context.remove("x-b3-flags");
        trace_context.set("x-dup", "3");
        trace_context.set("x-gone", "1");
        trace_context.remove("x-gone");
        trace_context.remove("x-b3-traceid");
        trace_context.set("x-b3-traceid", "0000000000000002");
        EXPECT_EQ("00000000000000aa", trace_context.get("x-b3-spanid").value());
        EXPECT_FALSE(trace_context.get("x-b3-flags").has_value());
        EXPECT_FALSE(trace_context.get("x-gone").has_value());
        EXPECT_EQ("3", trace_context.get("x-dup").value());
        EXPECT_EQ("0000000000000002", trace_context.get("x-b3-traceid").value());
        EXPECT_EQ((Headers{{":method", "GET"},
                           {":path", "/a?b=c"},
                           {":authority", "example.com"},
                           {"x-b3-spanid", "00000000000000aa"},
                           {"x-dup", "3"},
                           {"x-b3-traceid", "0000000000000002"}}),
                  all(trace_context));
        config.modifySpan(*span, false);
        return span;
      });
  void* started = start(headers, true, true, false,
                        envoy_dynamic_module_type_network_filter_trace_reason_ClientForced,
                        1700000000000123000);
  EXPECT_EQ(span, started);

  using Change = std::pair<std::string, std::optional<std::string>>;
  EXPECT_EQ((std::vector<Change>{{"x-b3-spanid", "00000000000000aa"},
                                 {"x-b3-flags", std::nullopt},
                                 {"x-dup", "3"},
                                 {"x-gone", "1"},
                                 {"x-gone", std::nullopt},
                                 {"x-b3-traceid", std::nullopt},
                                 {"x-b3-traceid", "0000000000000002"}}),
            changes());
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_get_trace_context_changes(filter_.get(),
                                                                                      nullptr));

  // The next request starts from its own headers, whatever the tracer does with them.
  EXPECT_CALL(*tracer_, startSpan_(testing::_, testing::_, testing::_, testing::_))
      .WillOnce([&](const Tracing::Config& config, Tracing::TraceContext& trace_context,
                    const StreamInfo::StreamInfo& stream_info, Tracing::Decision decision) {
        EXPECT_EQ(Tracing::OperationName::Ingress, config.operationName());
        EXPECT_FALSE(config.spawnUpstreamSpan());
        EXPECT_EQ(Tracing::Reason::Sampling, decision.reason);
        EXPECT_TRUE(decision.traced);
        EXPECT_EQ(simTime().systemTime(), stream_info.startTime());
        EXPECT_FALSE(trace_context.get("x-b3-spanid").has_value());
        EXPECT_TRUE(all(trace_context).empty());
        return nullptr;
      });
  EXPECT_EQ(nullptr, start({}));
  EXPECT_TRUE(changes().empty());

  // The span is the module's to finish.
  EXPECT_CALL(*span, finishSpan());
  envoy_dynamic_module_callback_http_child_span_finish(started);
}

// The span callbacks of an HTTP stream's span take the spans of the filter as they are.
TEST_F(DynamicModuleNetworkFilterTracingTest, SpansAreTaggedAndFinished) {
  NiceMock<Tracing::MockSpan>* span = startSpan();
  auto* f = filter_.get();

  EXPECT_CALL(*span, setOperation(absl::string_view("op")));
  envoy_dynamic_module_callback_http_span_set_operation(span, buffer("op"));

  // A value of a type is the tracer's to keep as the type.
  EXPECT_CALL(*span, setTag(absl::string_view("http.status_code"), absl::string_view("200")));
  EXPECT_CALL(*span, setTypedTag(absl::string_view("attempts"), absl::string_view("3"),
                                 Tracing::TagValueType::Int))
      .WillOnce(testing::Return());
  EXPECT_CALL(*span, setTypedTag(absl::string_view("ratio"), absl::string_view("0.5"),
                                 Tracing::TagValueType::Double))
      .WillOnce(testing::Return());
  EXPECT_CALL(*span, setTypedTag(absl::string_view("canary"), absl::string_view("true"),
                                 Tracing::TagValueType::Bool))
      .WillOnce(testing::Return());
  EXPECT_CALL(*span, setTag(absl::string_view("k"), testing::_)).Times(0);
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      span, buffer("http.status_code"), buffer("200"),
      envoy_dynamic_module_type_span_tag_type_String);
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      span, buffer("attempts"), buffer("3"), envoy_dynamic_module_type_span_tag_type_Int);
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      span, buffer("ratio"), buffer("0.5"), envoy_dynamic_module_type_span_tag_type_Double);
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      span, buffer("canary"), buffer("true"), envoy_dynamic_module_type_span_tag_type_Bool);
  envoy_dynamic_module_callback_http_span_set_typed_tag(
      span, buffer("k"), buffer("v"), static_cast<envoy_dynamic_module_type_span_tag_type>(99));

  // Events are logged at the time given, or now.
  EXPECT_CALL(*span, log(SystemTime(std::chrono::microseconds(5000)), "first byte"));
  EXPECT_CALL(*span, log(simTime().systemTime(), "now"));
  envoy_dynamic_module_callback_network_filter_span_log(f, span, 5000000, buffer("first byte"));
  envoy_dynamic_module_callback_network_filter_span_log(f, span, 0, buffer("now"));
  EXPECT_CALL(*span, log(testing::_, testing::_)).Times(0);
  envoy_dynamic_module_callback_network_filter_span_log(f, span, 0, {nullptr, 2});
  testing::Mock::VerifyAndClearExpectations(span);

  EXPECT_CALL(*span, setSampled(false));
  envoy_dynamic_module_callback_http_span_set_sampled(span, false);
  EXPECT_CALL(*span, useLocalDecision())
      .WillOnce(testing::Return(true))
      .WillOnce(testing::Return(false));
  EXPECT_TRUE(envoy_dynamic_module_callback_http_span_use_local_decision(span));
  EXPECT_FALSE(envoy_dynamic_module_callback_http_span_use_local_decision(span));
  EXPECT_CALL(*span, disableLocalDecision());
  envoy_dynamic_module_callback_http_span_disable_local_decision(span);
  EXPECT_CALL(*span, exportedSpan()).WillOnce(testing::Return(true));
  EXPECT_TRUE(envoy_dynamic_module_callback_http_span_is_sampled(span));

  EXPECT_CALL(*span, getTraceId()).WillOnce(testing::Return("0af7651916cd43dd"));
  envoy_dynamic_module_type_envoy_buffer result = {nullptr, 0};
  EXPECT_TRUE(envoy_dynamic_module_callback_http_span_get_trace_id(span, &result));
  EXPECT_EQ("0af7651916cd43dd", absl::string_view(result.ptr, result.length));

  EXPECT_CALL(*span, finishSpan());
  envoy_dynamic_module_callback_http_child_span_finish(span);
}

TEST_F(DynamicModuleNetworkFilterTracingTest, ChildSpansCarryTheirContextUpstream) {
  NiceMock<Tracing::MockSpan>* span = startSpan();
  auto* f = filter_.get();

  auto* child = new NiceMock<Tracing::MockSpan>();
  EXPECT_CALL(*span, spawnChild_(testing::_, "router backend egress",
                                 SystemTime(std::chrono::microseconds(7000))))
      .WillOnce([&](const Tracing::Config& config, const std::string&, SystemTime) {
        EXPECT_EQ(Tracing::OperationName::Egress, config.operationName());
        EXPECT_TRUE(config.spawnUpstreamSpan());
        return child;
      });
  EXPECT_EQ(child, envoy_dynamic_module_callback_network_filter_span_spawn_child(
                       f, span, true, true, buffer("router backend egress"), 7000000));

  // A parent may have no child, and a child needs a name that can be read.
  EXPECT_CALL(*span, spawnChild_(testing::_, "none", simTime().systemTime()))
      .WillOnce(testing::Return(nullptr));
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_span_spawn_child(
                         f, span, false, false, buffer("none"), 0));
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_span_spawn_child(
                         f, span, false, false, {nullptr, 2}, 0));

  // The span is told the host and the cluster of the connection that the request goes to.
  const uint64_t connection_id = connectReady();
  const Headers headers = {{":path", "/"}, {"x-b3-sampled", "0"}};
  const auto header_views = views(headers);
  EXPECT_CALL(*child, injectContext(testing::_, testing::_))
      .WillOnce(
          [&](Tracing::TraceContext& trace_context, const Tracing::UpstreamContext& upstream) {
            EXPECT_EQ(cluster_.tcp_conn_pool_.host_.get(), upstream.host_.ptr());
            EXPECT_EQ(&cluster_.tcp_conn_pool_.host_->cluster(), upstream.cluster_.ptr());
            EXPECT_FALSE(upstream.async_client_span_);
            EXPECT_EQ("/", trace_context.path());
            trace_context.set("x-b3-sampled", "1");
            trace_context.set("x-b3-spanid", "00000000000000bb");
          });
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_span_inject_context(
      f, child, header_views.data(), header_views.size(), connection_id));
  using Change = std::pair<std::string, std::optional<std::string>>;
  EXPECT_EQ((std::vector<Change>{{"x-b3-sampled", "1"}, {"x-b3-spanid", "00000000000000bb"}}),
            changes());

  // Without a connection, or with one the filter does not have, the span is told of none.
  EXPECT_CALL(*span, injectContext(testing::_, testing::_))
      .Times(2)
      .WillRepeatedly([](Tracing::TraceContext&, const Tracing::UpstreamContext& upstream) {
        EXPECT_FALSE(upstream.host_.has_value());
        EXPECT_FALSE(upstream.cluster_.has_value());
      });
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_span_inject_context(
      f, span, header_views.data(), header_views.size(), 0));
  EXPECT_TRUE(changes().empty());
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_span_inject_context(
      f, span, header_views.data(), header_views.size(), connection_id + 100));

  // Headers that cannot be read are not given to the span.
  EXPECT_FALSE(
      envoy_dynamic_module_callback_network_filter_span_inject_context(f, span, nullptr, 2, 0));

  // The child and its parent finish apart.
  EXPECT_CALL(*child, finishSpan());
  EXPECT_CALL(*span, finishSpan()).Times(0);
  envoy_dynamic_module_callback_http_child_span_finish(child);
  testing::Mock::VerifyAndClearExpectations(span);
  EXPECT_CALL(*span, finishSpan());
  envoy_dynamic_module_callback_http_child_span_finish(span);
}

class DynamicModuleNetworkFilterUpstreamStateTest : public DynamicModuleNetworkFilterUpstreamTest {
public:
  void SetUp() override {
    DynamicModuleNetworkFilterUpstreamTest::SetUp();
    filter_config_->on_network_filter_upstream_state_destroy_ = [](void* state) {
      upstreamHookCalls().push_back(absl::StrCat("destroy ", *static_cast<int*>(state)));
    };
  }

  // The next connection the pool provides has pooled_state_ as its state.
  void keepPooledState() {
    auto& data = *cluster_.tcp_conn_pool_.connection_data_;
    ON_CALL(data, setConnectionState_(testing::_))
        .WillByDefault([this](Tcp::ConnectionPool::ConnectionStatePtr& state) {
          pooled_state_ = std::move(state);
        });
    ON_CALL(data, connectionState()).WillByDefault([this]() { return pooled_state_.get(); });
  }

  uint64_t connectPooled() {
    keepPooledState();
    return connectReady();
  }

  int* takeState(uint64_t id) {
    return static_cast<int*>(
        envoy_dynamic_module_callback_network_filter_upstream_take_state(filter_.get(), id));
  }

  Tcp::ConnectionPool::ConnectionStatePtr pooled_state_;
};

TEST_F(DynamicModuleNetworkFilterUpstreamStateTest, StateStaysWithTheConnectionInThePool) {
  int first = 1;
  int second = 2;
  uint64_t id = connectPooled();
  EXPECT_TRUE(release(id, &first));
  ASSERT_NE(nullptr, pooled_state_);

  // A connection that has state keeps it: a release that would leave more keeps the connection.
  id = connectPooled();
  EXPECT_FALSE(release(id, &second));
  EXPECT_EQ(1, filter_->upstreamConnectionCountForTest());
  EXPECT_EQ(&first, takeState(id));
  EXPECT_EQ(nullptr, pooled_state_);
  EXPECT_EQ(nullptr, takeState(id));
  EXPECT_TRUE(release(id, &second));

  id = connectPooled();
  EXPECT_EQ(&second, takeState(id));
  EXPECT_THAT(upstreamHookCalls(), testing::Not(testing::Contains(testing::StartsWith("destroy"))));
}

TEST_F(DynamicModuleNetworkFilterUpstreamStateTest, StateIsDestroyedWithTheConnection) {
  int state = 7;
  const uint64_t id = connectPooled();
  EXPECT_TRUE(release(id, &state));
  filter_.reset();
  pooled_state_.reset();
  EXPECT_THAT(upstreamHookCalls(), testing::Contains("destroy 7"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamStateTest, StateNeedsTheDestroyHook) {
  filter_config_->on_network_filter_upstream_state_destroy_ = nullptr;
  int state = 1;
  const uint64_t id = connectPooled();
  EXPECT_FALSE(release(id, &state));
  EXPECT_EQ(nullptr, pooled_state_);
  EXPECT_TRUE(release(id));
}

TEST_F(DynamicModuleNetworkFilterUpstreamStateTest, StateNeedsAReadyConnection) {
  int state = 1;
  EXPECT_FALSE(release(42, &state));
  EXPECT_EQ(nullptr, takeState(42));
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  keepPooledState();
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  EXPECT_FALSE(release(id, &state));
  EXPECT_EQ(nullptr, takeState(id));
  poolReady();
  EXPECT_TRUE(release(id));
  EXPECT_EQ(nullptr, pooled_state_);
}

TEST_F(DynamicModuleNetworkFilterUpstreamStateTest, StateOfAnotherOwnerIsNotTaken) {
  struct OtherState : public Tcp::ConnectionPool::ConnectionState {};
  pooled_state_ = std::make_unique<OtherState>();
  int state = 1;
  uint64_t id = connectPooled();
  EXPECT_EQ(nullptr, takeState(id));
  EXPECT_FALSE(release(id, &state));
  EXPECT_TRUE(close(id));

  // A module with another destroy hook, such as another module, attaches its own state.
  pooled_state_.reset();
  auto other_module = newDynamicModule(testSharedObjectPath("network_no_op", "c"), false);
  ASSERT_OK(other_module);
  auto other_config = newDynamicModuleNetworkFilterConfig(
      "other_filter", "", DefaultMetricsNamespace, std::move(other_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  ASSERT_OK(other_config);
  other_config.value()->on_network_filter_upstream_state_destroy_ = [](void*) {};
  auto other = std::make_shared<DynamicModuleNetworkFilter>(other_config.value());
  other->initializeReadFilterCallbacks(read_callbacks_);
  keepPooledState();
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            envoy_dynamic_module_callback_network_filter_upstream_connect(
                other.get(), {"backend", 7}, nullptr, &id, &reason));
  poolReady();
  EXPECT_TRUE(
      envoy_dynamic_module_callback_network_filter_upstream_release(other.get(), id, &state));
  other.reset();

  id = connectPooled();
  EXPECT_EQ(nullptr, takeState(id));
  EXPECT_NE(nullptr, pooled_state_);
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, WatermarksOfTheConnectionAreReported) {
  const uint64_t id = connectReady();
  upstream_callbacks_->onAboveWriteBufferHighWatermark();
  upstream_callbacks_->onBelowWriteBufferLowWatermark();
  EXPECT_CALL(upstream_connection_, close(Network::ConnectionCloseType::NoFlush));
  EXPECT_TRUE(close(id));
  // The module no longer owns the connection.
  upstream_callbacks_->onAboveWriteBufferHighWatermark();
  upstream_callbacks_->onBelowWriteBufferLowWatermark();
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1", "above 1", "below 1"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, InlineReady) {
  EXPECT_CALL(cluster_.tcp_conn_pool_, newConnection(testing::_))
      .WillOnce([this](Tcp::ConnectionPool::Callbacks& callbacks) {
        cluster_.tcp_conn_pool_.newConnectionImpl(callbacks);
        poolReady();
        return nullptr;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Ready,
            connect(id, reason));
  EXPECT_EQ(1, id);
  EXPECT_TRUE(upstreamHookCalls().empty());
  EXPECT_CALL(upstream_connection_, write(BufferIs("GET"), false));
  EXPECT_TRUE(write(id, "GET"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, InlineFailure) {
  EXPECT_CALL(cluster_.tcp_conn_pool_, newConnection(testing::_))
      .WillOnce([this](Tcp::ConnectionPool::Callbacks& callbacks) {
        cluster_.tcp_conn_pool_.newConnectionImpl(callbacks);
        cluster_.tcp_conn_pool_.poolFailure(ConnectionPool::PoolFailureReason::Overflow);
        return nullptr;
      });
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Failed,
            connect(id, reason));
  EXPECT_EQ(0, id);
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_failure_reason_Overflow, reason);
  EXPECT_TRUE(upstreamHookCalls().empty());
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
}

// A pool that returns no handle without calling back is treated as a local failure.
TEST_F(DynamicModuleNetworkFilterUpstreamTest, NoHandleWithoutCallback) {
  EXPECT_CALL(cluster_.tcp_conn_pool_, newConnection(testing::_))
      .WillOnce(testing::Return(nullptr));
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Failed,
            connect(id, reason));
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_failure_reason_LocalConnectionFailure,
            reason);
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, FailureIsReportedFromAPostedCallback) {
  const std::vector<std::pair<ConnectionPool::PoolFailureReason, std::string>> reasons = {
      {ConnectionPool::PoolFailureReason::Overflow, "failure 1 0 "},
      {ConnectionPool::PoolFailureReason::LocalConnectionFailure, "failure 2 1 "},
      {ConnectionPool::PoolFailureReason::RemoteConnectionFailure, "failure 3 2 "},
      {ConnectionPool::PoolFailureReason::Timeout, "failure 4 3 "},
      {ConnectionPool::PoolFailureReason::PendingTimeout, "failure 5 4 "},
  };
  for (const auto& [pool_reason, expected] : reasons) {
    upstreamHookCalls().clear();
    uint64_t id = 0;
    envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
    EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
              connect(id, reason));
    Event::PostCb posted;
    EXPECT_CALL(worker_thread_dispatcher_, post(testing::_)).WillOnce([&](Event::PostCb cb) {
      posted = std::move(cb);
    });
    cluster_.tcp_conn_pool_.poolFailure(pool_reason);
    EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
    EXPECT_FALSE(close(id));
    EXPECT_TRUE(upstreamHookCalls().empty());
    posted();
    EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre(expected));
  }
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, FailureCarriesTheTransportFailureReason) {
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  Tcp::ConnectionPool::Callbacks* callbacks = cluster_.tcp_conn_pool_.callbacks_.front();
  cluster_.tcp_conn_pool_.callbacks_.pop_front();
  {
    std::string transport_failure_reason = "delayed connect error: Connection refused";
    callbacks->onPoolFailure(ConnectionPool::PoolFailureReason::RemoteConnectionFailure,
                             transport_failure_reason, nullptr);
    // The hook gets a copy, not a view of the pool's string.
    transport_failure_reason.assign(transport_failure_reason.size(), 'x');
  }
  EXPECT_THAT(upstreamHookCalls(),
              testing::ElementsAre("failure 1 2 delayed connect error: Connection refused"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, PostedHookIsDroppedAfterTheFilterIsGone) {
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  Event::PostCb posted;
  EXPECT_CALL(worker_thread_dispatcher_, post(testing::_)).WillOnce([&](Event::PostCb cb) {
    posted = std::move(cb);
  });
  cluster_.tcp_conn_pool_.poolFailure(ConnectionPool::PoolFailureReason::Timeout);
  filter_.reset();
  posted();
  EXPECT_TRUE(upstreamHookCalls().empty());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, RemoteCloseIsReportedFromAPostedCallback) {
  const uint64_t id = connectReady();
  upstream_callbacks_->onEvent(Network::ConnectionEvent::Connected);
  EXPECT_EQ(1, filter_->upstreamConnectionCountForTest());

  Event::PostCb posted;
  EXPECT_CALL(worker_thread_dispatcher_, post(testing::_)).WillOnce([&](Event::PostCb cb) {
    posted = std::move(cb);
  });
  upstream_callbacks_->onEvent(Network::ConnectionEvent::RemoteClose);
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
  EXPECT_FALSE(write(id, "GET"));
  posted();
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1", "close 1 0"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ModuleCloseIsQuiet) {
  const uint64_t id = connectReady();
  EXPECT_CALL(upstream_connection_, close(Network::ConnectionCloseType::NoFlush))
      .WillOnce([this](Network::ConnectionCloseType) {
        upstream_callbacks_->onEvent(Network::ConnectionEvent::LocalClose);
      });
  EXPECT_TRUE(close(id));
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
  // Data still buffered on the connection is drained without a hook.
  Buffer::OwnedImpl late("late");
  upstream_callbacks_->onUpstreamData(late, false);
  EXPECT_EQ(0, late.length());
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ModuleCancelsAPendingConnection) {
  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  EXPECT_CALL(cluster_.tcp_conn_pool_.handles_.front(),
              cancel(ConnectionPool::CancelPolicy::Default));
  EXPECT_TRUE(close(id));
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, ReleaseInsideTheDataHook) {
  const uint64_t id = connectReady();
  upstreamDataAction() = [](void* filter_envoy_ptr, uint64_t id) {
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_upstream_release(filter_envoy_ptr, id,
                                                                              nullptr));
  };
  EXPECT_CALL(cluster_.tcp_conn_pool_, released(testing::Ref(upstream_connection_)));
  Buffer::OwnedImpl response("HTTP/1.1 204 No Content\r\n\r\n");
  upstream_callbacks_->onUpstreamData(response, false);
  EXPECT_EQ(0, response.length());
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
  EXPECT_FALSE(write(id, "GET"));
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, TakeTheDataInsideTheDataHook) {
  const uint64_t id = connectReady();
  Buffer::OwnedImpl response;
  response.appendSliceForTest("HTTP/1.1 200 OK\r\n");
  response.appendSliceForTest("\r\n");
  const Buffer::RawSliceVector raw = response.getRawSlices();
  ASSERT_EQ(2, raw.size());
  std::vector<envoy_dynamic_module_type_network_slice> slices(2);
  size_t taken = 0;
  upstreamDataAction() = [&slices, &taken](void* filter_envoy_ptr, uint64_t id) {
    EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_take_read_slices(
                     filter_envoy_ptr, id + 1, slices.data(), 2));
    taken += envoy_dynamic_module_callback_network_filter_take_read_slices(filter_envoy_ptr, id,
                                                                           slices.data(), 1);
    taken += envoy_dynamic_module_callback_network_filter_take_read_slices(filter_envoy_ptr, id,
                                                                           slices.data() + 1, 1);
    EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_take_read_slices(filter_envoy_ptr, id,
                                                                               slices.data(), 2));
  };
  upstream_callbacks_->onUpstreamData(response, false);
  EXPECT_EQ(2, taken);
  EXPECT_EQ(0, response.length());
  for (size_t i = 0; i < 2; ++i) {
    EXPECT_EQ(raw[i].mem_, slices[i].data.ptr);
    EXPECT_EQ(raw[i].len_, slices[i].data.length);
  }
  EXPECT_EQ("HTTP/1.1 200 OK\r\n", absl::string_view(slices[0].data.ptr, slices[0].data.length));
  // Outside the hook there is nothing to take.
  envoy_dynamic_module_type_network_slice late;
  EXPECT_EQ(0, envoy_dynamic_module_callback_network_filter_take_read_slices(filter_.get(), id,
                                                                             &late, 1));
  for (const auto& slice : slices) {
    envoy_dynamic_module_callback_network_slice_release(slice.handle);
  }
}

TEST_F(DynamicModuleNetworkFilterUpstreamTest, DestroyClosesConnectionsQuietly) {
  const uint64_t ready_id = connectReady();
  uint64_t pending_id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(pending_id, reason));
  EXPECT_NE(ready_id, pending_id);
  EXPECT_CALL(cluster_.tcp_conn_pool_.handles_.front(),
              cancel(ConnectionPool::CancelPolicy::Default));
  EXPECT_CALL(upstream_connection_, close(Network::ConnectionCloseType::NoFlush))
      .WillOnce([this](Network::ConnectionCloseType) {
        upstream_callbacks_->onEvent(Network::ConnectionEvent::LocalClose);
      });
  filter_.reset();
  EXPECT_THAT(upstreamHookCalls(), testing::ElementsAre("ready 1"));
}

// The no-op module implements none of the upstream hooks.
TEST_F(DynamicModuleNetworkFilterUpstreamTest, HooksAreOptional) {
  filter_config_->on_network_filter_upstream_ready_ = nullptr;
  filter_config_->on_network_filter_upstream_failure_ = nullptr;
  filter_config_->on_network_filter_upstream_data_ = nullptr;
  filter_config_->on_network_filter_upstream_close_ = nullptr;
  filter_config_->on_network_filter_upstream_above_write_buffer_high_watermark_ = nullptr;
  filter_config_->on_network_filter_upstream_below_write_buffer_low_watermark_ = nullptr;
  connectReady();
  upstream_callbacks_->onAboveWriteBufferHighWatermark();
  upstream_callbacks_->onBelowWriteBufferLowWatermark();
  Buffer::OwnedImpl data("data");
  upstream_callbacks_->onUpstreamData(data, true);
  EXPECT_EQ(0, data.length());
  upstream_callbacks_->onEvent(Network::ConnectionEvent::RemoteClose);

  uint64_t id = 0;
  envoy_dynamic_module_type_network_filter_upstream_failure_reason reason;
  EXPECT_EQ(envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending,
            connect(id, reason));
  cluster_.tcp_conn_pool_.poolFailure(ConnectionPool::PoolFailureReason::Timeout);
  EXPECT_EQ(0, filter_->upstreamConnectionCountForTest());
  EXPECT_TRUE(upstreamHookCalls().empty());
}

class DynamicModuleNetworkFilterLanguageTest : public DynamicModuleNetworkFilterTest,
                                               public testing::WithParamInterface<std::string> {};

#ifndef __SANITIZE_ADDRESS__
auto DynamicModuleNetworkFilterLanguageTestValues = testing::Values("rust", "go", "cpp");
#else
auto DynamicModuleNetworkFilterLanguageTestValues = testing::Values("rust", "go");
#endif

INSTANTIATE_TEST_SUITE_P(Languages, DynamicModuleNetworkFilterLanguageTest,
                         DynamicModuleNetworkFilterLanguageTestValues,
                         DynamicModuleTestLanguages::languageParamToTestName);

// Each SDK sets a namespace from a serialized google.protobuf.Struct and a typed namespace from a
// serialized google.protobuf.Any on new connection.
TEST_P(DynamicModuleNetworkFilterLanguageTest, DynamicMetadata) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_integration_test", GetParam()), false);
  EXPECT_OK(dynamic_module);
  auto filter_config_or_status = newDynamicModuleNetworkFilterConfig(
      "dynamic_metadata", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  EXPECT_OK(filter_config_or_status);

  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_or_status.value());
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  const auto& metadata = connection_.stream_info_.metadata_;
  ASSERT_TRUE(metadata.filter_metadata().contains("dynamic_modules.struct"));
  EXPECT_EQ(
      "v", metadata.filter_metadata().at("dynamic_modules.struct").fields().at("k").string_value());
  ASSERT_TRUE(metadata.typed_filter_metadata().contains("dynamic_modules.typed"));
  const auto& typed_metadata = metadata.typed_filter_metadata().at("dynamic_modules.typed");
  EXPECT_EQ("t/x", typed_metadata.type_url());
  EXPECT_EQ(std::string("\x01\x02", 2), typed_metadata.value());
}

namespace {
struct TimerFiredCall {
  void* filter_envoy_ptr;
  const void* filter_module_ptr;
  void* timer_ptr;
};
std::vector<TimerFiredCall> g_timer_fired_calls;

void recordTimerFired(envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
                      envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr,
                      envoy_dynamic_module_type_network_filter_timer_module_ptr timer_ptr) {
  g_timer_fired_calls.push_back({filter_envoy_ptr, filter_module_ptr, timer_ptr});
}
} // namespace

TEST_F(DynamicModuleNetworkFilterTest, TimerFiresModuleHook) {
  g_timer_fired_calls.clear();
  filter_config_->on_network_filter_timer_fired_ = recordTimerFired;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);

  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));
  EXPECT_CALL(*mock_timer, enableTimer(std::chrono::milliseconds(25), testing::_));
  envoy_dynamic_module_callback_network_filter_timer_enable(timer, 25);
  EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));

  mock_timer->invokeCallback();
  ASSERT_EQ(1, g_timer_fired_calls.size());
  EXPECT_EQ(filter.get(), g_timer_fired_calls[0].filter_envoy_ptr);
  EXPECT_NE(nullptr, g_timer_fired_calls[0].filter_module_ptr);
  EXPECT_EQ(timer, g_timer_fired_calls[0].timer_ptr);

  // One-shot semantics: firing leaves the timer disarmed until the module re-arms it.
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));

  EXPECT_CALL(*mock_timer, disableTimer());
  envoy_dynamic_module_callback_network_filter_timer_disable(timer);

  // The test thread is treated as the main thread, so release the wrapper directly.
  delete static_cast<DynamicModuleNetworkFilterTimer*>(timer);
}

TEST_F(DynamicModuleNetworkFilterTest, TimerFiredWithoutModuleHookIsNoOp) {
  g_timer_fired_calls.clear();
  filter_config_->on_network_filter_timer_fired_ = nullptr;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);
  mock_timer->enabled_ = true;
  mock_timer->invokeCallback();
  EXPECT_TRUE(g_timer_fired_calls.empty());
  delete static_cast<DynamicModuleNetworkFilterTimer*>(timer);
}

TEST_F(DynamicModuleNetworkFilterTest, TimerNewReturnsNullBeforeCallbacksAreSet) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  EXPECT_EQ(nullptr, envoy_dynamic_module_callback_network_filter_timer_new(filter.get()));
}

// A module may delete a timer after the filter is gone. The filter disarms and detaches it on
// destruction so that neither the deletion nor a late fire touches the freed filter.
TEST_F(DynamicModuleNetworkFilterTest, TimerOutlivingFilterIsDisarmedAndDetached) {
  g_timer_fired_calls.clear();
  filter_config_->on_network_filter_timer_fired_ = recordTimerFired;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());

  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);
  envoy_dynamic_module_callback_network_filter_timer_enable(timer, 25);

  EXPECT_CALL(*mock_timer, disableTimer());
  filter.reset();

  // A fire that was already queued is dropped.
  mock_timer->enabled_ = true;
  mock_timer->invokeCallback();
  EXPECT_TRUE(g_timer_fired_calls.empty());

  // The timer of a destroyed filter stays disarmed.
  EXPECT_CALL(*mock_timer, enableTimer(testing::_, testing::_)).Times(0);
  envoy_dynamic_module_callback_network_filter_timer_enable(timer, 25);
  EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));
  delete static_cast<DynamicModuleNetworkFilterTimer*>(timer);
}

TEST_F(DynamicModuleNetworkFilterTest, TimerEnableClampsHugeDelay) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);
  EXPECT_CALL(*mock_timer,
              enableTimer(std::chrono::milliseconds(std::chrono::hours(24 * 365)), testing::_));
  envoy_dynamic_module_callback_network_filter_timer_enable(timer, UINT64_MAX);
  delete static_cast<DynamicModuleNetworkFilterTimer*>(timer);
}

// A real worker thread, unlike the test thread, may delete a timer through the ABI.
TEST_F(DynamicModuleNetworkFilterTest, TimerCreateArmAndDeleteOnWorkerThread) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  mock_timer->timer_destroyed_ = &timer_destroyed;

  auto thread = Thread::threadFactoryForTest().createThread([&]() {
    auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
    ASSERT_NE(nullptr, timer);
    envoy_dynamic_module_callback_network_filter_timer_enable(timer, 25);
    EXPECT_TRUE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));
    envoy_dynamic_module_callback_network_filter_timer_disable(timer);
    EXPECT_FALSE(envoy_dynamic_module_callback_network_filter_timer_enabled(timer));
    EXPECT_FALSE(timer_destroyed);
    envoy_dynamic_module_callback_network_filter_timer_delete(timer);
  });
  thread->join();
  EXPECT_TRUE(timer_destroyed);
  // The filter no longer tracks the deleted timer, so destroying it has nothing left to detach.
  filter.reset();
}

// A timer that has fired is deleted through the ABI like any other. This catches a firing flag that
// is never reset, which would defer that deletion forever and leak the timer.
TEST_F(DynamicModuleNetworkFilterTest, TimerDeletedAfterItFiredIsDestroyed) {
  g_timer_fired_calls.clear();
  filter_config_->on_network_filter_timer_fired_ = recordTimerFired;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  mock_timer->timer_destroyed_ = &timer_destroyed;
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);

  mock_timer->enabled_ = true;
  mock_timer->invokeCallback();
  ASSERT_EQ(1, g_timer_fired_calls.size());
  EXPECT_FALSE(timer_destroyed);

  auto thread = Thread::threadFactoryForTest().createThread(
      [&]() { envoy_dynamic_module_callback_network_filter_timer_delete(timer); });
  thread->join();
  EXPECT_TRUE(timer_destroyed);
}

namespace {
bool* g_hook_timer_destroyed = nullptr;
bool g_timer_destroyed_inside_hook = true;
bool g_timer_usable_after_delete_in_hook = false;

void deleteTimerInsideHook(envoy_dynamic_module_type_network_filter_envoy_ptr,
                           envoy_dynamic_module_type_network_filter_module_ptr,
                           envoy_dynamic_module_type_network_filter_timer_module_ptr timer_ptr) {
  envoy_dynamic_module_callback_network_filter_timer_delete(timer_ptr);
  // The module still holds the reference the hook received, so it must stay valid until return.
  envoy_dynamic_module_callback_network_filter_timer_enable(timer_ptr, 40);
  g_timer_usable_after_delete_in_hook =
      envoy_dynamic_module_callback_network_filter_timer_enabled(timer_ptr);
  g_timer_destroyed_inside_hook = *g_hook_timer_destroyed;
}
} // namespace

TEST_F(DynamicModuleNetworkFilterTest, TimerDeletedInsideFiredHookIsDeferredUntilItReturns) {
  filter_config_->on_network_filter_timer_fired_ = deleteTimerInsideHook;
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onNewConnection());
  auto* mock_timer = new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  bool timer_destroyed = false;
  mock_timer->timer_destroyed_ = &timer_destroyed;
  g_hook_timer_destroyed = &timer_destroyed;
  g_timer_destroyed_inside_hook = true;
  g_timer_usable_after_delete_in_hook = false;

  auto thread = Thread::threadFactoryForTest().createThread([&]() {
    ASSERT_NE(nullptr, envoy_dynamic_module_callback_network_filter_timer_new(filter.get()));
    mock_timer->enabled_ = true;
    mock_timer->invokeCallback();
  });
  thread->join();
  EXPECT_TRUE(g_timer_usable_after_delete_in_hook);
  EXPECT_FALSE(g_timer_destroyed_inside_hook);
  EXPECT_TRUE(timer_destroyed);
  g_hook_timer_destroyed = nullptr;
}

// Deleting a timer off a worker thread (here, the test thread) trips an Envoy bug and skips the
// deletion, since the underlying timer may only be destroyed on its worker dispatcher thread.
TEST_F(DynamicModuleNetworkFilterTest, TimerDeleteOffWorkerThreadIsEnvoyBug) {
  auto filter = std::make_shared<DynamicModuleNetworkFilter>(filter_config_);
  filter->initializeReadFilterCallbacks(read_callbacks_);
  new NiceMock<Event::MockTimer>(&worker_thread_dispatcher_);
  auto* timer = envoy_dynamic_module_callback_network_filter_timer_new(filter.get());
  ASSERT_NE(nullptr, timer);
  EXPECT_ENVOY_BUG(envoy_dynamic_module_callback_network_filter_timer_delete(timer),
                   "must be called on a worker thread");
  delete static_cast<DynamicModuleNetworkFilterTimer*>(timer);
}

// Each SDK exports the optional drained hook from the modules it builds, so the loader finds it in
// this test module. A wrong symbol name in the loader or an SDK would leave the pointer null.
TEST_P(DynamicModuleNetworkFilterLanguageTest, LoaderFindsTheSdkWriteBufferDrainedHook) {
  auto dynamic_module =
      newDynamicModule(testSharedObjectPath("network_integration_test", GetParam()), false);
  ASSERT_TRUE(dynamic_module.ok());
  // flow_control needs no filter config.
  auto config = newDynamicModuleNetworkFilterConfig(
      "flow_control", "", DefaultMetricsNamespace, std::move(dynamic_module.value()),
      cluster_manager_, *stats_.rootScope(), main_thread_dispatcher_);
  ASSERT_TRUE(config.ok());
  EXPECT_NE(nullptr, config.value()->on_network_filter_write_buffer_drained_);
}

} // namespace NetworkFilters
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
