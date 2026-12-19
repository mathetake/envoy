#pragma once

#include <atomic>
#include <chrono>
#include <optional>

#include "envoy/access_log/access_log.h"
#include "envoy/common/random_generator.h"
#include "envoy/config/core/v3/config_source.pb.h"
#include "envoy/config/subscription.h"
#include "envoy/config/trace/v3/http_tracer.pb.h"
#include "envoy/event/deferred_deletable.h"
#include "envoy/event/dispatcher.h"
#include "envoy/event/timer.h"
#include "envoy/extensions/transport_sockets/tls/v3/secret.pb.h"
#include "envoy/grpc/async_client.h"
#include "envoy/grpc/async_client_manager.h"
#include "envoy/grpc/context.h"
#include "envoy/http/context.h"
#include "envoy/init/manager.h"
#include "envoy/local_info/local_info.h"
#include "envoy/network/drain_decision.h"
#include "envoy/secret/secret_provider.h"
#include "envoy/server/factory_context.h"
#include "envoy/server/overload/overload_manager.h"
#include "envoy/stats/scope.h"
#include "envoy/thread_local/thread_local.h"
#include "envoy/tracing/tracer.h"
#include "envoy/tracing/tracer_manager.h"
#include "envoy/upstream/cluster_manager.h"

#include "source/common/common/logger.h"
#include "source/common/common/statusor.h"
#include "source/common/init/target_impl.h"
#include "source/extensions/dynamic_modules/abi/abi.h"
#include "source/extensions/dynamic_modules/dynamic_modules.h"
#include "source/extensions/dynamic_modules/metric_registry.h"
#include "source/extensions/dynamic_modules/scheduler.h"

#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/synchronization/mutex.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace NetworkFilters {

using OnNetworkConfigDestroyType = decltype(&envoy_dynamic_module_on_network_filter_config_destroy);
using OnNetworkFilterNewType = decltype(&envoy_dynamic_module_on_network_filter_new);
using OnNetworkFilterNewConnectionType =
    decltype(&envoy_dynamic_module_on_network_filter_new_connection);
using OnNetworkFilterReadType = decltype(&envoy_dynamic_module_on_network_filter_read);
using OnNetworkFilterWriteType = decltype(&envoy_dynamic_module_on_network_filter_write);
using OnNetworkFilterEventType = decltype(&envoy_dynamic_module_on_network_filter_event);
using OnNetworkFilterDestroyType = decltype(&envoy_dynamic_module_on_network_filter_destroy);
using OnNetworkFilterHttpCalloutDoneType =
    decltype(&envoy_dynamic_module_on_network_filter_http_callout_done);
using OnNetworkFilterScheduledType = decltype(&envoy_dynamic_module_on_network_filter_scheduled);
using OnNetworkFilterConfigScheduledType =
    decltype(&envoy_dynamic_module_on_network_filter_config_scheduled);
using OnNetworkFilterConfigTimerFiredType =
    decltype(&envoy_dynamic_module_on_network_filter_config_timer_fired);
using OnNetworkFilterAboveWriteBufferHighWatermarkType =
    decltype(&envoy_dynamic_module_on_network_filter_above_write_buffer_high_watermark);
using OnNetworkFilterBelowWriteBufferLowWatermarkType =
    decltype(&envoy_dynamic_module_on_network_filter_below_write_buffer_low_watermark);
using OnNetworkFilterWriteBufferDrainedType =
    decltype(&envoy_dynamic_module_on_network_filter_write_buffer_drained);
using OnNetworkFilterTimerFiredType = decltype(&envoy_dynamic_module_on_network_filter_timer_fired);

using OnNetworkFilterUpstreamReadyType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_ready);
using OnNetworkFilterUpstreamFailureType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_failure);
using OnNetworkFilterUpstreamDataType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_data);
using OnNetworkFilterUpstreamCloseType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_close);
using OnNetworkFilterUpstreamAboveWriteBufferHighWatermarkType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_above_write_buffer_high_watermark);
using OnNetworkFilterUpstreamBelowWriteBufferLowWatermarkType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_below_write_buffer_low_watermark);
using OnNetworkFilterDrainType = decltype(&envoy_dynamic_module_on_network_filter_drain);
using OnNetworkFilterUpstreamStateDestroyType =
    decltype(&envoy_dynamic_module_on_network_filter_upstream_state_destroy);

// The default custom stat namespace which prepends all user-defined metrics.
// Note that the prefix is removed from the final output of ``/stats`` endpoints.
// This can be overridden via the ``metrics_namespace`` field in ``DynamicModuleConfig``.
constexpr absl::string_view DefaultMetricsNamespace = "dynamicmodulescustom";

class DynamicModuleNetworkFilterConfig;
using DynamicModuleNetworkFilterConfigSharedPtr = std::shared_ptr<DynamicModuleNetworkFilterConfig>;
using OnNetworkFilterConfigRouteConfigurationType =
    decltype(&envoy_dynamic_module_on_network_filter_config_route_configuration);
using OnNetworkFilterConfigGenericSecretType =
    decltype(&envoy_dynamic_module_on_network_filter_config_generic_secret);
using OnNetworkFilterConfigGrpcStreamMessageType =
    decltype(&envoy_dynamic_module_on_network_filter_config_grpc_stream_message);
using OnNetworkFilterConfigGrpcStreamCloseType =
    decltype(&envoy_dynamic_module_on_network_filter_config_grpc_stream_close);
using OnNetworkFilterConfigThreadTimerFiredType =
    decltype(&envoy_dynamic_module_on_network_filter_config_thread_timer_fired);

/**
 * A route configuration that a module subscribed to over RDS. Like the HTTP connection manager's
 * RDS subscription, it holds the initialization of the listener until its first update or its
 * failure, and passes every update to the module on the main thread.
 */
class RouteConfigurationSubscription : public Config::SubscriptionCallbacks,
                                       Logger::Loggable<Logger::Id::dynamic_modules> {
public:
  RouteConfigurationSubscription(DynamicModuleNetworkFilterConfig& config,
                                 const std::string& route_config_name);

  /**
   * Subscribes and adds the subscription's init target to the listener's init manager.
   */
  absl::Status subscribe(const envoy::config::core::v3::ConfigSource& config_source,
                         const std::string& stat_prefix,
                         Config::SubscriptionFactory& subscription_factory, Stats::Scope& scope,
                         ProtobufMessage::ValidationVisitor& validation_visitor,
                         Init::Manager& init_manager);

  // Config::SubscriptionCallbacks
  absl::Status onConfigUpdate(const std::vector<Config::DecodedResourceRef>& resources,
                              const std::string& version_info) override;
  absl::Status onConfigUpdate(const std::vector<Config::DecodedResourceRef>& added_resources,
                              const Protobuf::RepeatedPtrField<std::string>& removed_resources,
                              const std::string& system_version_info) override;
  void onConfigUpdateFailed(Config::ConfigUpdateFailureReason reason,
                            const EnvoyException* e) override;

private:
  DynamicModuleNetworkFilterConfig& config_;
  const std::string route_config_name_;
  Init::TargetImpl init_target_;
  Stats::ScopeSharedPtr scope_;
  Config::SubscriptionPtr subscription_;
};

/**
 * A generic secret that a module subscribed to. It keeps the secret as the module gets it, which
 * is with its data sources read, and passes every update to the module on the main thread.
 */
class GenericSecretSubscription : Logger::Loggable<Logger::Id::dynamic_modules> {
public:
  GenericSecretSubscription(DynamicModuleNetworkFilterConfig& config, uint64_t id,
                            Secret::GenericSecretConfigProviderSharedPtr provider, Api::Api& api);

  /**
   * Reads the secret as it is now. It fails when a data source of the secret cannot be read, and
   * the subscription then keeps what it had.
   */
  absl::Status read();

  /**
   * Passes the secret to the module, if it is known.
   */
  void notify();

  /**
   * @return the serialized secret, which is empty until the secret is known.
   */
  const std::string& secret() const { return secret_; }

private:
  DynamicModuleNetworkFilterConfig& config_;
  const uint64_t id_;
  const Secret::GenericSecretConfigProviderSharedPtr provider_;
  Api::Api& api_;
  std::string secret_;
  bool known_ = false;
  Envoy::Common::CallbackHandlePtr update_handle_;
};

/**
 * The configuration as the gRPC streams and timers of its threads see it. The configuration clears
 * it at the start of its teardown: that waits for an event that a thread is delivering, and no
 * event is delivered after.
 */
class ConfigThreadGuard {
public:
  explicit ConfigThreadGuard(DynamicModuleNetworkFilterConfig& config) : config_(&config) {}

  /**
   * Stops the delivery of events, once the one being delivered, if any, is.
   */
  void clear() {
    absl::WriterMutexLock lock(mutex_);
    config_ = nullptr;
  }

  /**
   * Calls f with the configuration, unless it is cleared.
   */
  template <class F> void with(F&& f) {
    absl::ReaderMutexLock lock(mutex_);
    if (config_ != nullptr) {
      f(*config_);
    }
  }

private:
  absl::Mutex mutex_;
  DynamicModuleNetworkFilterConfig* config_ ABSL_GUARDED_BY(mutex_);
};
using ConfigThreadGuardSharedPtr = std::shared_ptr<ConfigThreadGuard>;

/**
 * The gRPC streams and timers of a configuration on one thread, which the thread-local slot of the
 * configuration holds. Their events go to the module on the thread: at once, or from the event
 * loop when the module is in a call into Envoy on the thread.
 */
class ConfigThreadState : public ThreadLocal::ThreadLocalObject {
public:
  ConfigThreadState(Event::Dispatcher& dispatcher, ConfigThreadGuardSharedPtr guard)
      : dispatcher_(dispatcher), guard_(std::move(guard)) {}
  ~ConfigThreadState() override;

  /**
   * A gRPC stream of the configuration. Its `live` flag is cleared once the module may no longer
   * see its events: when the module resets it, or when it failed to start.
   */
  class Stream : public Grpc::RawAsyncStreamCallbacks, public Event::DeferredDeletable {
  public:
    Stream(ConfigThreadState& parent, uint64_t id) : parent_(parent), id_(id) {}

    // Grpc::RawAsyncStreamCallbacks
    void onCreateInitialMetadata(Http::RequestHeaderMap&) override {}
    void onReceiveInitialMetadata(Http::ResponseHeaderMapPtr&&) override {}
    bool onReceiveMessageRaw(Buffer::InstancePtr&& response) override;
    void onReceiveTrailingMetadata(Http::ResponseTrailerMapPtr&&) override {}
    void onRemoteClose(Grpc::Status::GrpcStatus status, const std::string& message) override;

    ConfigThreadState& parent_;
    const uint64_t id_;
    const std::shared_ptr<bool> live_{std::make_shared<bool>(true)};
    Grpc::RawAsyncClientSharedPtr client_;
    Grpc::RawAsyncStream* stream_{};
  };

  /**
   * Counts a call of the module into Envoy on the thread while it lives.
   */
  class ModuleCall {
  public:
    explicit ModuleCall(ConfigThreadState& state) : state_(state) { state_.module_calls_++; }
    ~ModuleCall() { state_.module_calls_--; }

  private:
    ConfigThreadState& state_;
  };

  /**
   * Delivers an event of a stream, or of no stream when `live` is null, to the configuration.
   */
  void deliver(std::shared_ptr<bool> live,
               absl::AnyInvocable<void(DynamicModuleNetworkFilterConfig&)> event);

  /**
   * Takes a stream that is over out of the thread's streams, to be destroyed later: its client
   * may be in the call that ended it.
   */
  void remove(uint64_t id);

  Event::Dispatcher& dispatcher_;
  const ConfigThreadGuardSharedPtr guard_;
  absl::flat_hash_map<uint64_t, std::unique_ptr<Stream>> streams_;
  absl::flat_hash_map<uint64_t, Event::TimerPtr> timers_;
  uint32_t module_calls_{};
};

/**
 * A config to create network filters based on a dynamic module. This will be owned by multiple
 * filter instances. This resolves and holds the symbols used for the network filters.
 * Each filter instance and the factory callback holds a shared pointer to this config.
 *
 * Note: Symbol resolution and in-module config creation are done in the factory function
 * newDynamicModuleNetworkFilterConfig() to provide graceful error handling. The constructor
 * only initializes basic members.
 */
class DynamicModuleNetworkFilterConfig
    : public std::enable_shared_from_this<DynamicModuleNetworkFilterConfig> {
public:
  /**
   * Constructor for the config. Symbol resolution is done in newDynamicModuleNetworkFilterConfig().
   * @param filter_name the name of the filter.
   * @param filter_config the configuration for the module.
   * @param metrics_namespace the namespace prefix for metrics.
   * @param dynamic_module the dynamic module to use.
   * @param cluster_manager the cluster manager for async HTTP callouts.
   * @param stats_scope the stats scope for metrics.
   * @param main_thread_dispatcher the main thread dispatcher for scheduling events.
   * @param overload_manager the overload manager whose load shed points and action states the
   * module can check, if any.
   */
  DynamicModuleNetworkFilterConfig(
      const absl::string_view filter_name, const absl::string_view filter_config,
      const absl::string_view metrics_namespace, DynamicModulePtr dynamic_module,
      Envoy::Upstream::ClusterManager& cluster_manager, Stats::Scope& stats_scope,
      Event::Dispatcher& main_thread_dispatcher, OptRef<Server::OverloadManager> overload_manager);

  ~DynamicModuleNetworkFilterConfig();

  /**
   * This is called when an event is scheduled via DynamicModuleNetworkFilterConfigScheduler.
   */
  void onScheduled(uint64_t event_id);

  // The corresponding in-module configuration.
  envoy_dynamic_module_type_network_filter_config_module_ptr in_module_config_ = nullptr;

  // The function pointers for the module related to the network filter. All of them are resolved
  // during newDynamicModuleNetworkFilterConfig() and made sure they are not nullptr after that.

  OnNetworkConfigDestroyType on_network_filter_config_destroy_ = nullptr;
  OnNetworkFilterNewType on_network_filter_new_ = nullptr;
  OnNetworkFilterNewConnectionType on_network_filter_new_connection_ = nullptr;
  OnNetworkFilterReadType on_network_filter_read_ = nullptr;
  OnNetworkFilterWriteType on_network_filter_write_ = nullptr;
  OnNetworkFilterEventType on_network_filter_event_ = nullptr;
  OnNetworkFilterDestroyType on_network_filter_destroy_ = nullptr;
  OnNetworkFilterHttpCalloutDoneType on_network_filter_http_callout_done_ = nullptr;
  // Optional: modules that don't need scheduling don't need to implement this.
  OnNetworkFilterScheduledType on_network_filter_scheduled_ = nullptr;
  OnNetworkFilterConfigScheduledType on_network_filter_config_scheduled_ = nullptr;
  // Optional: only modules that create config timers need it.
  OnNetworkFilterConfigTimerFiredType on_network_filter_config_timer_fired_ = nullptr;
  // Optional: modules that don't need watermark notifications don't need to implement these.
  OnNetworkFilterAboveWriteBufferHighWatermarkType
      on_network_filter_above_write_buffer_high_watermark_ = nullptr;
  OnNetworkFilterBelowWriteBufferLowWatermarkType
      on_network_filter_below_write_buffer_low_watermark_ = nullptr;
  // Optional: only modules that enable write buffer drained events need it.
  OnNetworkFilterWriteBufferDrainedType on_network_filter_write_buffer_drained_ = nullptr;
  // Optional: only modules that create timers need it.
  OnNetworkFilterTimerFiredType on_network_filter_timer_fired_ = nullptr;

  // Optional: modules that don't subscribe to route configurations don't need to implement this.
  OnNetworkFilterConfigRouteConfigurationType on_network_filter_config_route_configuration_ =
      nullptr;
  // Optional: modules that don't subscribe to generic secrets don't need to implement this.
  OnNetworkFilterConfigGenericSecretType on_network_filter_config_generic_secret_ = nullptr;
  // Optional: modules that don't use gRPC streams or timers of the configuration don't need to
  // implement these.
  OnNetworkFilterConfigGrpcStreamMessageType on_network_filter_config_grpc_stream_message_ =
      nullptr;
  OnNetworkFilterConfigGrpcStreamCloseType on_network_filter_config_grpc_stream_close_ = nullptr;
  OnNetworkFilterConfigThreadTimerFiredType on_network_filter_config_thread_timer_fired_ = nullptr;
  // Optional: modules that don't use upstream connections don't need to implement these.
  OnNetworkFilterUpstreamReadyType on_network_filter_upstream_ready_ = nullptr;
  OnNetworkFilterUpstreamFailureType on_network_filter_upstream_failure_ = nullptr;
  OnNetworkFilterUpstreamDataType on_network_filter_upstream_data_ = nullptr;
  OnNetworkFilterUpstreamCloseType on_network_filter_upstream_close_ = nullptr;
  OnNetworkFilterUpstreamAboveWriteBufferHighWatermarkType
      on_network_filter_upstream_above_write_buffer_high_watermark_ = nullptr;
  OnNetworkFilterUpstreamBelowWriteBufferLowWatermarkType
      on_network_filter_upstream_below_write_buffer_low_watermark_ = nullptr;
  OnNetworkFilterDrainType on_network_filter_drain_ = nullptr;
  OnNetworkFilterUpstreamStateDestroyType on_network_filter_upstream_state_destroy_ = nullptr;

  Envoy::Upstream::ClusterManager& cluster_manager_;

  // The main thread dispatcher for scheduling config-level events.
  Event::Dispatcher& main_thread_dispatcher_;

  // Shared with the schedulers of this config. Initialized once the config is held by a shared
  // pointer, before the module can create a scheduler, and cleared at the start of the destructor.
  const DynamicModuleSchedulerTargetSharedPtr<DynamicModuleNetworkFilterConfig> scheduler_target_{
      std::make_shared<DynamicModuleSchedulerTarget<DynamicModuleNetworkFilterConfig>>()};

  // The overload manager whose load shed points and action states the module can check. It is
  // empty when the factory context of the filter bypasses the overload manager.
  const OptRef<Server::OverloadManager> overload_manager_;

  // The access logs that the filters flush against the connection's stream info. The factory sets
  // them before the configuration is shared with the workers.
  AccessLog::InstanceSharedPtrVector access_logs_;
  // When set, the filters also flush a ``TcpPeriodic`` access log at this interval.
  std::optional<std::chrono::milliseconds> access_log_flush_interval_;
  // Whether the filters flush a ``TcpConnectionStart`` access log on a new connection.
  bool flush_access_log_on_start_ = false;
  // Generates the stream ID that the filters give a connection. The factory always sets it.
  OptRef<Random::RandomGenerator> random_generator_;
  // With these, the filters charge the stats of clusters as the router does. The factory always
  // sets them.
  OptRef<Http::Context> http_context_;
  // With this, the filters charge the gRPC stats of clusters as the gRPC filters do. The factory
  // always sets it.
  OptRef<Grpc::Context> grpc_context_;
  OptRef<const LocalInfo::LocalInfo> local_info_;
  // With these, the filters decide when to drain and close their connections as the HTTP
  // connection manager does. The factory always sets them.
  OptRef<Server::Configuration::ServerFactoryContext> server_context_;
  OptRef<const Network::DrainDecision> drain_decision_;
  envoy::config::core::v3::TrafficDirection direction_ = envoy::config::core::v3::UNSPECIFIED;

  // The route configurations that the module asked for in its config_new, which the factory
  // subscribes to with the listener's init manager.
  struct RouteConfigurationRequest {
    envoy::config::core::v3::ConfigSource config_source;
    std::string route_config_name;
    std::string stat_prefix;
  };
  std::vector<RouteConfigurationRequest> route_configuration_requests_;

  // The tracing provider that the module asked for in its config_new. The factory gets its tracer
  // from the tracer manager that the HTTP connection managers share.
  std::optional<envoy::config::trace::v3::Tracing_Http> tracer_request_;
  // The tracer that the filters report their spans to, if the module asked for one, and the
  // manager that has it for the other filters and HTTP connection managers with the same provider.
  Tracing::TracerManagerSharedPtr tracer_manager_;
  Tracing::TracerSharedPtr tracer_;
  std::vector<std::unique_ptr<RouteConfigurationSubscription>> route_configuration_subscriptions_;

  // The init manager of the listener while the module creates its configuration, which waits for
  // the secrets that the module subscribes to then. The factory sets it.
  OptRef<Init::Manager> init_manager_;
  // The gRPC streams and timers of the configuration on each thread, which the module's events
  // reach through the guard. The factory allocates the slot when it has a server context.
  const ConfigThreadGuardSharedPtr thread_guard_{std::make_shared<ConfigThreadGuard>(*this)};
  ThreadLocal::TypedSlotPtr<ConfigThreadState> thread_slot_;
  std::atomic<uint64_t> next_thread_object_id_{1};

  /**
   * The calling thread's gRPC streams and timers of the configuration, if it has threads.
   */
  OptRef<ConfigThreadState> threadState();

  // The generic secrets that the module is subscribed to, by the IDs of the subscriptions.
  absl::flat_hash_map<uint64_t, std::unique_ptr<GenericSecretSubscription>>
      generic_secret_subscriptions_;
  uint64_t next_generic_secret_subscription_id_ = 1;

  /**
   * Subscribes to a generic secret: a static one, or one over SDS. With an init manager, the
   * manager waits for the first update of a secret that comes over SDS. Without one, Envoy starts
   * to fetch the secret at once.
   * @return the subscription, which the config owns, or why there is none.
   */
  absl::StatusOr<GenericSecretSubscription*> subscribeGenericSecret(
      uint64_t id,
      const envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig& secret_config,
      OptRef<Init::Manager> init_manager);

  // ----------------------------- Metrics Support -----------------------------
  // The shared registry holding all module-defined metrics.
  Extensions::DynamicModules::MetricRegistry& metrics() { return metrics_; }
  const Extensions::DynamicModules::MetricRegistry& metrics() const { return metrics_; }

  // The server's scope, for the stats Envoy names itself, such as a route's and a gRPC client's.
  const Stats::ScopeSharedPtr root_stats_scope_;
  // Owns the scope the registry references. Must precede metrics_ so it initializes first.
  const Stats::ScopeSharedPtr stats_scope_;
  // Shared metrics registry composed from stats_scope_.
  Extensions::DynamicModules::MetricRegistry metrics_;
  // We only allow the module to create stats during the in-module config_new, and not later from
  // worker threads, so that we don't have to wrap the metrics registry pool in a lock.
  bool stat_creation_frozen_ = false;

private:
  // Allow the factory function to access private members for initialization.
  friend absl::StatusOr<std::shared_ptr<DynamicModuleNetworkFilterConfig>>
  newDynamicModuleNetworkFilterConfig(
      const absl::string_view filter_name, const absl::string_view filter_config,
      const absl::string_view metrics_namespace, DynamicModulePtr dynamic_module,
      Envoy::Upstream::ClusterManager& cluster_manager, Stats::Scope& stats_scope,
      Event::Dispatcher& main_thread_dispatcher, OptRef<Server::OverloadManager> overload_manager,
      Server::Configuration::FactoryContext* factory_context);

  // The name of the filter passed in the constructor.
  const std::string filter_name_;

  // The configuration for the module.
  const std::string filter_config_;

  // The handle for the module.
  Extensions::DynamicModules::DynamicModulePtr dynamic_module_;
};

/**
 * This class is used to schedule a network filter config event hook from a different thread
 * than the one it was assigned to. This is created via
 * envoy_dynamic_module_callback_network_filter_config_scheduler_new and deleted via
 * envoy_dynamic_module_callback_network_filter_config_scheduler_delete.
 */
using DynamicModuleNetworkFilterConfigScheduler =
    DynamicModuleScheduler<DynamicModuleNetworkFilterConfig>;

/**
 * Wraps an Envoy timer created by a module through
 * envoy_dynamic_module_callback_network_filter_config_timer_new and deleted through
 * envoy_dynamic_module_callback_network_filter_config_timer_delete.
 *
 * The timer runs on the main thread. It only holds a weak reference to the config, so it never
 * extends the config's lifetime, and its fired callback does nothing once the config is gone.
 */
class DynamicModuleNetworkFilterConfigTimer {
public:
  DynamicModuleNetworkFilterConfigTimer(std::weak_ptr<DynamicModuleNetworkFilterConfig> config,
                                        Event::Dispatcher& main_thread_dispatcher)
      : config_(std::move(config)), main_thread_dispatcher_(main_thread_dispatcher) {}

  // Separated from construction so the timer callback can capture a stable pointer to this object.
  void setTimer(Event::TimerPtr timer) { timer_ = std::move(timer); }

  // The underlying Envoy timer. Empty when the timer was requested off the main thread.
  OptRef<Event::Timer> timer() { return makeOptRefFromPtr(timer_.get()); }

  bool configExpired() const { return config_.expired(); }
  Event::Dispatcher& mainThreadDispatcher() { return main_thread_dispatcher_; }

  // Set by a worker thread that deletes the timer, before it hands the deletion to the main thread.
  // From then on the timer neither fires nor arms, though it is destroyed only later.
  void markDeletedOffMainThread() { deleted_off_main_thread_.store(true); }
  // True once the timer stops firing and arming: its config is gone or a worker deleted it.
  bool inactive() const { return configExpired() || deleted_off_main_thread_.load(); }

  // Marks the timer as running the module's fired hook, so a delete the hook requests is deferred.
  void beginFiring() { firing_ = true; }
  // Ends the fired hook. Returns true if the module deleted the timer meanwhile, in which case the
  // caller must free it.
  bool endFiring() {
    firing_ = false;
    return delete_pending_;
  }
  // Called when the module deletes the timer. Returns true if the caller must free it now, or false
  // if the deletion is deferred until the fired hook returns, since the module may keep using the
  // timer reference it was given there. Main thread only.
  bool requestDelete() {
    if (firing_) {
      delete_pending_ = true;
      return false;
    }
    return true;
  }

private:
  std::weak_ptr<DynamicModuleNetworkFilterConfig> config_;
  Event::Dispatcher& main_thread_dispatcher_;
  Event::TimerPtr timer_;
  bool firing_ = false;
  bool delete_pending_ = false;
  std::atomic<bool> deleted_off_main_thread_{false};
};

/**
 * Creates a new DynamicModuleNetworkFilterConfig for given configuration.
 * @param filter_name the name of the filter.
 * @param filter_config the configuration for the module.
 * @param metrics_namespace the namespace prefix for metrics emitted by this module.
 * @param dynamic_module the dynamic module to use.
 * @param cluster_manager the cluster manager for async HTTP callouts.
 * @param stats_scope the stats scope for metrics.
 * @param main_thread_dispatcher the main thread dispatcher for scheduling events.
 * @param overload_manager the overload manager whose load shed points and action states the module
 * can check, if any.
 * @param factory_context the context of the factory that creates the config, if any. With it, the
 * module can subscribe to generic secrets, and the listener waits for those that it subscribes to
 * while its config is created.
 * @return a shared pointer to the new config object or an error if the module could not be loaded.
 */
absl::StatusOr<DynamicModuleNetworkFilterConfigSharedPtr> newDynamicModuleNetworkFilterConfig(
    const absl::string_view filter_name, const absl::string_view filter_config,
    const absl::string_view metrics_namespace,
    Extensions::DynamicModules::DynamicModulePtr dynamic_module,
    Envoy::Upstream::ClusterManager& cluster_manager, Stats::Scope& stats_scope,
    Event::Dispatcher& main_thread_dispatcher,
    OptRef<Server::OverloadManager> overload_manager = {},
    Server::Configuration::FactoryContext* factory_context = nullptr);

} // namespace NetworkFilters
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
