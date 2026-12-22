#include "source/extensions/filters/network/dynamic_modules/filter_config.h"

#include "envoy/common/exception.h"
#include "envoy/config/route/v3/route.pb.h"
#include "envoy/config/route/v3/route.pb.validate.h"
#include "envoy/secret/secret_manager.h"

#include "source/common/buffer/buffer_impl.h"
#include "source/common/config/datasource.h"
#include "source/common/config/opaque_resource_decoder_impl.h"
#include "source/common/grpc/common.h"
#include "source/extensions/dynamic_modules/abi/abi.h"

#include "absl/strings/str_cat.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace NetworkFilters {

DynamicModuleNetworkFilterConfig::DynamicModuleNetworkFilterConfig(
    const absl::string_view filter_name, const absl::string_view filter_config,
    const absl::string_view metrics_namespace, DynamicModulePtr dynamic_module,
    Envoy::Upstream::ClusterManager& cluster_manager, Stats::Scope& stats_scope,
    Event::Dispatcher& main_thread_dispatcher, OptRef<Server::OverloadManager> overload_manager)
    : cluster_manager_(cluster_manager), main_thread_dispatcher_(main_thread_dispatcher),
      overload_manager_(overload_manager), root_stats_scope_(stats_scope.createScope("")),
      stats_scope_(stats_scope.createScope(absl::StrCat(metrics_namespace, "."))),
      metrics_(*stats_scope_), filter_name_(filter_name), filter_config_(filter_config),
      dynamic_module_(std::move(dynamic_module)) {}

void DynamicModuleNetworkFilterConfig::onScheduled(uint64_t event_id) {
  if (on_network_filter_config_scheduled_ != nullptr) {
    on_network_filter_config_scheduled_(in_module_config_, event_id);
  }
}

DynamicModuleNetworkFilterConfig::~DynamicModuleNetworkFilterConfig() {
  // Stop the schedulers before the destroy hook, which may join a module thread that is committing
  // an event.
  scheduler_target_->clear();
  // Wait for an event of the threads' streams and timers that is being delivered, and deliver none
  // after. The threads destroy what is left of them with the slot.
  thread_guard_->clear();
  route_configuration_subscriptions_.clear();
  generic_secret_subscriptions_.clear();
  if (in_module_config_ != nullptr && on_network_filter_config_destroy_ != nullptr) {
    on_network_filter_config_destroy_(in_module_config_);
  }
}

absl::StatusOr<DynamicModuleNetworkFilterConfigSharedPtr> newDynamicModuleNetworkFilterConfig(
    const absl::string_view filter_name, const absl::string_view filter_config,
    const absl::string_view metrics_namespace, DynamicModulePtr dynamic_module,
    Envoy::Upstream::ClusterManager& cluster_manager, Stats::Scope& stats_scope,
    Event::Dispatcher& main_thread_dispatcher, OptRef<Server::OverloadManager> overload_manager,
    Server::Configuration::FactoryContext* factory_context) {

  // Resolve the symbols for the network filter using graceful error handling.
  auto on_config_new =
      dynamic_module
          ->getFunctionPointer<decltype(&envoy_dynamic_module_on_network_filter_config_new)>(
              "envoy_dynamic_module_on_network_filter_config_new");
  RETURN_IF_NOT_OK_REF(on_config_new.status());

  auto on_config_destroy = dynamic_module->getFunctionPointer<OnNetworkConfigDestroyType>(
      "envoy_dynamic_module_on_network_filter_config_destroy");
  RETURN_IF_NOT_OK_REF(on_config_destroy.status());

  auto on_filter_new = dynamic_module->getFunctionPointer<OnNetworkFilterNewType>(
      "envoy_dynamic_module_on_network_filter_new");
  RETURN_IF_NOT_OK_REF(on_filter_new.status());

  auto on_new_connection = dynamic_module->getFunctionPointer<OnNetworkFilterNewConnectionType>(
      "envoy_dynamic_module_on_network_filter_new_connection");
  RETURN_IF_NOT_OK_REF(on_new_connection.status());

  auto on_read = dynamic_module->getFunctionPointer<OnNetworkFilterReadType>(
      "envoy_dynamic_module_on_network_filter_read");
  RETURN_IF_NOT_OK_REF(on_read.status());

  auto on_write = dynamic_module->getFunctionPointer<OnNetworkFilterWriteType>(
      "envoy_dynamic_module_on_network_filter_write");
  RETURN_IF_NOT_OK_REF(on_write.status());

  auto on_event = dynamic_module->getFunctionPointer<OnNetworkFilterEventType>(
      "envoy_dynamic_module_on_network_filter_event");
  RETURN_IF_NOT_OK_REF(on_event.status());

  auto on_destroy = dynamic_module->getFunctionPointer<OnNetworkFilterDestroyType>(
      "envoy_dynamic_module_on_network_filter_destroy");
  RETURN_IF_NOT_OK_REF(on_destroy.status());

  // HTTP callout done is optional - module may not implement async calls.
  auto on_http_callout_done =
      dynamic_module->getFunctionPointer<OnNetworkFilterHttpCalloutDoneType>(
          "envoy_dynamic_module_on_network_filter_http_callout_done");

  // Optional: modules that don't need scheduling don't need to implement these.
  auto on_filter_scheduled = dynamic_module->getFunctionPointer<OnNetworkFilterScheduledType>(
      "envoy_dynamic_module_on_network_filter_scheduled");
  auto on_config_scheduled = dynamic_module->getFunctionPointer<OnNetworkFilterConfigScheduledType>(
      "envoy_dynamic_module_on_network_filter_config_scheduled");

  // Optional: modules that don't need watermark notifications don't need to implement these.
  auto on_above_write_buffer_high_watermark =
      dynamic_module->getFunctionPointer<OnNetworkFilterAboveWriteBufferHighWatermarkType>(
          "envoy_dynamic_module_on_network_filter_above_write_buffer_high_watermark");
  auto on_below_write_buffer_low_watermark =
      dynamic_module->getFunctionPointer<OnNetworkFilterBelowWriteBufferLowWatermarkType>(
          "envoy_dynamic_module_on_network_filter_below_write_buffer_low_watermark");
  // Optional: only modules that enable write buffer drained events need it.
  auto on_write_buffer_drained =
      dynamic_module->getFunctionPointer<OnNetworkFilterWriteBufferDrainedType>(
          "envoy_dynamic_module_on_network_filter_write_buffer_drained");
  // Optional: only modules that create timers need it.
  auto on_timer_fired = dynamic_module->getFunctionPointer<OnNetworkFilterTimerFiredType>(
      "envoy_dynamic_module_on_network_filter_timer_fired");
  // Optional: only modules that create config timers need it.
  auto on_config_timer_fired =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigTimerFiredType>(
          "envoy_dynamic_module_on_network_filter_config_timer_fired");

  // Optional: modules that don't use upstream connections don't need to implement these.
  auto on_config_route_configuration =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigRouteConfigurationType>(
          "envoy_dynamic_module_on_network_filter_config_route_configuration");

  // Optional: modules that don't subscribe to generic secrets don't need to implement this.
  auto on_config_generic_secret =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigGenericSecretType>(
          "envoy_dynamic_module_on_network_filter_config_generic_secret");

  // Optional: modules that don't use upstream connections don't need to implement these.
  auto on_upstream_ready = dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamReadyType>(
      "envoy_dynamic_module_on_network_filter_upstream_ready");
  auto on_upstream_failure = dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamFailureType>(
      "envoy_dynamic_module_on_network_filter_upstream_failure");
  auto on_upstream_data = dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamDataType>(
      "envoy_dynamic_module_on_network_filter_upstream_data");
  auto on_upstream_close = dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamCloseType>(
      "envoy_dynamic_module_on_network_filter_upstream_close");
  auto on_upstream_above_write_buffer_high_watermark =
      dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamAboveWriteBufferHighWatermarkType>(
          "envoy_dynamic_module_on_network_filter_upstream_above_write_buffer_high_watermark");
  auto on_upstream_below_write_buffer_low_watermark =
      dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamBelowWriteBufferLowWatermarkType>(
          "envoy_dynamic_module_on_network_filter_upstream_below_write_buffer_low_watermark");
  auto on_drain = dynamic_module->getFunctionPointer<OnNetworkFilterDrainType>(
      "envoy_dynamic_module_on_network_filter_drain");
  auto on_upstream_state_destroy =
      dynamic_module->getFunctionPointer<OnNetworkFilterUpstreamStateDestroyType>(
          "envoy_dynamic_module_on_network_filter_upstream_state_destroy");
  // Optional: modules that don't use gRPC streams or timers of the configuration don't need to
  // implement these.
  auto on_config_grpc_stream_message =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigGrpcStreamMessageType>(
          "envoy_dynamic_module_on_network_filter_config_grpc_stream_message");
  auto on_config_grpc_stream_close =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigGrpcStreamCloseType>(
          "envoy_dynamic_module_on_network_filter_config_grpc_stream_close");
  auto on_config_thread_timer_fired =
      dynamic_module->getFunctionPointer<OnNetworkFilterConfigThreadTimerFiredType>(
          "envoy_dynamic_module_on_network_filter_config_thread_timer_fired");

  auto config = std::make_shared<DynamicModuleNetworkFilterConfig>(
      filter_name, filter_config, metrics_namespace, std::move(dynamic_module), cluster_manager,
      stats_scope, main_thread_dispatcher, overload_manager);
  config->scheduler_target_->initialize(main_thread_dispatcher, config);

  // Store the resolved function pointers.
  config->on_network_filter_config_destroy_ = on_config_destroy.value();
  config->on_network_filter_new_ = on_filter_new.value();
  config->on_network_filter_new_connection_ = on_new_connection.value();
  config->on_network_filter_read_ = on_read.value();
  config->on_network_filter_write_ = on_write.value();
  config->on_network_filter_event_ = on_event.value();
  config->on_network_filter_destroy_ = on_destroy.value();
  config->on_network_filter_http_callout_done_ =
      on_http_callout_done.ok() ? on_http_callout_done.value() : nullptr;
  config->on_network_filter_scheduled_ =
      on_filter_scheduled.ok() ? on_filter_scheduled.value() : nullptr;
  config->on_network_filter_config_scheduled_ =
      on_config_scheduled.ok() ? on_config_scheduled.value() : nullptr;
  config->on_network_filter_config_timer_fired_ =
      on_config_timer_fired.ok() ? on_config_timer_fired.value() : nullptr;
  config->on_network_filter_above_write_buffer_high_watermark_ =
      on_above_write_buffer_high_watermark.ok() ? on_above_write_buffer_high_watermark.value()
                                                : nullptr;
  config->on_network_filter_below_write_buffer_low_watermark_ =
      on_below_write_buffer_low_watermark.ok() ? on_below_write_buffer_low_watermark.value()
                                               : nullptr;
  config->on_network_filter_write_buffer_drained_ =
      on_write_buffer_drained.ok() ? on_write_buffer_drained.value() : nullptr;
  config->on_network_filter_timer_fired_ = on_timer_fired.ok() ? on_timer_fired.value() : nullptr;

  config->on_network_filter_config_route_configuration_ =
      on_config_route_configuration.ok() ? on_config_route_configuration.value() : nullptr;
  config->on_network_filter_config_generic_secret_ =
      on_config_generic_secret.ok() ? on_config_generic_secret.value() : nullptr;
  config->on_network_filter_upstream_ready_ =
      on_upstream_ready.ok() ? on_upstream_ready.value() : nullptr;
  config->on_network_filter_upstream_failure_ =
      on_upstream_failure.ok() ? on_upstream_failure.value() : nullptr;
  config->on_network_filter_upstream_data_ =
      on_upstream_data.ok() ? on_upstream_data.value() : nullptr;
  config->on_network_filter_upstream_close_ =
      on_upstream_close.ok() ? on_upstream_close.value() : nullptr;
  config->on_network_filter_upstream_above_write_buffer_high_watermark_ =
      on_upstream_above_write_buffer_high_watermark.ok()
          ? on_upstream_above_write_buffer_high_watermark.value()
          : nullptr;
  config->on_network_filter_upstream_below_write_buffer_low_watermark_ =
      on_upstream_below_write_buffer_low_watermark.ok()
          ? on_upstream_below_write_buffer_low_watermark.value()
          : nullptr;
  config->on_network_filter_drain_ = on_drain.ok() ? on_drain.value() : nullptr;
  config->on_network_filter_upstream_state_destroy_ =
      on_upstream_state_destroy.ok() ? on_upstream_state_destroy.value() : nullptr;
  config->on_network_filter_config_grpc_stream_message_ =
      on_config_grpc_stream_message.ok() ? on_config_grpc_stream_message.value() : nullptr;
  config->on_network_filter_config_grpc_stream_close_ =
      on_config_grpc_stream_close.ok() ? on_config_grpc_stream_close.value() : nullptr;
  config->on_network_filter_config_thread_timer_fired_ =
      on_config_thread_timer_fired.ok() ? on_config_thread_timer_fired.value() : nullptr;

  // Create the in-module configuration.
  envoy_dynamic_module_type_envoy_buffer name_buffer = {const_cast<char*>(filter_name.data()),
                                                        filter_name.size()};
  envoy_dynamic_module_type_envoy_buffer config_buffer = {const_cast<char*>(filter_config.data()),
                                                          filter_config.size()};
  // What the module subscribes to while its config is created, the listener waits for.
  if (factory_context != nullptr) {
    config->server_context_ = factory_context->serverFactoryContext();
    config->init_manager_ = factory_context->initManager();
    // The gRPC streams and timers of the configuration on each thread.
    config->thread_slot_ = ThreadLocal::TypedSlot<ConfigThreadState>::makeUnique(
        factory_context->serverFactoryContext().threadLocal());
    config->thread_slot_->set([guard = config->thread_guard_](Event::Dispatcher& dispatcher) {
      return std::make_shared<ConfigThreadState>(dispatcher, guard);
    });
  }
  config->in_module_config_ =
      (*on_config_new.value())(static_cast<void*>(config.get()), name_buffer, config_buffer);
  config->init_manager_.reset();

  if (config->in_module_config_ == nullptr) {
    return absl::InvalidArgumentError("Failed to initialize dynamic module network filter config");
  }
  config->stat_creation_frozen_ = true;
  return config;
}

OptRef<ConfigThreadState> DynamicModuleNetworkFilterConfig::threadState() {
  if (thread_slot_ == nullptr || !thread_slot_->currentThreadRegistered()) {
    return {};
  }
  return thread_slot_->get();
}

ConfigThreadState::~ConfigThreadState() {
  // What is left ends with the configuration, without an event.
  for (auto& [id, stream] : streams_) {
    *stream->live_ = false;
    if (stream->stream_ != nullptr) {
      stream->stream_->resetStream();
      stream->stream_ = nullptr;
    }
  }
  streams_.clear();
  timers_.clear();
}

void ConfigThreadState::deliver(std::shared_ptr<bool> live,
                                absl::AnyInvocable<void(DynamicModuleNetworkFilterConfig&)> event) {
  auto run = [guard = guard_, live = std::move(live), event = std::move(event)]() mutable {
    if (live != nullptr && !*live) {
      return;
    }
    guard->with([&event](DynamicModuleNetworkFilterConfig& config) { event(config); });
  };
  // An event never comes during a call of the module into Envoy, which it could not expect.
  if (module_calls_ > 0) {
    dispatcher_.post(std::move(run));
    return;
  }
  run();
}

void ConfigThreadState::remove(uint64_t id) {
  auto it = streams_.find(id);
  if (it == streams_.end()) {
    return;
  }
  dispatcher_.deferredDelete(std::move(it->second));
  streams_.erase(it);
}

bool ConfigThreadState::Stream::onReceiveMessageRaw(Buffer::InstancePtr&& response) {
  std::string message = response->toString();
  parent_.deliver(
      live_, [id = id_, message = std::move(message)](DynamicModuleNetworkFilterConfig& config) {
        config.on_network_filter_config_grpc_stream_message_(config.in_module_config_, id,
                                                             {message.data(), message.size()});
      });
  return true;
}

void ConfigThreadState::Stream::onRemoteClose(Grpc::Status::GrpcStatus status,
                                              const std::string& message) {
  stream_ = nullptr;
  ConfigThreadState& parent = parent_;
  std::shared_ptr<bool> live = live_;
  const uint64_t id = id_;
  parent.remove(id);
  parent.deliver(std::move(live), [id, status, message](DynamicModuleNetworkFilterConfig& config) {
    config.on_network_filter_config_grpc_stream_close_(config.in_module_config_, id,
                                                       static_cast<uint64_t>(status),
                                                       {message.data(), message.size()});
  });
}

RouteConfigurationSubscription::RouteConfigurationSubscription(
    DynamicModuleNetworkFilterConfig& config, const std::string& route_config_name)
    : config_(config), route_config_name_(route_config_name),
      init_target_(absl::StrCat("dynamic module RDS ", route_config_name),
                   [this]() { subscription_->start({route_config_name_}); }) {}

absl::Status RouteConfigurationSubscription::subscribe(
    const envoy::config::core::v3::ConfigSource& config_source, const std::string& stat_prefix,
    Config::SubscriptionFactory& subscription_factory, Stats::Scope& scope,
    ProtobufMessage::ValidationVisitor& validation_visitor, Init::Manager& init_manager) {
  scope_ = scope.createScope(absl::StrCat(stat_prefix, "rds.", route_config_name_, "."));
  auto resource_decoder = std::make_shared<
      Config::OpaqueResourceDecoderImpl<envoy::config::route::v3::RouteConfiguration>>(
      validation_visitor, "name");
  auto subscription = subscription_factory.subscriptionFromConfigSource(
      config_source,
      Grpc::Common::typeUrl(envoy::config::route::v3::RouteConfiguration().GetTypeName()), *scope_,
      *this, resource_decoder, {});
  RETURN_IF_NOT_OK_REF(subscription.status());
  subscription_ = std::move(*subscription);
  init_manager.add(init_target_);
  return absl::OkStatus();
}

absl::Status RouteConfigurationSubscription::onConfigUpdate(
    const std::vector<Config::DecodedResourceRef>& resources, const std::string& version_info) {
  // An empty update leaves the module with the route configuration it has, as the HTTP connection
  // manager's RDS does.
  if (resources.empty()) {
    init_target_.ready();
    return absl::OkStatus();
  }
  if (resources.size() != 1) {
    return absl::InvalidArgumentError(
        fmt::format("Unexpected RDS resource length: {}", resources.size()));
  }
  const Protobuf::Message& resource = resources[0].get().resource();
  if (resources[0].get().name() != route_config_name_) {
    return absl::InvalidArgumentError(fmt::format("Unexpected RDS configuration (expecting {}): {}",
                                                  route_config_name_, resources[0].get().name()));
  }
  std::string route_configuration;
  std::ignore = resource.SerializeToString(&route_configuration);
  const bool accepted = config_.on_network_filter_config_route_configuration_(
      config_.in_module_config_, {route_config_name_.data(), route_config_name_.size()},
      {route_configuration.data(), route_configuration.size()},
      {version_info.data(), version_info.size()});
  init_target_.ready();
  if (!accepted) {
    return absl::InvalidArgumentError(
        fmt::format("The module rejected the route configuration {}", route_config_name_));
  }
  return absl::OkStatus();
}

absl::Status RouteConfigurationSubscription::onConfigUpdate(
    const std::vector<Config::DecodedResourceRef>& added_resources,
    const Protobuf::RepeatedPtrField<std::string>&, const std::string&) {
  // A removed route configuration leaves the module with the one it has, as the HTTP connection
  // manager's RDS does.
  if (added_resources.empty()) {
    return absl::OkStatus();
  }
  return onConfigUpdate(added_resources, added_resources[0].get().version());
}

void RouteConfigurationSubscription::onConfigUpdateFailed(Config::ConfigUpdateFailureReason reason,
                                                          const EnvoyException*) {
  ASSERT(Config::ConfigUpdateFailureReason::ConnectionFailure != reason);
  // The listener stops waiting for the route configuration, as it does for the HTTP connection
  // manager's RDS.
  init_target_.ready();
}

GenericSecretSubscription::GenericSecretSubscription(
    DynamicModuleNetworkFilterConfig& config, uint64_t id,
    Secret::GenericSecretConfigProviderSharedPtr provider, Api::Api& api)
    : config_(config), id_(id), provider_(std::move(provider)), api_(api),
      update_handle_(provider_->addUpdateCallback([this]() {
        // An update whose data sources cannot be read is rejected, as it is by the HTTP filters
        // that read generic secrets.
        RETURN_IF_NOT_OK(read());
        notify();
        return absl::OkStatus();
      })) {}

absl::Status GenericSecretSubscription::read() {
  const auto* secret = provider_->secret();
  if (secret == nullptr) {
    return absl::OkStatus();
  }
  envoy::extensions::transport_sockets::tls::v3::GenericSecret read;
  if (secret->has_secret()) {
    auto value = Config::DataSource::read(secret->secret(), true, api_);
    RETURN_IF_NOT_OK_REF(value.status());
    read.mutable_secret()->set_inline_bytes(std::move(value.value()));
  }
  for (const auto& [name, source] : secret->secrets()) {
    auto value = Config::DataSource::read(source, true, api_);
    RETURN_IF_NOT_OK_REF(value.status());
    (*read.mutable_secrets())[name].set_inline_bytes(std::move(value.value()));
  }
  secret_.clear();
  std::ignore = read.SerializeToString(&secret_);
  known_ = true;
  return absl::OkStatus();
}

void GenericSecretSubscription::notify() {
  if (!known_ || config_.in_module_config_ == nullptr ||
      config_.on_network_filter_config_generic_secret_ == nullptr) {
    return;
  }
  config_.on_network_filter_config_generic_secret_(config_.in_module_config_, id_,
                                                   {secret_.data(), secret_.size()});
}

absl::StatusOr<GenericSecretSubscription*> DynamicModuleNetworkFilterConfig::subscribeGenericSecret(
    uint64_t id,
    const envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig& secret_config,
    OptRef<Init::Manager> init_manager) {
  if (!server_context_.has_value()) {
    return absl::FailedPreconditionError("There is no secret manager to subscribe with");
  }
  Secret::SecretManager& secret_manager = server_context_->secretManager();
  Secret::GenericSecretConfigProviderSharedPtr provider;
  if (secret_config.has_sds_config()) {
    // A config source that Envoy cannot subscribe with throws.
    TRY_ASSERT_MAIN_THREAD {
      provider = secret_manager.findOrCreateGenericSecretProvider(
          secret_config.sds_config(), secret_config.name(), server_context_.ref(), init_manager,
          true);
    }
    END_TRY
    CATCH(const EnvoyException& e, { return absl::InvalidArgumentError(e.what()); });
  } else {
    provider = secret_manager.findStaticGenericSecretProvider(secret_config.name());
  }
  if (provider == nullptr) {
    return absl::InvalidArgumentError("no such static secret");
  }
  auto subscription = std::make_unique<GenericSecretSubscription>(*this, id, std::move(provider),
                                                                  server_context_->api());
  RETURN_IF_NOT_OK(subscription->read());
  GenericSecretSubscription* raw = subscription.get();
  generic_secret_subscriptions_[id] = std::move(subscription);
  return raw;
}

} // namespace NetworkFilters
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
