#include "source/extensions/filters/network/dynamic_modules/filter.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "envoy/config/route/v3/route_components.pb.h"
#include "envoy/upstream/thread_local_cluster.h"

#include "source/common/config/utility.h"
#include "source/common/config/well_known_names.h"
#include "source/common/network/drain_close_util.h"
#include "source/common/network/transport_socket_options_impl.h"
#include "source/common/network/upstream_socket_options_filter_state.h"
#include "source/common/protobuf/message_validator_impl.h"
#include "source/common/router/metadatamatchcriteria_impl.h"
#include "source/common/runtime/runtime_features.h"
#include "source/common/stream_info/stream_id_provider_impl.h"
#include "source/common/upstream/load_balancer_context_base.h"

#include "absl/container/inlined_vector.h"
#include "absl/strings/str_split.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace NetworkFilters {

namespace {

Network::FilterStatus
toEnvoyFilterStatus(envoy_dynamic_module_type_on_network_filter_data_status status) {
  switch (status) {
  case envoy_dynamic_module_type_on_network_filter_data_status_Continue:
    return Network::FilterStatus::Continue;
  case envoy_dynamic_module_type_on_network_filter_data_status_StopIteration:
    return Network::FilterStatus::StopIteration;
  }
  return Network::FilterStatus::Continue;
}

envoy_dynamic_module_type_network_connection_event
toAbiConnectionEvent(Network::ConnectionEvent event) {
  switch (event) {
  case Network::ConnectionEvent::RemoteClose:
    return envoy_dynamic_module_type_network_connection_event_RemoteClose;
  case Network::ConnectionEvent::LocalClose:
    return envoy_dynamic_module_type_network_connection_event_LocalClose;
  case Network::ConnectionEvent::Connected:
    return envoy_dynamic_module_type_network_connection_event_Connected;
  case Network::ConnectionEvent::ConnectedZeroRtt:
    return envoy_dynamic_module_type_network_connection_event_ConnectedZeroRtt;
  }
  return envoy_dynamic_module_type_network_connection_event_LocalClose;
}

envoy_dynamic_module_type_network_filter_upstream_failure_reason
toAbiFailureReason(ConnectionPool::PoolFailureReason reason) {
  switch (reason) {
  case ConnectionPool::PoolFailureReason::Overflow:
    return envoy_dynamic_module_type_network_filter_upstream_failure_reason_Overflow;
  case ConnectionPool::PoolFailureReason::LocalConnectionFailure:
    return envoy_dynamic_module_type_network_filter_upstream_failure_reason_LocalConnectionFailure;
  case ConnectionPool::PoolFailureReason::RemoteConnectionFailure:
    return envoy_dynamic_module_type_network_filter_upstream_failure_reason_RemoteConnectionFailure;
  case ConnectionPool::PoolFailureReason::Timeout:
    return envoy_dynamic_module_type_network_filter_upstream_failure_reason_Timeout;
  case ConnectionPool::PoolFailureReason::PendingTimeout:
    return envoy_dynamic_module_type_network_filter_upstream_failure_reason_PendingTimeout;
  }
  return envoy_dynamic_module_type_network_filter_upstream_failure_reason_LocalConnectionFailure;
}

} // namespace

DynamicModuleNetworkFilter::DynamicModuleNetworkFilter(
    DynamicModuleNetworkFilterConfigSharedPtr config)
    : config_(config) {}

DynamicModuleNetworkFilter::~DynamicModuleNetworkFilter() { destroy(); }

void DynamicModuleNetworkFilter::initializeInModuleFilter() {
  in_module_filter_ = config_->on_network_filter_new_(config_->in_module_config_, thisAsVoidPtr());
}

void DynamicModuleNetworkFilter::destroy() {
  // Stop the schedulers before the destroy hook, which may join a module thread that is committing
  // an event. Setting destroyed_ first keeps a scheduler created by the hook inactive.
  destroyed_ = true;
  if (scheduler_target_ != nullptr) {
    scheduler_target_->clear();
  }
  // Cancel all pending HTTP callouts before destroying the filter.
  for (auto& callout : http_callouts_) {
    if (callout.second->request_ != nullptr) {
      callout.second->request_->cancel();
    }
  }
  http_callouts_.clear();
  // Close the upstream connections before the destroy hook, so the module hears nothing more.
  while (!upstream_connections_.empty()) {
    const uint64_t id = upstream_connections_.begin()->first;
    upstream_connections_.begin()->second->closeQuietly();
    removeUpstreamConnection(id);
  }

  if (in_module_filter_ != nullptr) {
    config_->on_network_filter_destroy_(in_module_filter_);
    in_module_filter_ = nullptr;
  }
  // The module may delete a timer after this point, so no timer may reach the filter any more.
  for (auto* timer : timers_) {
    timer->detach();
  }
  timers_.clear();
  // Clear the cached dispatcher so any concurrent foreign-thread `commit()` short-circuits.
  cached_dispatcher_.store(nullptr, std::memory_order_release);
}

const DynamicModuleSchedulerTargetSharedPtr<DynamicModuleNetworkFilter>&
DynamicModuleNetworkFilter::ensureSchedulerTarget() {
  if (scheduler_target_ == nullptr) {
    scheduler_target_ =
        std::make_shared<DynamicModuleSchedulerTarget<DynamicModuleNetworkFilter>>();
    // Otherwise initializeReadFilterCallbacks() initializes it, or it stays inactive after the
    // teardown.
    if (read_callbacks_ != nullptr && !destroyed_) {
      scheduler_target_->initialize(read_callbacks_->connection().dispatcher(), weak_from_this());
    }
  }
  return scheduler_target_;
}

void DynamicModuleNetworkFilter::initializeReadFilterCallbacks(
    Network::ReadFilterCallbacks& callbacks) {
  read_callbacks_ = &callbacks;
  cached_dispatcher_.store(&callbacks.connection().dispatcher(), std::memory_order_release);
  if (scheduler_target_ != nullptr && !destroyed_) {
    scheduler_target_->initialize(callbacks.connection().dispatcher(), weak_from_this());
  }

  worker_index_ = callbacks.connection().dispatcher().workerId().value_or(0);

  // Delay the in-module filter initialization until read callbacks are set
  // to allow accessing worker index during filter creation.
  initializeInModuleFilter();

  // Register for connection events.
  read_callbacks_->connection().addConnectionCallbacks(*this);
}

void DynamicModuleNetworkFilter::initializeWriteFilterCallbacks(
    Network::WriteFilterCallbacks& callbacks) {
  write_callbacks_ = &callbacks;
}

Network::FilterStatus DynamicModuleNetworkFilter::onNewConnection() {
  // A connection closed before this call raises no later close event to stop the flush timer.
  if (!config_->access_logs_.empty() && connection().state() == Network::Connection::State::Open) {
    startAccessLogs();
    // An access logger can close the connection while it writes the start record.
    if (connection().state() != Network::Connection::State::Open) {
      return Network::FilterStatus::StopIteration;
    }
  }
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr) {
    if (read_callbacks_ != nullptr) {
      read_callbacks_->connection().close(Network::ConnectionCloseType::NoFlush);
    }
    return Network::FilterStatus::StopIteration;
  }
  new_connection_passed_to_module_ = true;
  auto status = config_->on_network_filter_new_connection_(thisAsVoidPtr(), in_module_filter_);
  return toEnvoyFilterStatus(status);
}

Network::FilterStatus DynamicModuleNetworkFilter::onData(Buffer::Instance& data, bool end_stream) {
  read_end_stream_seen_ |= end_stream;
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr) {
    return Network::FilterStatus::Continue;
  }
  // Expose the read buffer only while the hook runs. The argument may be a transient injected
  // buffer, so it is cleared on return. Deferred access outside on_read resolves the connection
  // read buffer in currentReadBuffer().
  current_read_buffer_ = &data;
  auto status = config_->on_network_filter_read_(thisAsVoidPtr(), in_module_filter_, data.length(),
                                                 end_stream);
  current_read_buffer_ = nullptr;
  return toEnvoyFilterStatus(status);
}

Network::FilterStatus DynamicModuleNetworkFilter::onWrite(Buffer::Instance& data, bool end_stream) {
  write_end_stream_seen_ |= end_stream;
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr) {
    return Network::FilterStatus::Continue;
  }
  // The write buffer is only valid for the duration of this call. The connection reuses or moves it
  // after on_write returns, so the pointer is restored when the call returns rather than cached for
  // asynchronous access.
  Buffer::Instance* previous_write_buffer = current_write_buffer_;
  current_write_buffer_ = &data;
  auto status = config_->on_network_filter_write_(thisAsVoidPtr(), in_module_filter_, data.length(),
                                                  end_stream);
  current_write_buffer_ = previous_write_buffer;
  return toEnvoyFilterStatus(status);
}

void DynamicModuleNetworkFilter::onEvent(Network::ConnectionEvent event) {
  if (!config_->access_logs_.empty() && (event == Network::ConnectionEvent::RemoteClose ||
                                         event == Network::ConnectionEvent::LocalClose)) {
    connection().streamInfo().downstreamTiming().onDownstreamConnectionEnd(
        connection().dispatcher().timeSource());
    // The filter can outlive the connection, so the timer is destroyed here on the worker.
    access_log_flush_timer_.reset();
  }
  if (event == Network::ConnectionEvent::RemoteClose ||
      event == Network::ConnectionEvent::LocalClose) {
    // Nothing more can be written once the connection has closed, and the filter can outlive it,
    // so a pending delivery is cancelled here on the worker. The module can close the connection
    // from inside that delivery, so this can destroy the callback that is running. That is safe
    // because deliverWriteBufferDrained() touches nothing of the callback after the module returns.
    write_buffer_drained_callback_.reset();
  }
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr) {
    return;
  }
  config_->on_network_filter_event_(thisAsVoidPtr(), in_module_filter_,
                                    toAbiConnectionEvent(event));
}

void DynamicModuleNetworkFilter::log(const Formatter::Context& log_context,
                                     const StreamInfo::StreamInfo& stream_info) {
  for (const AccessLog::InstanceSharedPtr& access_log : config_->access_logs_) {
    access_log->log(log_context, stream_info);
  }
}

void DynamicModuleNetworkFilter::flushAccessLog(AccessLog::AccessLogType access_log_type) {
  if (config_->access_logs_.empty()) {
    return;
  }
  const StreamInfo::StreamInfo& stream_info = connection().streamInfo();
  const Formatter::Context log_context{nullptr, nullptr, nullptr, {}, access_log_type};
  log(log_context, stream_info);
  if (access_log_type != AccessLog::AccessLogType::TcpPeriodic) {
    return;
  }
  const SystemTime now = connection().dispatcher().timeSource().systemTime();
  if (const StreamInfo::BytesMeterSharedPtr& meter = stream_info.getDownstreamBytesMeter();
      meter != nullptr) {
    meter->takeDownstreamPeriodicLoggingSnapshot(now);
  }
  if (const StreamInfo::BytesMeterSharedPtr& meter = stream_info.getUpstreamBytesMeter();
      meter != nullptr) {
    meter->takeDownstreamPeriodicLoggingSnapshot(now);
  }
}

void DynamicModuleNetworkFilter::startAccessLogs() {
  StreamInfo::StreamInfo& stream_info = connection().streamInfo();
  if (!stream_info.getStreamIdProvider().has_value()) {
    stream_info.setStreamIdProvider(
        std::make_shared<StreamInfo::StreamIdProviderImpl>(config_->random_generator_->uuid()));
  }
  if (config_->access_log_flush_interval_.has_value()) {
    access_log_flush_timer_ =
        connection().dispatcher().createTimer([this]() -> void { onAccessLogFlushInterval(); });
    access_log_flush_timer_->enableTimer(*config_->access_log_flush_interval_);
  }
  if (config_->flush_access_log_on_start_) {
    flushAccessLog(AccessLog::AccessLogType::TcpConnectionStart);
  }
}

void DynamicModuleNetworkFilter::onAccessLogFlushInterval() {
  flushAccessLog(AccessLog::AccessLogType::TcpPeriodic);
  // An access logger can close the connection, which destroys the timer.
  if (access_log_flush_timer_ != nullptr) {
    access_log_flush_timer_->enableTimer(*config_->access_log_flush_interval_);
  }
}

void DynamicModuleNetworkFilter::onScheduled(uint64_t event_id) {
  HookScope hook_scope(*this);
  if (in_module_filter_ != nullptr && config_->on_network_filter_scheduled_ != nullptr) {
    config_->on_network_filter_scheduled_(thisAsVoidPtr(), in_module_filter_, event_id);
  }
}

void DynamicModuleNetworkFilter::onAboveWriteBufferHighWatermark() {
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr ||
      config_->on_network_filter_above_write_buffer_high_watermark_ == nullptr) {
    return;
  }
  config_->on_network_filter_above_write_buffer_high_watermark_(thisAsVoidPtr(), in_module_filter_);
}

void DynamicModuleNetworkFilter::onBelowWriteBufferLowWatermark() {
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr ||
      config_->on_network_filter_below_write_buffer_low_watermark_ == nullptr) {
    return;
  }
  config_->on_network_filter_below_write_buffer_low_watermark_(thisAsVoidPtr(), in_module_filter_);
}

bool DynamicModuleNetworkFilter::enableWriteBufferDrainedEvents() {
  if (read_callbacks_ == nullptr) {
    return false;
  }
  // A connection that reports its write buffer is one whose writes go through it, so it also
  // raises bytes-sent callbacks. QUIC reports none, and its addBytesSentCallback is unsupported.
  if (!connection().writeBufferLength().has_value()) {
    return false;
  }
  if (write_buffer_drained_events_enabled_) {
    return true;
  }
  write_buffer_drained_events_enabled_ = true;
  // The filter owns the callback and resets it on close, so it never runs after the filter is gone.
  write_buffer_drained_callback_ = connection().dispatcher().createSchedulableCallback(
      [this]() { deliverWriteBufferDrained(); });
  // The connection keeps its bytes-sent callbacks for its whole life, so the callback holds the
  // filter weakly and unregisters itself once the filter is gone.
  connection().addBytesSentCallback([weak_filter = weak_from_this()](uint64_t) {
    auto filter = weak_filter.lock();
    if (filter == nullptr || filter->isDestroyed()) {
      return false;
    }
    filter->scheduleWriteBufferDrained();
    return true;
  });
  return true;
}

void DynamicModuleNetworkFilter::scheduleWriteBufferDrained() {
  if (write_buffer_drained_callback_ == nullptr) {
    return;
  }
  const std::optional<uint64_t> buffered = connection().writeBufferLength();
  if (!buffered.has_value() || *buffered != 0) {
    return;
  }
  // Bytes-sent callbacks run on Envoy's write path, which can be nested inside one of this
  // filter's hooks: for example, start_downstream_secure_transport called from on_read flushes the
  // clear-text bytes first. Calling the module there would enter it again while that hook is still
  // running, so the event is delivered from the dispatcher once the current call stack returns.
  write_buffer_drained_callback_->scheduleCallbackCurrentIteration();
}

void DynamicModuleNetworkFilter::deliverWriteBufferDrained() {
  // The connection can have started closing, ended in both directions, or taken more bytes since
  // the delivery was scheduled. A FlushWrite or FlushWriteAndDelay close leaves it Closing; a
  // NoFlush close, a peer reset and a transport socket close reset the callback when the connection
  // raises its close event. A connection whose two directions have both ended can still be Open
  // until it closes, so the end of stream this filter saw each way is checked too. Those flags see
  // only what reaches this filter: if a read filter ahead of it stops iteration on the read that
  // ends the stream, the delivery can still run once just before the close.
  if (isDestroyed() || read_callbacks_ == nullptr ||
      connection().state() != Network::Connection::State::Open ||
      (read_end_stream_seen_ && write_end_stream_seen_)) {
    return;
  }
  const std::optional<uint64_t> buffered = connection().writeBufferLength();
  if (!buffered.has_value() || *buffered != 0) {
    // A later write that empties the buffer schedules the delivery again.
    return;
  }
  onWriteBufferDrained();
}

void DynamicModuleNetworkFilter::onWriteBufferDrained() {
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr || config_->on_network_filter_write_buffer_drained_ == nullptr) {
    return;
  }
  config_->on_network_filter_write_buffer_drained_(thisAsVoidPtr(), in_module_filter_);
}

DynamicModuleNetworkFilterTimer* DynamicModuleNetworkFilter::createTimer() {
  if (destroyed_ || read_callbacks_ == nullptr) {
    return nullptr;
  }
  auto* timer_wrapper = new DynamicModuleNetworkFilterTimer(this);
  // The wrapper is allocated first so the callback can capture its stable heap address.
  timer_wrapper->setTimer(read_callbacks_->connection().dispatcher().createTimer([timer_wrapper]() {
    // A detached timer is disarmed, so the filter is live whenever this runs.
    if (auto* filter = timer_wrapper->filter(); filter != nullptr) {
      filter->onTimerFired(*timer_wrapper);
    }
  }));
  timers_.insert(timer_wrapper);
  return timer_wrapper;
}

void DynamicModuleNetworkFilter::onTimerFired(DynamicModuleNetworkFilterTimer& timer) {
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr || config_->on_network_filter_timer_fired_ == nullptr) {
    return;
  }
  timer.beginFiring();
  config_->on_network_filter_timer_fired_(thisAsVoidPtr(), in_module_filter_,
                                          static_cast<void*>(&timer));
  if (timer.endFiring()) {
    delete &timer;
  }
}

void DynamicModuleNetworkFilter::onDrain(Network::ConnectionDrainEvent drain_event) {
  if (drain_event_.has_value()) {
    return;
  }
  drain_event_ = drain_event;
  HookScope hook_scope(*this);
  if (in_module_filter_ == nullptr || config_->on_network_filter_drain_ == nullptr) {
    return;
  }
  config_->on_network_filter_drain_(thisAsVoidPtr(), in_module_filter_);
}

bool DynamicModuleNetworkFilter::shouldDrainClose(double ramp_factor) {
  if (!Runtime::runtimeFeatureEnabled("envoy.reloadable_features.use_connection_event_drain")) {
    if (!config_->drain_decision_.has_value()) {
      return false;
    }
    return config_->drain_decision_->drainClose(config_->direction_ ==
                                                        envoy::config::core::v3::INBOUND
                                                    ? Network::DrainDirection::InboundOnly
                                                    : Network::DrainDirection::All);
  }
  if (!config_->server_context_.has_value() || read_callbacks_ == nullptr) {
    return false;
  }
  return Network::shouldDrainClose(*config_->server_context_,
                                   Network::listenerDrainType(read_callbacks_->connection()),
                                   drain_event_, std::clamp(ramp_factor, 0.0, 1.0));
}

bool DynamicModuleNetworkFilter::healthCheckFailed() const {
  return config_->server_context_.has_value() && config_->server_context_->healthCheckFailed();
}

std::chrono::milliseconds
DynamicModuleNetworkFilter::proactiveDrainDelay(std::chrono::milliseconds grace_period,
                                                double window_start_factor) {
  if (!drain_event_.has_value() || !config_->server_context_.has_value() ||
      !Runtime::runtimeFeatureEnabled("envoy.reloadable_features.use_connection_event_drain")) {
    return std::chrono::milliseconds{0};
  }
  return Network::proactiveDrainDelay(*config_->server_context_, *drain_event_, grace_period,
                                      std::clamp(window_start_factor, 0.0, 1.0));
}

void DynamicModuleNetworkFilter::continueReading() {
  if (read_callbacks_ != nullptr) {
    read_callbacks_->continueReading();
  }
}

void DynamicModuleNetworkFilter::close(Network::ConnectionCloseType close_type) {
  if (read_callbacks_ != nullptr) {
    read_callbacks_->connection().close(close_type);
  }
}

void DynamicModuleNetworkFilter::write(Buffer::Instance& data, bool end_stream) {
  if (read_callbacks_ != nullptr) {
    read_callbacks_->connection().write(data, end_stream);
  }
}

void DynamicModuleNetworkFilter::storeSocketOptionInt(
    int64_t level, int64_t name, envoy_dynamic_module_type_socket_option_state state,
    int64_t value) {
  socket_options_.push_back(
      StoredSocketOption{level, name, state, /*is_int=*/true, value, std::string()});
}

void DynamicModuleNetworkFilter::storeSocketOptionBytes(
    int64_t level, int64_t name, envoy_dynamic_module_type_socket_option_state state,
    absl::string_view value) {
  socket_options_.push_back(StoredSocketOption{level, name, state, /*is_int=*/false,
                                               /*int_value=*/0,
                                               std::string(value.data(), value.size())});
}

bool DynamicModuleNetworkFilter::tryGetSocketOptionInt(
    int64_t level, int64_t name, envoy_dynamic_module_type_socket_option_state state,
    int64_t& value_out) const {
  // Iterate newest first so a re-set option returns its latest value.
  for (auto it = socket_options_.rbegin(); it != socket_options_.rend(); ++it) {
    const auto& opt = *it;
    if (opt.is_int && opt.level == level && opt.name == name && opt.state == state) {
      value_out = opt.int_value;
      return true;
    }
  }
  return false;
}

bool DynamicModuleNetworkFilter::tryGetSocketOptionBytes(
    int64_t level, int64_t name, envoy_dynamic_module_type_socket_option_state state,
    absl::string_view& value_out) const {
  // Iterate newest first so a re-set option returns its latest value.
  for (auto it = socket_options_.rbegin(); it != socket_options_.rend(); ++it) {
    const auto& opt = *it;
    if (!opt.is_int && opt.level == level && opt.name == name && opt.state == state) {
      value_out = opt.byte_value;
      return true;
    }
  }
  return false;
}

void DynamicModuleNetworkFilter::copySocketOptions(
    envoy_dynamic_module_type_socket_option* options_out, size_t options_size,
    size_t& options_written) const {
  options_written = 0;
  for (const auto& opt : socket_options_) {
    if (options_written >= options_size) {
      break;
    }
    auto& out = options_out[options_written];
    out.level = opt.level;
    out.name = opt.name;
    out.state = opt.state;
    if (opt.is_int) {
      out.value_type = envoy_dynamic_module_type_socket_option_value_type_Int;
      out.int_value = opt.int_value;
      out.byte_value.ptr = nullptr;
      out.byte_value.length = 0;
    } else {
      out.value_type = envoy_dynamic_module_type_socket_option_value_type_Bytes;
      out.int_value = 0;
      out.byte_value.ptr = opt.byte_value.data();
      out.byte_value.length = opt.byte_value.size();
    }
    ++options_written;
  }
}

envoy_dynamic_module_type_http_callout_init_result DynamicModuleNetworkFilter::sendHttpCallout(
    uint64_t* callout_id_out, absl::string_view cluster_name, Http::RequestMessagePtr&& message,
    uint64_t timeout_milliseconds) {
  Upstream::ThreadLocalCluster* cluster =
      config_->cluster_manager_.getThreadLocalCluster(cluster_name);
  if (!cluster) {
    return envoy_dynamic_module_type_http_callout_init_result_ClusterNotFound;
  }
  Http::AsyncClient::RequestOptions options;
  options.setTimeout(std::chrono::milliseconds(timeout_milliseconds));

  // Prepare the callback and the ID.
  const uint64_t callout_id = getNextCalloutId();
  auto http_callout_callback = std::make_unique<DynamicModuleNetworkFilter::HttpCalloutCallback>(
      shared_from_this(), callout_id);
  DynamicModuleNetworkFilter::HttpCalloutCallback& callback = *http_callout_callback;

  auto request = cluster->httpAsyncClient().send(std::move(message), callback, options);
  if (!request) {
    return envoy_dynamic_module_type_http_callout_init_result_CannotCreateRequest;
  }

  // Register the callout.
  callback.request_ = request;
  http_callouts_.emplace(callout_id, std::move(http_callout_callback));
  *callout_id_out = callout_id;

  return envoy_dynamic_module_type_http_callout_init_result_Success;
}

void DynamicModuleNetworkFilter::HttpCalloutCallback::onSuccess(
    const Http::AsyncClient::Request&, Http::ResponseMessagePtr&& response) {
  // Copy the filter shared_ptr and callout id to the local scope since
  // on_network_filter_http_callout_done_ might cause destruction of the filter. That eventually
  // ends up deallocating this callback itself.
  DynamicModuleNetworkFilterSharedPtr filter = filter_.lock();
  uint64_t callout_id = callout_id_;
  // request_ is set only after the async client accepts the callout. Gating on it avoids a
  // reentrant module call when send completes the callout inline, which is already reported by the
  // return code.
  if (!filter || !filter->in_module_filter_ ||
      !filter->config_->on_network_filter_http_callout_done_ || request_ == nullptr) {
    return;
  }

  absl::InlinedVector<envoy_dynamic_module_type_envoy_http_header, 16> headers_vector;
  headers_vector.reserve(response->headers().size());
  response->headers().iterate(
      [&headers_vector](const Http::HeaderEntry& header) -> Http::HeaderMap::Iterate {
        headers_vector.emplace_back(envoy_dynamic_module_type_envoy_http_header{
            .key_ptr = const_cast<char*>(header.key().getStringView().data()),
            .key_length = header.key().getStringView().size(),
            .value_ptr = const_cast<char*>(header.value().getStringView().data()),
            .value_length = header.value().getStringView().size()});
        return Http::HeaderMap::Iterate::Continue;
      });

  absl::InlinedVector<envoy_dynamic_module_type_envoy_buffer, 16> body_chunks_vector;
  const Buffer::Instance& body = response->body();
  for (const Buffer::RawSlice& slice : body.getRawSlices()) {
    body_chunks_vector.emplace_back(
        envoy_dynamic_module_type_envoy_buffer{static_cast<const char*>(slice.mem_), slice.len_});
  }

  DynamicModuleNetworkFilter::HookScope hook_scope(*filter);
  filter->config_->on_network_filter_http_callout_done_(
      filter->thisAsVoidPtr(), filter->in_module_filter_, callout_id,
      envoy_dynamic_module_type_http_callout_result_Success, headers_vector.data(),
      headers_vector.size(), body_chunks_vector.data(), body_chunks_vector.size());

  // Remove the callout from the map.
  filter->http_callouts_.erase(callout_id);
}

void DynamicModuleNetworkFilter::HttpCalloutCallback::onFailure(
    const Http::AsyncClient::Request&, Http::AsyncClient::FailureReason reason) {
  // Copy the filter shared_ptr and callout id to the local scope since removing the callout below
  // frees this callback.
  DynamicModuleNetworkFilterSharedPtr filter = filter_.lock();
  uint64_t callout_id = callout_id_;
  // request_ is set only after the async client accepts the callout. Gating on it avoids a
  // reentrant module call when send fails the callout inline, which is already reported by the
  // return code.
  if (!filter || !filter->in_module_filter_ ||
      !filter->config_->on_network_filter_http_callout_done_ || request_ == nullptr) {
    return;
  }

  envoy_dynamic_module_type_http_callout_result result =
      envoy_dynamic_module_type_http_callout_result_Reset;
  switch (reason) {
  case Http::AsyncClient::FailureReason::Reset:
    result = envoy_dynamic_module_type_http_callout_result_Reset;
    break;
  case Http::AsyncClient::FailureReason::ExceedResponseBufferLimit:
    result = envoy_dynamic_module_type_http_callout_result_ExceedResponseBufferLimit;
    break;
  }

  // This can run inside a cluster manager update, so report it from a posted callback.
  filter->dispatcher()->post([weak_filter = filter_, callout_id, result]() {
    DynamicModuleNetworkFilterSharedPtr filter = weak_filter.lock();
    if (filter == nullptr || filter->in_module_filter_ == nullptr) {
      return;
    }
    DynamicModuleNetworkFilter::HookScope hook_scope(*filter);
    filter->config_->on_network_filter_http_callout_done_(filter->thisAsVoidPtr(),
                                                          filter->in_module_filter_, callout_id,
                                                          result, nullptr, 0, nullptr, 0);
  });

  // Remove the callout from the map.
  filter->http_callouts_.erase(callout_id);
}

namespace {

// The ID of a host in envoy_dynamic_module_type_network_filter_upstream_connect_options. Like the
// router's previous hosts predicate, it is the address of the host's description.
uint64_t hostId(const Upstream::HostDescription& host) {
  return reinterpret_cast<uintptr_t>(&host);
}

// The transport socket options of the connection's filter state, with the server name, the subject
// alternative name to verify and the ALPN fallback of the module over them.
class ModuleTransportSocketOptions : public Network::TransportSocketOptions {
public:
  ModuleTransportSocketOptions(
      Network::TransportSocketOptionsConstSharedPtr inner,
      const envoy_dynamic_module_type_network_filter_upstream_connect_options& options)
      : inner_(std::move(inner)) {
    if (options.server_name.ptr != nullptr && options.server_name.length > 0) {
      server_name_ = std::string(options.server_name.ptr, options.server_name.length);
    } else {
      server_name_ = inner_->serverNameOverride();
    }
    if (options.verify_san.ptr != nullptr && options.verify_san.length > 0) {
      sans_ =
          absl::StrSplit(absl::string_view(options.verify_san.ptr, options.verify_san.length), ',');
    } else {
      sans_ = inner_->verifySubjectAltNameListOverride();
    }
    if (options.alpn.ptr != nullptr && options.alpn.length > 0) {
      for (absl::string_view protocol :
           absl::StrSplit(absl::string_view(options.alpn.ptr, options.alpn.length), ',')) {
        alpn_fallback_.emplace_back(protocol);
      }
    } else {
      alpn_fallback_ = inner_->applicationProtocolFallback();
    }
  }

  const std::optional<std::string>& serverNameOverride() const override { return server_name_; }
  const std::vector<std::string>& verifySubjectAltNameListOverride() const override {
    return sans_;
  }
  const std::vector<std::string>& applicationProtocolListOverride() const override {
    return inner_->applicationProtocolListOverride();
  }
  const std::vector<std::string>& applicationProtocolFallback() const override {
    return alpn_fallback_;
  }
  std::optional<Network::ProxyProtocolData> proxyProtocolOptions() const override {
    return inner_->proxyProtocolOptions();
  }
  OptRef<const Http11ProxyInfo> http11ProxyInfo() const override {
    return inner_->http11ProxyInfo();
  }
  const StreamInfo::FilterState::Objects& downstreamSharedFilterStateObjects() const override {
    return inner_->downstreamSharedFilterStateObjects();
  }

private:
  const Network::TransportSocketOptionsConstSharedPtr inner_;
  std::optional<std::string> server_name_;
  std::vector<std::string> sans_;
  std::vector<std::string> alpn_fallback_;
};

// Picks the host with the downstream connection and the options of the module, and connects with
// the upstream socket and transport socket options of the connection's filter state, as the router
// and the TCP proxy do.
class UpstreamLoadBalancerContext : public Upstream::LoadBalancerContextBase {
public:
  // Only a context that connects, with the filter's cache of transport socket options, needs the
  // options of the connection's sockets.
  UpstreamLoadBalancerContext(
      const Network::Connection& connection,
      const envoy_dynamic_module_type_network_filter_upstream_connect_options* options,
      ModuleTransportSocketOptionsCache* cache,
      Upstream::RetryPrioritySharedPtr retry_priority = nullptr)
      : connection_(connection), options_(options), retry_priority_(std::move(retry_priority)),
        transport_socket_options_(
            cache != nullptr ? transportSocketOptions(connection, options, *cache) : nullptr) {
    if (const auto* socket_options =
            cache != nullptr ? connection.streamInfo()
                                   .filterState()
                                   .getDataReadOnly<Network::UpstreamSocketOptionsFilterState>(
                                       Network::UpstreamSocketOptionsFilterState::key())
                             : nullptr;
        socket_options != nullptr) {
      socket_options_ = socket_options->value();
    }
    if (options != nullptr) {
      mergeMetadataMatch(options->metadata_match);
    }
    const auto& connection_metadata = connection.streamInfo().dynamicMetadata().filter_metadata();
    if (const auto it = connection_metadata.find(Config::MetadataFilters::get().ENVOY_LB);
        it != connection_metadata.end()) {
      mergeMetadataMatch(it->second);
    }
    if (options != nullptr) {
      mergeMetadataMatch(options->request_metadata_match);
      if (options->override_host.ptr != nullptr) {
        override_host_ =
            OverrideHost{std::string(options->override_host.ptr, options->override_host.length),
                         options->override_host_strict};
      }
    }
  }

  static Network::TransportSocketOptionsConstSharedPtr transportSocketOptions(
      const Network::Connection& connection,
      const envoy_dynamic_module_type_network_filter_upstream_connect_options* options,
      ModuleTransportSocketOptionsCache& cache) {
    auto inner = Network::TransportSocketOptionsUtility::fromFilterState(
        connection.streamInfo().filterState());
    if (options == nullptr ||
        (options->server_name.ptr == nullptr && options->verify_san.ptr == nullptr &&
         options->alpn.ptr == nullptr)) {
      return inner;
    }
    // The module asks for the same options for most connections, which share them unless the
    // filter state has options of its own.
    const auto view = [](envoy_dynamic_module_type_module_buffer buffer) {
      return buffer.ptr == nullptr ? absl::string_view()
                                   : absl::string_view(buffer.ptr, buffer.length);
    };
    if (inner == nullptr && cache.options != nullptr &&
        cache.server_name == view(options->server_name) &&
        cache.verify_san == view(options->verify_san) && cache.alpn == view(options->alpn)) {
      return cache.options;
    }
    const bool shared = inner == nullptr;
    if (inner == nullptr) {
      inner = std::make_shared<Network::TransportSocketOptionsImpl>();
    }
    auto result = std::make_shared<ModuleTransportSocketOptions>(std::move(inner), *options);
    if (shared) {
      cache = {std::string(view(options->server_name)), std::string(view(options->verify_san)),
               std::string(view(options->alpn)), result};
    }
    return result;
  }

  std::optional<uint64_t> computeHashKey() override {
    if (options_ == nullptr || !options_->has_hash_key) {
      return std::nullopt;
    }
    return options_->hash_key;
  }
  const Router::MetadataMatchCriteria* metadataMatchCriteria() override {
    return metadata_match_.get();
  }
  OptRef<const OverrideHost> overrideHostToSelect() const override {
    return override_host_.has_value() ? makeOptRef<const OverrideHost>(*override_host_)
                                      : OptRef<const OverrideHost>();
  }
  bool shouldSelectAnotherHost(const Upstream::Host& host) override {
    if (options_ == nullptr) {
      return false;
    }
    if (options_->skip_canary_hosts && host.canary()) {
      return true;
    }
    if (options_->skipped_host_ids == nullptr) {
      return false;
    }
    const uint64_t* end = options_->skipped_host_ids + options_->skipped_host_ids_size;
    return std::find(options_->skipped_host_ids, end, hostId(host)) != end;
  }
  uint32_t hostSelectionRetryCount() const override {
    return options_ == nullptr ? LoadBalancerContextBase::hostSelectionRetryCount()
                               : options_->host_selection_retry_count;
  }
  const Upstream::HealthyAndDegradedLoad& determinePriorityLoad(
      const Upstream::PrioritySet& priority_set,
      const Upstream::HealthyAndDegradedLoad& original_priority_load,
      const Upstream::RetryPriority::PriorityMappingFunc& priority_mapping_func) override {
    if (retry_priority_ == nullptr) {
      return original_priority_load;
    }
    return retry_priority_->determinePriorityLoad(nullptr, priority_set, original_priority_load,
                                                  priority_mapping_func);
  }
  const Network::Connection* downstreamConnection() const override { return &connection_; }
  Network::Socket::OptionsSharedPtr upstreamSocketOptions() const override {
    return socket_options_;
  }
  Network::TransportSocketOptionsConstSharedPtr upstreamTransportSocketOptions() const override {
    return transport_socket_options_;
  }

private:
  void mergeMetadataMatch(envoy_dynamic_module_type_module_buffer serialized) {
    Protobuf::Struct metadata;
    if (serialized.ptr != nullptr && metadata.ParseFromArray(serialized.ptr, serialized.length)) {
      mergeMetadataMatch(metadata);
    }
  }
  void mergeMetadataMatch(const Protobuf::Struct& metadata) {
    metadata_match_ = metadata_match_ != nullptr
                          ? metadata_match_->mergeMatchCriteria(metadata)
                          : std::make_unique<Router::MetadataMatchCriteriaImpl>(metadata);
  }

  const Network::Connection& connection_;
  const envoy_dynamic_module_type_network_filter_upstream_connect_options* const options_;
  const Upstream::RetryPrioritySharedPtr retry_priority_;
  const Network::TransportSocketOptionsConstSharedPtr transport_socket_options_;
  Network::Socket::OptionsSharedPtr socket_options_;
  Router::MetadataMatchCriteriaConstPtr metadata_match_;
  std::optional<OverrideHost> override_host_;
};

} // namespace

envoy_dynamic_module_type_network_filter_upstream_connect_result
DynamicModuleNetworkFilter::upstreamConnect(
    absl::string_view cluster_name,
    const envoy_dynamic_module_type_network_filter_upstream_connect_options* options,
    uint64_t& connection_id_out,
    envoy_dynamic_module_type_network_filter_upstream_failure_reason& reason_out) {
  Upstream::ThreadLocalCluster* cluster =
      config_->cluster_manager_.getThreadLocalCluster(cluster_name);
  if (cluster == nullptr) {
    return envoy_dynamic_module_type_network_filter_upstream_connect_result_ClusterNotFound;
  }
  Upstream::RetryPrioritySharedPtr retry_priority;
  if (options != nullptr && options->retry_priority_id != 0) {
    if (auto it = retry_priorities_.find(options->retry_priority_id);
        it != retry_priorities_.end()) {
      retry_priority = it->second;
    }
  }
  UpstreamLoadBalancerContext context(read_callbacks_->connection(), options,
                                      &transport_socket_options_cache_, std::move(retry_priority));
  const Upstream::ResourcePriority priority = options != nullptr && options->high_priority
                                                  ? Upstream::ResourcePriority::High
                                                  : Upstream::ResourcePriority::Default;
  std::optional<Upstream::TcpPoolData> pool = cluster->tcpConnPool(priority, &context);
  if (!pool.has_value()) {
    return envoy_dynamic_module_type_network_filter_upstream_connect_result_NoHealthyUpstream;
  }
  const uint64_t id = next_upstream_connection_id_++;
  auto owned = std::make_unique<UpstreamConnection>(*this, id, pool->host(), priority);
  UpstreamConnection& upstream = *owned;
  upstream.half_close_ = options != nullptr && options->half_close;
  upstream_connections_.emplace(id, std::move(owned));

  // The pool can call back before newConnection returns. The result reports that instead of a hook.
  upstream.connecting_inline_ = true;
  Tcp::ConnectionPool::Cancellable* handle = pool->newConnection(upstream);
  upstream.connecting_inline_ = false;
  if (handle == nullptr && !upstream.ready()) {
    reason_out = toAbiFailureReason(upstream.inline_failure_.value_or(
        ConnectionPool::PoolFailureReason::LocalConnectionFailure));
    removeUpstreamConnection(id);
    return envoy_dynamic_module_type_network_filter_upstream_connect_result_Failed;
  }
  connection_id_out = id;
  if (handle == nullptr) {
    return envoy_dynamic_module_type_network_filter_upstream_connect_result_Ready;
  }
  upstream.handle_ = handle;
  return envoy_dynamic_module_type_network_filter_upstream_connect_result_Pending;
}

bool DynamicModuleNetworkFilter::chooseHost(
    absl::string_view cluster_name,
    const envoy_dynamic_module_type_network_filter_upstream_connect_options* options,
    uint64_t& host_id, absl::string_view& address) {
  Upstream::ThreadLocalCluster* cluster =
      config_->cluster_manager_.getThreadLocalCluster(cluster_name);
  if (cluster == nullptr) {
    return false;
  }
  UpstreamLoadBalancerContext context(read_callbacks_->connection(), options, nullptr);
  Upstream::HostSelectionResponse response = cluster->chooseHost(&context);
  if (response.cancelable != nullptr) {
    response.cancelable->cancel();
    return false;
  }
  if (response.host == nullptr) {
    return false;
  }
  chosen_host_ = std::move(response.host);
  host_id = hostId(*chosen_host_);
  address = chosen_host_->address()->asStringView();
  return true;
}

namespace {
// The pieces of the module's memory of one write that buffers refer to, and the copies of short
// pieces between them, which buffers refer to until the last of them is done with. The module's
// `release`, if given, is called once nothing refers to its memory.
class OwnedWrite {
public:
  // A write of at most `pieces` pieces, with room for `copied` bytes of copies.
  static OwnedWrite* create(void (*release)(void*), void* release_ctx,
                            DynamicModuleNetworkFilterConfigSharedPtr config, size_t pieces,
                            size_t copied) {
    void* memory = ::operator new(sizeof(OwnedWrite) + copied);
    return new (memory) OwnedWrite(release, release_ctx, std::move(config), pieces);
  }

  // Adds a piece `buffer` refers to, after the copies before it.
  void refer(Buffer::Instance& buffer, const void* data, size_t size) {
    flush(buffer);
    ++referred_;
    add(buffer, data, size, true);
  }

  // Copies a piece after the copies before it, which go to a buffer as one piece.
  void copy(const void* data, size_t size) {
    std::copy_n(static_cast<const uint8_t*>(data), size, copies() + copied_);
    copied_ += size;
  }

  // Adds the copies not yet added to `buffer`, as one piece.
  void flush(Buffer::Instance& buffer) {
    if (copied_ > added_) {
      add(buffer, copies() + added_, copied_ - added_, false);
      added_ = copied_;
    }
  }

  // Ends adding pieces: the last piece done, or this if there are none, deletes this.
  void finish(Buffer::Instance& buffer) {
    flush(buffer);
    pieceDone(false);
  }

private:
  OwnedWrite(void (*release)(void*), void* release_ctx,
             DynamicModuleNetworkFilterConfigSharedPtr config, size_t pieces)
      : release_(release), release_ctx_(release_ctx), config_(std::move(config)) {
    pieces_.reserve(pieces);
  }

  class Piece : public Buffer::BufferFragment {
  public:
    Piece(OwnedWrite* write, const void* data, size_t size, bool referred)
        : write_(write), data_(data), size_(size), referred_(referred) {}
    const void* data() const override { return data_; }
    size_t size() const override { return size_; }
    void done() override { write_->pieceDone(referred_); }

  private:
    OwnedWrite* write_;
    const void* data_;
    size_t size_;
    bool referred_;
  };

  uint8_t* copies() { return reinterpret_cast<uint8_t*>(this + 1); }

  void add(Buffer::Instance& buffer, const void* data, size_t size, bool referred) {
    ASSERT(pieces_.size() < pieces_.capacity());
    ++remaining_;
    buffer.addBufferFragment(pieces_.emplace_back(this, data, size, referred));
  }

  void pieceDone(bool referred) {
    // The module's memory goes back once nothing refers to it, the copies once they are done.
    if (referred && --referred_ == 0 && release_ != nullptr) {
      release_(release_ctx_);
    }
    if (--remaining_ == 0) {
      this->~OwnedWrite();
      ::operator delete(this);
    }
  }

  void (*release_)(void*);
  void* release_ctx_;
  // The module's code, which `release_` is in, stays loaded while the pieces live.
  DynamicModuleNetworkFilterConfigSharedPtr config_;
  // Reserved up front, so the pieces the buffers refer to do not move.
  absl::InlinedVector<Piece, 8> pieces_;
  // The pieces not yet done, and one more until `finish`, and those of them referred to.
  size_t remaining_ = 1;
  size_t referred_ = 0;
  size_t copied_ = 0;
  size_t added_ = 0;
};

// A slice of a read, parts of which writes take without a copy while the read keeps what follows
// the last of them. Each part refers to the slice until it is done with it, and the last one done
// frees the slice.
class SharedSlice {
public:
  // `parts` is how many parts `part` makes.
  SharedSlice(Buffer::SliceDataPtr slice, size_t parts)
      : slice_(std::move(slice)), data_(slice_->getImmutableData()), remaining_(parts) {
    parts_.reserve(parts);
  }

  // The `size` bytes from `offset` in the slice.
  Buffer::BufferFragment& part(size_t offset, size_t size) {
    return parts_.emplace_back(this, data_.subspan(offset, size));
  }

private:
  class Part : public Buffer::BufferFragment {
  public:
    Part(SharedSlice* slice, absl::Span<const uint8_t> data) : slice_(slice), data_(data) {}
    const void* data() const override { return data_.data(); }
    size_t size() const override { return data_.size(); }
    void done() override { slice_->partDone(); }

  private:
    SharedSlice* slice_;
    absl::Span<const uint8_t> data_;
  };

  void partDone() {
    if (--remaining_ == 0) {
      delete this;
    }
  }

  Buffer::SliceDataPtr slice_;
  absl::Span<const uint8_t> data_;
  // Reserved up front, so the parts the buffers refer to do not move.
  absl::InlinedVector<Part, 2> parts_;
  size_t remaining_;
};
// A piece shorter than this is copied rather than referred to, as Envoy's buffers copy a short
// slice that moves into them: the bytes then go out with those next to them.
constexpr size_t kCopyBelow = 512;

// The short pieces of a write between its first and last long ones. Nothing can join them in a
// buffer, so they are copied together, while those before and after the long pieces go where the
// buffer's own bytes can join them.
struct Between {
  // Sees the piece `i` of `length` bytes, after those before it.
  void see(size_t i, size_t length) {
    if (length < kCopyBelow) {
      gap_ += length;
      return;
    }
    if (last_ != kNone && gap_ > 0) {
      ++runs_;
      copied_ += gap_;
    }
    first_ = first_ == kNone ? i : first_;
    last_ = i;
    gap_ = 0;
  }
  // Whether the piece `i` is between the first and last long pieces.
  bool has(size_t i) const { return last_ != kNone && i > first_ && i < last_; }

  static constexpr size_t kNone = std::numeric_limits<size_t>::max();
  size_t first_ = kNone;
  size_t last_ = kNone;
  size_t gap_ = 0;
  // The runs of short pieces between long ones, and their bytes.
  size_t runs_ = 0;
  size_t copied_ = 0;
};
} // namespace

bool DynamicModuleNetworkFilter::addMoved(Buffer::Instance& buffer,
                                          const envoy_dynamic_module_type_module_buffer* data,
                                          size_t count, void (*release)(void*), void* release_ctx) {
  Buffer::Instance* read =
      upstream_data_.has_value() ? upstream_data_->second : current_read_buffer_;
  Buffer::RawSliceVector chunks;
  if (read != nullptr) {
    chunks = read->getRawSlices();
  }
  const auto start_of = [&chunks](size_t chunk) {
    return reinterpret_cast<uintptr_t>(chunks[chunk].mem_);
  };
  const auto end_of = [&](size_t chunk) { return start_of(chunk) + chunks[chunk].len_; };
  constexpr size_t kOwned = std::numeric_limits<size_t>::max();
  // Where the chunks lie in memory, outside of which the module's own pieces, such as the heads of
  // frames, mostly are.
  uintptr_t span_start = std::numeric_limits<uintptr_t>::max();
  uintptr_t span_end = 0;
  for (size_t c = 0; c < chunks.size(); ++c) {
    if (chunks[c].len_ > 0) {
      span_start = std::min(span_start, start_of(c));
      span_end = std::max(span_end, end_of(c));
    }
  }
  // The chunk a piece overlaps, if any, looked for from the one the piece before it is in, as the
  // pieces of a write mostly follow each other through the read.
  size_t hint = 0;
  // The memory between chunks that a piece overlapped none of, where the module's pieces after it,
  // such as the heads of frames it writes in one buffer, mostly are too.
  uintptr_t gap_start = 0;
  uintptr_t gap_end = 0;
  const auto overlapped = [&](uintptr_t start, uintptr_t end) {
    if (end <= span_start || start >= span_end || (start >= gap_start && end <= gap_end)) {
      return kOwned;
    }
    uintptr_t below = 0;
    uintptr_t above = std::numeric_limits<uintptr_t>::max();
    for (size_t k = 0, c = hint; k < chunks.size(); ++k, c = c + 1 < chunks.size() ? c + 1 : 0) {
      if (start < end_of(c) && start_of(c) < end) {
        hint = c;
        return c;
      }
      if (end_of(c) <= start) {
        below = std::max(below, end_of(c));
      } else {
        above = std::min(above, start_of(c));
      }
    }
    gap_start = below;
    gap_end = above;
    return kOwned;
  };

  // Which chunk of the read each piece is in, if any, checked before anything changes.
  absl::InlinedVector<size_t, 16> chunk_of(count, kOwned);
  size_t referred = 0;
  size_t moved = 0;
  Between between;
  size_t last_chunk = 0;
  uintptr_t last_end = 0;
  for (size_t i = 0; i < count; ++i) {
    if (data[i].ptr == nullptr || data[i].length == 0) {
      continue;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(data[i].ptr);
    const uintptr_t end = start + data[i].length;
    if (const size_t c = overlapped(start, end); c != kOwned) {
      if (start < start_of(c) || end > end_of(c) ||
          (moved > 0 && (c < last_chunk || (c == last_chunk && start < last_end)))) {
        return false;
      }
      chunk_of[i] = c;
      last_chunk = c;
      last_end = end;
    }
    if (chunk_of[i] == kOwned) {
      referred += data[i].length >= kCopyBelow;
    } else {
      ++moved;
    }
    between.see(i, data[i].length);
  }

  OwnedWrite* write = referred + between.runs_ > 0
                          ? OwnedWrite::create(referred > 0 ? release : nullptr, release_ctx,
                                               referred > 0 ? config_ : nullptr,
                                               referred + between.runs_, between.copied_)
                          : nullptr;
  // The chunk at the front of the read, and where its data starts now.
  size_t front = 0;
  uintptr_t front_start = chunks.empty() ? 0 : start_of(0);
  // The front chunk while the write shares it, where the shared slice starts, and how many of its
  // pieces are still to come.
  SharedSlice* shared = nullptr;
  uintptr_t shared_start = 0;
  size_t shared_left = 0;
  for (size_t i = 0; i < count; ++i) {
    if (data[i].ptr == nullptr || data[i].length == 0) {
      continue;
    }
    const size_t c = chunk_of[i];
    const bool copy = data[i].length < kCopyBelow;
    // A short piece is copied with those next to it between long pieces, or to the buffer.
    const auto add_copy = [&] {
      if (between.has(i)) {
        write->copy(data[i].ptr, data[i].length);
      } else {
        buffer.add(data[i].ptr, data[i].length);
      }
    };
    if (c == kOwned) {
      if (copy) {
        add_copy();
      } else {
        write->refer(buffer, data[i].ptr, data[i].length);
      }
      continue;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(data[i].ptr);
    const uintptr_t end = start + data[i].length;
    if (shared == nullptr) {
      while (front < c) {
        read->drain(end_of(front) - front_start);
        front_start = start_of(++front);
      }
      read->drain(start - front_start);
      front_start = start;
      if (copy) {
        add_copy();
        read->drain(data[i].length);
        front_start = end;
        if (end == end_of(c) && ++front < chunks.size()) {
          front_start = start_of(front);
        }
        continue;
      }
      // The pieces in the chunk from this one on that move, and where the last of them ends.
      size_t pieces = 0;
      uintptr_t last_end = end;
      for (size_t j = i; j < count && (chunk_of[j] == kOwned || chunk_of[j] == c); ++j) {
        if (chunk_of[j] == c && data[j].length >= kCopyBelow) {
          ++pieces;
          last_end = reinterpret_cast<uintptr_t>(data[j].ptr) + data[j].length;
        }
      }
      if (write != nullptr) {
        write->flush(buffer);
      }
      if (pieces == 1 && end == end_of(c)) {
        // The rest of the chunk: its slice moves as it is.
        buffer.move(*read, data[i].length);
        if (++front < chunks.size()) {
          front_start = start_of(front);
        }
        continue;
      }
      // Otherwise the write and the read share the chunk's slice, which stays where it is, the
      // read keeping what follows the last piece.
      shared = new SharedSlice(read->extractImmutableFrontSlice(),
                               pieces + (last_end < end_of(c) ? 1 : 0));
      shared_start = start;
      shared_left = pieces;
    } else if (copy) {
      // A short piece between two that share the chunk, the bytes of which the shared slice holds.
      add_copy();
      continue;
    } else if (write != nullptr) {
      write->flush(buffer);
    }
    buffer.addBufferFragment(shared->part(start - shared_start, data[i].length));
    front_start = end;
    if (--shared_left == 0) {
      if (end < end_of(c)) {
        Buffer::OwnedImpl rest;
        rest.addBufferFragment(shared->part(end - shared_start, end_of(c) - end));
        read->prepend(rest);
      } else if (++front < chunks.size()) {
        front_start = start_of(front);
      }
      shared = nullptr;
    }
  }
  if (write != nullptr) {
    write->finish(buffer);
  }
  if (referred == 0 && release != nullptr) {
    release(release_ctx);
  }
  return true;
}

bool DynamicModuleNetworkFilter::writePieces(uint64_t connection_id,
                                             const envoy_dynamic_module_type_module_buffer* data,
                                             size_t count, void (*release)(void*),
                                             void* release_ctx, bool end_stream) {
  if (!end_stream && std::all_of(data, data + count, [](const auto& piece) {
        return piece.ptr == nullptr || piece.length == 0;
      })) {
    return false;
  }
  UpstreamConnection* connection = nullptr;
  if (connection_id == 0) {
    if (write_callbacks_ == nullptr) {
      return false;
    }
  } else {
    auto it = upstream_connections_.find(connection_id);
    if (it == upstream_connections_.end() || !it->second->ready()) {
      return false;
    }
    connection = it->second.get();
  }
  return withWriteBuffer([&](Buffer::Instance& buffer) {
    if (release == nullptr) {
      // Without a release every piece is copied, wherever it lies, and the read is left as it is.
      for (size_t i = 0; i < count; ++i) {
        if (data[i].ptr != nullptr && data[i].length > 0) {
          buffer.add(data[i].ptr, data[i].length);
        }
      }
    } else if (!addMoved(buffer, data, count, release, release_ctx)) {
      return false;
    }
    if (connection == nullptr) {
      write_callbacks_->injectWriteDataToFilterChain(buffer, end_stream);
    } else {
      connection->write(buffer, end_stream);
    }
    return true;
  });
}

namespace {
// Moves the slices of `buffer` to the module without a copy, which leaves it empty.
size_t takeSlices(Buffer::Instance& buffer, envoy_dynamic_module_type_network_slice* slices_out,
                  size_t slices_capacity) {
  size_t count = 0;
  while (count < slices_capacity && buffer.length() > 0) {
    // An immutable slice keeps its memory where it is, which the module may already refer to.
    Buffer::SliceDataPtr slice = buffer.extractImmutableFrontSlice();
    const absl::Span<const uint8_t> data = slice->getImmutableData();
    slices_out[count++] = {slice.release(),
                           {reinterpret_cast<const char*>(data.data()), data.size()}};
  }
  return count;
}

} // namespace

size_t
DynamicModuleNetworkFilter::takeReadSlices(uint64_t connection_id,
                                           envoy_dynamic_module_type_network_slice* slices_out,
                                           size_t slices_capacity) {
  Buffer::Instance* read = nullptr;
  if (connection_id == 0) {
    read = currentReadBuffer();
  } else if (upstream_data_.has_value() && upstream_data_->first == connection_id) {
    read = upstream_data_->second;
  }
  return read == nullptr ? 0 : takeSlices(*read, slices_out, slices_capacity);
}

namespace {
struct ClusterResource {
  Upstream::ClusterInfoConstSharedPtr info_;
  Upstream::ResourcePriority priority_;
  bool requests_;
};

void* acquireCluster(Upstream::ClusterManager& cluster_manager, absl::string_view cluster_name,
                     bool high_priority, bool requests) {
  Upstream::ThreadLocalCluster* cluster = cluster_manager.getThreadLocalCluster(cluster_name);
  if (cluster == nullptr) {
    return nullptr;
  }
  const Upstream::ResourcePriority priority =
      high_priority ? Upstream::ResourcePriority::High : Upstream::ResourcePriority::Default;
  auto& manager = cluster->info()->resourceManager(priority);
  ResourceLimit& limit = requests ? manager.requests() : manager.retries();
  if (!limit.canCreate()) {
    if (requests) {
      Upstream::ClusterTrafficStats& stats = *cluster->info()->trafficStats();
      stats.upstream_rq_active_overflow_.inc();
      stats.upstream_rq_pending_overflow_.inc();
    }
    return nullptr;
  }
  limit.inc();
  return new ClusterResource{cluster->info(), priority, requests};
}
} // namespace

void* DynamicModuleNetworkFilter::acquireClusterResource(absl::string_view cluster_name,
                                                         bool requests, bool high_priority) {
  return acquireCluster(config_->cluster_manager_, cluster_name, high_priority, requests);
}

void DynamicModuleNetworkFilter::releaseClusterResource(void* handle) {
  std::unique_ptr<ClusterResource> resource(static_cast<ClusterResource*>(handle));
  if (resource != nullptr) {
    auto& manager = resource->info_->resourceManager(resource->priority_);
    (resource->requests_ ? manager.requests() : manager.retries()).dec();
  }
}

bool DynamicModuleNetworkFilter::upstreamRelease(uint64_t connection_id, void* state) {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end() || !it->second->ready() ||
      (state != nullptr && !it->second->setState(config_, state))) {
    return false;
  }
  it->second->release();
  removeUpstreamConnection(connection_id);
  return true;
}

void* DynamicModuleNetworkFilter::upstreamTakeState(uint64_t connection_id) {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end() || !it->second->ready()) {
    return nullptr;
  }
  return it->second->takeState(*config_);
}

bool DynamicModuleNetworkFilter::upstreamClose(uint64_t connection_id) {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end()) {
    return false;
  }
  it->second->closeQuietly();
  removeUpstreamConnection(connection_id);
  return true;
}

bool DynamicModuleNetworkFilter::upstreamReadDisable(uint64_t connection_id, bool disable) {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end() || !it->second->ready()) {
    return false;
  }
  return it->second->readDisable(disable);
}

bool DynamicModuleNetworkFilter::upstreamDraining(uint64_t connection_id) const {
  auto it = upstream_connections_.find(connection_id);
  return it != upstream_connections_.end() && it->second->draining();
}

bool DynamicModuleNetworkFilter::upstreamHost(uint64_t connection_id, absl::string_view& address,
                                              absl::string_view& hostname, uint64_t& host_id,
                                              bool& tls) const {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end() || it->second->host() == nullptr) {
    return false;
  }
  const Upstream::HostDescription& host = *it->second->host();
  address = host.address()->asStringView();
  hostname = host.hostname();
  host_id = hostId(host);
  tls = host.transportSocketFactory().sslCtx() != nullptr;
  return true;
}

uint64_t DynamicModuleNetworkFilter::newRetryPriority(absl::string_view config,
                                                      uint32_t max_retries) {
  envoy::config::route::v3::RetryPolicy::RetryPriority proto;
  if (!proto.ParseFromArray(config.data(), config.size())) {
    return 0;
  }
  auto* factory = Envoy::Config::Utility::getFactory<Upstream::RetryPriorityFactory>(proto);
  if (factory == nullptr) {
    return 0;
  }
  ProtobufMessage::ValidationVisitor& visitor = ProtobufMessage::getStrictValidationVisitor();
  ProtobufTypes::MessagePtr factory_config = factory->createEmptyConfigProto();
  if (factory_config == nullptr ||
      !Envoy::Config::Utility::translateOpaqueConfig(proto.typed_config(), visitor, *factory_config)
           .ok()) {
    return 0;
  }
  auto factory_cb = factory->createRetryPriorityFactoryCb(*factory_config, visitor);
  if (!factory_cb.ok()) {
    return 0;
  }
  Upstream::RetryPrioritySharedPtr priority = (*factory_cb)(max_retries);
  if (priority == nullptr) {
    return 0;
  }
  const uint64_t id = next_retry_priority_id_++;
  retry_priorities_.emplace(id, std::move(priority));
  return id;
}

bool DynamicModuleNetworkFilter::retryPriorityHostAttempted(uint64_t retry_priority_id,
                                                            uint64_t connection_id) {
  auto priority = retry_priorities_.find(retry_priority_id);
  auto connection = upstream_connections_.find(connection_id);
  if (priority == retry_priorities_.end() || connection == upstream_connections_.end() ||
      connection->second->sharedHost() == nullptr) {
    return false;
  }
  priority->second->onHostAttempted(connection->second->sharedHost());
  return true;
}

void DynamicModuleNetworkFilter::deleteRetryPriority(uint64_t retry_priority_id) {
  retry_priorities_.erase(retry_priority_id);
}

bool DynamicModuleNetworkFilter::upstreamLocalAddress(uint64_t connection_id,
                                                      absl::string_view& address) const {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end() || !it->second->ready()) {
    return false;
  }
  address = it->second->connection().connectionInfoProvider().localAddress()->asStringView();
  return true;
}

bool DynamicModuleNetworkFilter::negotiatedProtocol(uint64_t connection_id,
                                                    absl::string_view& protocol) {
  const Network::Connection* connection = nullptr;
  if (connection_id == 0) {
    connection = &read_callbacks_->connection();
  } else {
    auto it = upstream_connections_.find(connection_id);
    if (it == upstream_connections_.end() || !it->second->ready()) {
      return false;
    }
    connection = &it->second->connection();
  }
  negotiated_protocol_ = connection->nextProtocol();
  protocol = negotiated_protocol_;
  return !protocol.empty();
}

Upstream::HostDescriptionConstSharedPtr
DynamicModuleNetworkFilter::upstreamHostForResults(uint64_t connection_id) const {
  if (ended_upstream_.has_value() && ended_upstream_->first == connection_id) {
    return ended_upstream_->second;
  }
  auto it = upstream_connections_.find(connection_id);
  return it == upstream_connections_.end() ? nullptr : it->second->sharedHost();
}

bool DynamicModuleNetworkFilter::upstreamPutOutlierResult(uint64_t connection_id,
                                                          Upstream::Outlier::Result result,
                                                          std::optional<uint64_t> http_status) {
  Upstream::HostDescriptionConstSharedPtr host = upstreamHostForResults(connection_id);
  if (host == nullptr) {
    return false;
  }
  host->outlierDetector().putResult(result, http_status);
  return true;
}

bool DynamicModuleNetworkFilter::upstreamSetHostUnhealthy(uint64_t connection_id) {
  Upstream::HostDescriptionConstSharedPtr host = upstreamHostForResults(connection_id);
  if (host == nullptr) {
    return false;
  }
  host->healthChecker().setUnhealthy(
      Upstream::HealthCheckHostMonitor::UnhealthyType::ImmediateHealthCheckFail);
  return true;
}

void DynamicModuleNetworkFilter::removeUpstreamConnection(uint64_t connection_id) {
  auto it = upstream_connections_.find(connection_id);
  if (it == upstream_connections_.end()) {
    return;
  }
  std::unique_ptr<UpstreamConnection> upstream = std::move(it->second);
  upstream_connections_.erase(it);
  Event::Dispatcher* dispatcher = this->dispatcher();
  if (dispatcher != nullptr) {
    dispatcher->deferredDelete(std::move(upstream));
  }
}

void DynamicModuleNetworkFilter::postUpstreamHook(
    std::function<void(DynamicModuleNetworkFilter&)> hook) {
  dispatcher()->post([weak_filter = weak_from_this(), hook = std::move(hook)]() {
    DynamicModuleNetworkFilterSharedPtr filter = weak_filter.lock();
    if (filter == nullptr || filter->in_module_filter_ == nullptr) {
      return;
    }
    DynamicModuleNetworkFilter::HookScope hook_scope(*filter);
    hook(*filter);
  });
}

void DynamicModuleNetworkFilter::UpstreamConnection::onPoolFailure(
    ConnectionPool::PoolFailureReason reason, absl::string_view transport_failure_reason,
    Upstream::HostDescriptionConstSharedPtr host) {
  handle_ = nullptr;
  if (connecting_inline_) {
    inline_failure_ = reason;
    return;
  }
  DynamicModuleNetworkFilter& filter = *filter_;
  filter_ = nullptr;
  const uint64_t id = id_;
  const auto abi_reason = toAbiFailureReason(reason);
  if (host == nullptr) {
    host = host_;
  }
  filter.removeUpstreamConnection(id);
  filter.postUpstreamHook([id, abi_reason, host = std::move(host),
                           transport_failure_reason = std::string(transport_failure_reason)](
                              DynamicModuleNetworkFilter& filter) {
    if (filter.config_->on_network_filter_upstream_failure_ != nullptr) {
      auto ended = std::exchange(filter.ended_upstream_, std::make_pair(id, host));
      filter.config_->on_network_filter_upstream_failure_(
          filter.thisAsVoidPtr(), filter.in_module_filter_, id, abi_reason,
          {const_cast<char*>(transport_failure_reason.data()), transport_failure_reason.size()});
      filter.ended_upstream_ = std::move(ended);
    }
  });
}

void DynamicModuleNetworkFilter::UpstreamConnection::onPoolReady(
    Tcp::ConnectionPool::ConnectionDataPtr&& conn_data,
    Upstream::HostDescriptionConstSharedPtr host) {
  handle_ = nullptr;
  conn_data_ = std::move(conn_data);
  host_ = std::move(host);
  uncharged_ = host_;
  uncharged_->cluster().resourceManager(priority_).requests().dec();
  if (half_close_) {
    conn_data_->connection().enableHalfClose(true);
  }
  conn_data_->addUpstreamCallbacks(*this);
  if (connecting_inline_) {
    return;
  }
  DynamicModuleNetworkFilter& filter = *filter_;
  if (filter.in_module_filter_ == nullptr ||
      filter.config_->on_network_filter_upstream_ready_ == nullptr) {
    return;
  }
  HookScope hook_scope(filter);
  filter.config_->on_network_filter_upstream_ready_(filter.thisAsVoidPtr(),
                                                    filter.in_module_filter_, id_);
}

void DynamicModuleNetworkFilter::UpstreamConnection::onUpstreamData(Buffer::Instance& data,
                                                                    bool end_stream) {
  if (filter_ != nullptr && filter_->in_module_filter_ != nullptr &&
      filter_->config_->on_network_filter_upstream_data_ != nullptr) {
    DynamicModuleNetworkFilter& filter = *filter_;
    absl::InlinedVector<envoy_dynamic_module_type_envoy_buffer, 16> chunks;
    for (const Buffer::RawSlice& slice : data.getRawSlices()) {
      chunks.push_back({static_cast<char*>(slice.mem_), slice.len_});
    }
    HookScope hook_scope(filter);
    filter.upstream_data_.emplace(id_, &data);
    filter.config_->on_network_filter_upstream_data_(filter.thisAsVoidPtr(),
                                                     filter.in_module_filter_, id_, chunks.data(),
                                                     chunks.size(), end_stream);
    filter.upstream_data_.reset();
  }
  data.drain(data.length());
}

void DynamicModuleNetworkFilter::UpstreamConnection::chargePoolRequest() {
  if (uncharged_ != nullptr) {
    uncharged_->cluster().resourceManager(priority_).requests().inc();
    uncharged_ = nullptr;
  }
}

void DynamicModuleNetworkFilter::UpstreamConnection::onEvent(Network::ConnectionEvent event) {
  if (event != Network::ConnectionEvent::RemoteClose &&
      event != Network::ConnectionEvent::LocalClose) {
    return;
  }
  // The pool releases a closed connection's charge when it deletes it, which can come first.
  chargePoolRequest();
  if (filter_ == nullptr) {
    return;
  }
  DynamicModuleNetworkFilter& filter = *filter_;
  filter_ = nullptr;
  const uint64_t id = id_;
  const auto abi_event = toAbiConnectionEvent(event);
  Upstream::HostDescriptionConstSharedPtr host = host_;
  filter.removeUpstreamConnection(id);
  filter.postUpstreamHook([id, abi_event,
                           host = std::move(host)](DynamicModuleNetworkFilter& filter) {
    if (filter.config_->on_network_filter_upstream_close_ != nullptr) {
      auto ended = std::exchange(filter.ended_upstream_, std::make_pair(id, host));
      filter.config_->on_network_filter_upstream_close_(filter.thisAsVoidPtr(),
                                                        filter.in_module_filter_, id, abi_event);
      filter.ended_upstream_ = std::move(ended);
    }
  });
}

void DynamicModuleNetworkFilter::UpstreamConnection::onAboveWriteBufferHighWatermark() {
  if (filter_ == nullptr || filter_->in_module_filter_ == nullptr ||
      filter_->config_->on_network_filter_upstream_above_write_buffer_high_watermark_ == nullptr) {
    return;
  }
  DynamicModuleNetworkFilter& filter = *filter_;
  HookScope hook_scope(filter);
  filter.config_->on_network_filter_upstream_above_write_buffer_high_watermark_(
      filter.thisAsVoidPtr(), filter.in_module_filter_, id_);
}

void DynamicModuleNetworkFilter::UpstreamConnection::onBelowWriteBufferLowWatermark() {
  if (filter_ == nullptr || filter_->in_module_filter_ == nullptr ||
      filter_->config_->on_network_filter_upstream_below_write_buffer_low_watermark_ == nullptr) {
    return;
  }
  DynamicModuleNetworkFilter& filter = *filter_;
  HookScope hook_scope(filter);
  filter.config_->on_network_filter_upstream_below_write_buffer_low_watermark_(
      filter.thisAsVoidPtr(), filter.in_module_filter_, id_);
}

void DynamicModuleNetworkFilter::UpstreamConnection::closeQuietly() {
  filter_ = nullptr;
  if (handle_ != nullptr) {
    handle_->cancel(ConnectionPool::CancelPolicy::Default);
    handle_ = nullptr;
  }
  if (conn_data_ != nullptr) {
    conn_data_->connection().close(Network::ConnectionCloseType::NoFlush);
  }
}

void DynamicModuleNetworkFilter::UpstreamConnection::release() {
  filter_ = nullptr;
  for (; read_disable_count_ > 0; --read_disable_count_) {
    conn_data_->connection().readDisable(false);
  }
  chargePoolRequest();
  conn_data_.reset();
}

namespace {

// Module state attached to a pooled upstream connection. It keeps the module loaded until the
// connection is destroyed.
class UpstreamModuleState : public Tcp::ConnectionPool::ConnectionState {
public:
  UpstreamModuleState(DynamicModuleNetworkFilterConfigSharedPtr config, void* state)
      : config_(std::move(config)), state_(state) {}
  ~UpstreamModuleState() override {
    if (state_ != nullptr) {
      config_->on_network_filter_upstream_state_destroy_(state_);
    }
  }

  // The same module attached the state if it has the same destroy hook.
  bool attachedBy(const DynamicModuleNetworkFilterConfig& config) const {
    return config_->on_network_filter_upstream_state_destroy_ ==
           config.on_network_filter_upstream_state_destroy_;
  }
  void* take() { return std::exchange(state_, nullptr); }

private:
  const DynamicModuleNetworkFilterConfigSharedPtr config_;
  void* state_;
};

} // namespace

bool DynamicModuleNetworkFilter::UpstreamConnection::setState(
    const DynamicModuleNetworkFilterConfigSharedPtr& config, void* state) {
  if (config->on_network_filter_upstream_state_destroy_ == nullptr ||
      conn_data_->connectionStateTyped<Tcp::ConnectionPool::ConnectionState>() != nullptr) {
    return false;
  }
  conn_data_->setConnectionState(std::make_unique<UpstreamModuleState>(config, state));
  return true;
}

void* DynamicModuleNetworkFilter::UpstreamConnection::takeState(
    const DynamicModuleNetworkFilterConfig& config) {
  auto* attached = conn_data_->connectionStateTyped<UpstreamModuleState>();
  if (attached == nullptr || !attached->attachedBy(config)) {
    return nullptr;
  }
  void* state = attached->take();
  conn_data_->setConnectionState(nullptr);
  return state;
}

bool DynamicModuleNetworkFilter::UpstreamConnection::readDisable(bool disable) {
  if (disable) {
    ++read_disable_count_;
  } else if (read_disable_count_ == 0) {
    return false;
  } else {
    --read_disable_count_;
  }
  conn_data_->connection().readDisable(disable);
  return true;
}

void DynamicModuleNetworkFilter::UpstreamConnection::write(Buffer::Instance& data,
                                                           bool end_stream) {
  if (end_stream) {
    conn_data_->connection().enableHalfClose(true);
  }
  conn_data_->connection().write(data, end_stream);
}

} // namespace NetworkFilters
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
