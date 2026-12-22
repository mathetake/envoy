use crate::abi::envoy_dynamic_module_type_metrics_result;
use crate::buffer::{fill_buffer_chunks, read_buffer_chunks, EnvoyBuffer};
use crate::{
  abi,
  bytes_to_module_buffer,
  drop_wrapped_c_void_ptr,
  ffi_export,
  new_load_shed_point,
  str_to_module_buffer,
  wrap_into_c_void_ptr,
  ClusterHostCount,
  EnvoyCounterId,
  EnvoyGaugeId,
  EnvoyHistogramId,
  EnvoyLoadShedPoint,
  NewNetworkFilterConfigFunction,
  NEW_NETWORK_FILTER_CONFIG_FUNCTION,
};
#[cfg(any(test, feature = "mock"))]
use mockall::*;
use std::num::NonZero;

/// The trait that represents the Envoy network filter configuration.
/// This is used in [`NewNetworkFilterConfigFunction`] to pass the Envoy filter configuration
/// to the dynamic module.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterConfig {
  /// Define a new counter scoped to this filter config with the given name.
  fn define_counter(
    &mut self,
    name: &str,
  ) -> Result<EnvoyCounterId, envoy_dynamic_module_type_metrics_result>;

  /// Define a new gauge scoped to this filter config with the given name.
  fn define_gauge(
    &mut self,
    name: &str,
  ) -> Result<EnvoyGaugeId, envoy_dynamic_module_type_metrics_result>;

  /// Define a new histogram scoped to this filter config with the given name.
  fn define_histogram(
    &mut self,
    name: &str,
  ) -> Result<EnvoyHistogramId, envoy_dynamic_module_type_metrics_result>;

  /// Increment the counter with the given id from the config context.
  ///
  /// Unlike [`EnvoyNetworkFilter::increment_counter`], this does not require a per-connection
  /// filter and can be called outside of the connection lifecycle, for example from a scheduled
  /// background task.
  fn increment_counter(
    &self,
    id: EnvoyCounterId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Set the value of the gauge with the given id from the config context.
  fn set_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Increase the gauge with the given id from the config context.
  fn increase_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Decrease the gauge with the given id from the config context.
  fn decrease_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Record a value in the histogram with the given id from the config context.
  fn record_histogram_value(
    &self,
    id: EnvoyHistogramId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Create a new implementation of the [`EnvoyNetworkFilterConfigScheduler`] trait.
  ///
  /// This allows scheduling events to be delivered on the main thread.
  ///
  /// This must only be called on the main thread, e.g. during the filter config creation or from
  /// the main thread hooks. Only the returned scheduler can be used from any thread.
  fn new_config_scheduler(&self) -> impl EnvoyNetworkFilterConfigScheduler + 'static;

  /// Get a load shed point of the overload manager by name, to shed load at the module's own point
  /// of the connection processing.
  ///
  /// Returns `None` if the overload manager has no load shed point with the name or the listener
  /// of the filter bypasses the overload manager. Filters of a filter chain that FCDS delivers do
  /// not see the bypass and get the load shed point.
  fn get_load_shed_point(&self, name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>>;

  /// Create a timer on the main thread. The timer is created disarmed; call
  /// [`EnvoyNetworkFilterConfigTimer::enable`] to arm it. When it fires,
  /// [`NetworkFilterConfig::on_config_timer_fired`] is called on the main thread as long as the
  /// filter configuration is still alive.
  ///
  /// This must only be called on the main thread, e.g. while the filter configuration is being
  /// created or from [`NetworkFilterConfig::on_config_timer_fired`]. Dropping the returned handle
  /// destroys the timer. See [`EnvoyNetworkFilterConfigTimer`] for the threads it may be dropped
  /// on.
  fn new_timer(&self) -> Box<dyn EnvoyNetworkFilterConfigTimer>;

  /// Subscribe to a route configuration over RDS, with `config_source` a serialized
  /// `envoy.config.core.v3.ConfigSource`. Its updates come to
  /// [`NetworkFilterConfig::on_route_configuration`] on the main thread, and the listener does not
  /// take connections until the first update or the subscription's failure. The subscription's
  /// stats go under `<stat_prefix>rds.<route_config_name>.`.
  ///
  /// Only callable while the config is created. Returns false if `config_source` is malformed or
  /// the config is already created.
  fn subscribe_route_configuration(
    &mut self,
    config_source: &[u8],
    route_config_name: &str,
    stat_prefix: &str,
  ) -> bool;

  /// Have the filters of this configuration report their spans to the tracer of a tracing
  /// provider, with `provider` a serialized `envoy.config.trace.v3.Tracing.Http`, as the provider
  /// of an HTTP connection manager's tracing configuration. Envoy creates the tracer once the
  /// config is created, or takes the one it already has for the same provider; if the tracer
  /// cannot be created, the configuration of the filter is rejected.
  ///
  /// Only callable while the config is created. Returns false if `provider` is malformed or the
  /// config is already created.
  fn set_tracer(&mut self, provider: &[u8]) -> bool;

  /// Subscribe to a generic secret, with `sds_secret_config` a serialized
  /// `envoy.extensions.transport_sockets.tls.v3.SdsSecretConfig`: one of the static secrets of the
  /// bootstrap, or with an `sds_config` one that comes over SDS. The updates of the secret come to
  /// [`NetworkFilterConfig::on_generic_secret`] on the main thread, and the listener does not take
  /// connections until the first update of a secret that comes over SDS.
  ///
  /// Returns the ID of the subscription and the secret as it is now, in the form that
  /// [`NetworkFilterConfig::on_generic_secret`] gets it, which is empty when the secret is not
  /// known yet. Returns `None` if Envoy cannot subscribe: `sds_secret_config` is malformed, the
  /// bootstrap does not have the static secret, or Envoy cannot subscribe with the `sds_config`.
  fn subscribe_generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)>;

  /// Create a handle with which the module subscribes to generic secrets after the config is
  /// created, such as for the route configurations that come to
  /// [`NetworkFilterConfig::on_route_configuration`], and ends its subscriptions.
  ///
  /// The handle can only be used on the main thread, and only while the config lives: the in-module
  /// config keeps it.
  fn generic_secrets(&self) -> impl EnvoyNetworkFilterConfigSecrets + 'static;

  /// Create a handle with which the module starts gRPC streams and creates timers of the config
  /// on the calling thread, a worker or the main thread. They are not of a connection: they outlive
  /// the connections of the thread, as Envoy's gRPC access loggers keep a stream and a flush timer
  /// for each worker. Their events come to [`NetworkFilterConfig::on_config_grpc_stream_message`],
  /// [`NetworkFilterConfig::on_config_grpc_stream_close`] and
  /// [`NetworkFilterConfig::on_config_thread_timer_fired`] on the thread that made them, never during a call
  /// into the handle.
  ///
  /// The handle can be used on any thread, but only while the config lives: the in-module config
  /// keeps it. A stream or timer is found only on the thread that made it.
  fn threads(&self) -> impl EnvoyNetworkFilterConfigThreads + 'static;
}

/// Starts gRPC streams and creates timers of the Envoy network filter config on the calling thread.
/// [`EnvoyNetworkFilterConfig::threads`] creates it.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterConfigThreads: Send + Sync {
  /// Start a gRPC stream with Envoy's gRPC client for `grpc_service`, a serialized
  /// `envoy.config.core.v3.GrpcService`, to the method `method_name` of the service
  /// `service_full_name`. `retry_policy` is a serialized `envoy.config.core.v3.RetryPolicy` with
  /// which the start of the stream is retried, as the gRPC access loggers'
  /// `grpc_stream_retry_policy` is, or empty for none. A unary call is a stream whose one message
  /// ends it.
  ///
  /// Returns the ID of the stream, or `None` if a configuration is malformed, its client cannot be
  /// created, the stream failed at once, or the config has no threads.
  fn start_grpc_stream(
    &self,
    grpc_service: &[u8],
    service_full_name: &str,
    method_name: &str,
    retry_policy: &[u8],
  ) -> Option<u64>;

  /// Send `message`, serialized, on the stream `stream_id`, ending the module's side of it with
  /// `end_stream`. Returns false if the stream is not an open stream of this thread.
  fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool;

  /// Whether the stream `stream_id` has more to send than its buffer's high watermark. False if it
  /// is not an open stream of this thread.
  fn grpc_stream_is_above_write_buffer_high_watermark(&self, stream_id: u64) -> bool;

  /// Create a timer, disabled. Returns its ID, or `None` if the config has no threads.
  fn new_timer(&self) -> Option<u64>;

  /// Enable the timer `timer_id` to fire after `delay`, or enable it again with a new delay.
  fn enable_timer(&self, timer_id: u64, delay: std::time::Duration);

  /// Increment the counter `id` that the config defined, on any thread, as
  /// [`EnvoyNetworkFilterConfig::increment_counter`] does while the config is created.
  fn increment_counter(&self, id: EnvoyCounterId, value: u64);
}

/// This implements the [`EnvoyNetworkFilterConfigThreads`] trait.
struct EnvoyNetworkFilterConfigThreadsImpl {
  raw: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
}

// Envoy keeps the streams and timers of each thread apart.
unsafe impl Send for EnvoyNetworkFilterConfigThreadsImpl {}
unsafe impl Sync for EnvoyNetworkFilterConfigThreadsImpl {}

impl EnvoyNetworkFilterConfigThreads for EnvoyNetworkFilterConfigThreadsImpl {
  fn start_grpc_stream(
    &self,
    grpc_service: &[u8],
    service_full_name: &str,
    method_name: &str,
    retry_policy: &[u8],
  ) -> Option<u64> {
    let mut stream_id = 0;
    let started = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_start_grpc_stream(
        self.raw,
        bytes_to_module_buffer(grpc_service),
        bytes_to_module_buffer(service_full_name.as_bytes()),
        bytes_to_module_buffer(method_name.as_bytes()),
        bytes_to_module_buffer(retry_policy),
        &mut stream_id,
      )
    };
    started.then_some(stream_id)
  }

  fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_send_grpc_stream_message(
        self.raw,
        stream_id,
        bytes_to_module_buffer(message),
        end_stream,
      )
    }
  }

  fn grpc_stream_is_above_write_buffer_high_watermark(&self, stream_id: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_grpc_stream_above_high_watermark(
        self.raw, stream_id,
      )
    }
  }

  fn new_timer(&self) -> Option<u64> {
    let id =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_config_thread_timer_new(self.raw) };
    (id != 0).then_some(id)
  }

  fn enable_timer(&self, timer_id: u64, delay: std::time::Duration) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_thread_timer_enable(
        self.raw,
        timer_id,
        delay.as_millis().min(u128::from(u64::MAX)) as u64,
      )
    }
  }

  fn increment_counter(&self, id: EnvoyCounterId, value: u64) {
    let EnvoyCounterId(id) = id;
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_increment_counter(
        self.raw, id, value,
      );
    }
  }
}

// Box<dyn EnvoyNetworkFilterConfigThreads> is returned by mockall, so we need to implement
// EnvoyNetworkFilterConfigThreads for it as well.
impl EnvoyNetworkFilterConfigThreads for Box<dyn EnvoyNetworkFilterConfigThreads> {
  fn start_grpc_stream(
    &self,
    grpc_service: &[u8],
    service_full_name: &str,
    method_name: &str,
    retry_policy: &[u8],
  ) -> Option<u64> {
    (**self).start_grpc_stream(grpc_service, service_full_name, method_name, retry_policy)
  }

  fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool {
    (**self).send_grpc_stream_message(stream_id, message, end_stream)
  }

  fn grpc_stream_is_above_write_buffer_high_watermark(&self, stream_id: u64) -> bool {
    (**self).grpc_stream_is_above_write_buffer_high_watermark(stream_id)
  }

  fn new_timer(&self) -> Option<u64> {
    (**self).new_timer()
  }

  fn enable_timer(&self, timer_id: u64, delay: std::time::Duration) {
    (**self).enable_timer(timer_id, delay)
  }

  fn increment_counter(&self, id: EnvoyCounterId, value: u64) {
    (**self).increment_counter(id, value)
  }
}

/// Subscribes to generic secrets on the main thread once the Envoy network filter config is
/// created. [`EnvoyNetworkFilterConfig::generic_secrets`] creates it.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterConfigSecrets: Send + Sync {
  /// Subscribe to a generic secret, as [`EnvoyNetworkFilterConfig::subscribe_generic_secret`]
  /// does, except that the listener does not wait for it: Envoy starts to fetch a secret that comes
  /// over SDS at once. Returns `None` off the main thread.
  fn subscribe(&self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)>;

  /// End the subscription `subscription_id`, whichever way it was made. Its updates stop coming
  /// to [`NetworkFilterConfig::on_generic_secret`]. An ID that is not of a subscription is
  /// ignored, as is a call off the main thread.
  fn unsubscribe(&self, subscription_id: u64);
}

/// This implements the [`EnvoyNetworkFilterConfigSecrets`] trait.
struct EnvoyNetworkFilterConfigSecretsImpl {
  raw: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
}

// Envoy checks that each call is made on the main thread.
unsafe impl Send for EnvoyNetworkFilterConfigSecretsImpl {}
unsafe impl Sync for EnvoyNetworkFilterConfigSecretsImpl {}

impl EnvoyNetworkFilterConfigSecrets for EnvoyNetworkFilterConfigSecretsImpl {
  fn subscribe(&self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)> {
    subscribe_generic_secret(self.raw, sds_secret_config)
  }

  fn unsubscribe(&self, subscription_id: u64) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_unsubscribe_generic_secret(
        self.raw,
        subscription_id,
      );
    }
  }
}

// Box<dyn EnvoyNetworkFilterConfigSecrets> is returned by mockall, so we need to implement
// EnvoyNetworkFilterConfigSecrets for it as well.
impl EnvoyNetworkFilterConfigSecrets for Box<dyn EnvoyNetworkFilterConfigSecrets> {
  fn subscribe(&self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)> {
    (**self).subscribe(sds_secret_config)
  }

  fn unsubscribe(&self, subscription_id: u64) {
    (**self).unsubscribe(subscription_id)
  }
}

/// Subscribes the config `raw` to a generic secret.
fn subscribe_generic_secret(
  raw: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
  sds_secret_config: &[u8],
) -> Option<(u64, Vec<u8>)> {
  let mut secret = abi::envoy_dynamic_module_type_envoy_buffer {
    ptr: std::ptr::null(),
    length: 0,
  };
  let id = unsafe {
    abi::envoy_dynamic_module_callback_network_filter_config_subscribe_generic_secret(
      raw,
      bytes_to_module_buffer(sds_secret_config),
      &mut secret,
    )
  };
  if id == 0 {
    return None;
  }
  let secret = unsafe { EnvoyBuffer::new_from_raw(secret.ptr as *const _, secret.length) };
  Some((id, secret.as_slice().to_vec()))
}

/// The trait that represents the configuration for an Envoy network filter configuration.
/// This has one to one mapping with the [`EnvoyNetworkFilterConfig`] object.
///
/// The object is created when the corresponding Envoy network filter config is created, and it is
/// dropped when the corresponding Envoy network filter config is destroyed. Therefore, the
/// implementation is recommended to implement the [`Drop`] trait to handle the necessary cleanup.
///
/// Implementations must also be `Sync` since they are accessed from worker threads.
pub trait NetworkFilterConfig<ENF: EnvoyNetworkFilter>: Sync {
  /// This is called from a worker thread when a new TCP connection is established.
  fn new_network_filter(&self, _envoy: &mut ENF) -> Box<dyn NetworkFilter<ENF>>;

  /// This is called when the new event is scheduled via the
  /// [`EnvoyNetworkFilterConfigScheduler::commit`] for this [`NetworkFilterConfig`].
  ///
  /// * `event_id` is the ID of the event that was scheduled with
  ///   [`EnvoyNetworkFilterConfigScheduler::commit`] to distinguish multiple scheduled events.
  ///
  /// See [`EnvoyNetworkFilterConfig::new_config_scheduler`] for more details on how to use this.
  fn on_config_scheduled(&self, _event_id: u64) {}

  /// This is called on the main thread when a timer created by
  /// [`EnvoyNetworkFilterConfig::new_timer`] fires.
  ///
  /// * `envoy_config` can be used to interact with the underlying Envoy filter config object, for
  ///   example to emit the metrics defined on it or to create another timer.
  /// * `timer` is a non-owning reference to the timer that fired.
  ///
  /// The timer is one-shot: re-arm it with [`EnvoyNetworkFilterConfigTimer::enable`] for periodic
  /// behavior, or stop it with [`EnvoyNetworkFilterConfigTimer::disable`]. Use
  /// [`EnvoyNetworkFilterConfigTimer::id`] to tell which timer fired when the config owns several.
  /// The default implementation does nothing.
  fn on_config_timer_fired(
    &self,
    _envoy_config: &mut EnvoyNetworkFilterConfigImpl,
    _timer: &dyn EnvoyNetworkFilterConfigTimer,
  ) {
  }

  /// This is called on the main thread with each update of a route configuration subscribed to
  /// with [`EnvoyNetworkFilterConfig::subscribe_route_configuration`].
  ///
  /// * `route_configuration` is the serialized `envoy.config.route.v3.RouteConfiguration`.
  ///
  /// Returns whether the update is accepted. Envoy rejects a refused update to the management
  /// server.
  fn on_route_configuration(
    &self,
    _route_config_name: &str,
    _route_configuration: &[u8],
    _version: &str,
  ) -> bool {
    false
  }

  /// This is called on the main thread with each update of a generic secret subscribed to with
  /// [`EnvoyNetworkFilterConfig::subscribe_generic_secret`].
  ///
  /// * `subscription_id` is the ID of the subscription.
  /// * `secret` is the serialized `envoy.extensions.transport_sockets.tls.v3.GenericSecret`, with
  ///   each of its data sources read into `inline_bytes`.
  fn on_generic_secret(&self, _subscription_id: u64, _secret: &[u8]) {}

  /// This is called with each message of a gRPC stream that the module started with
  /// [`EnvoyNetworkFilterConfigThreads::start_grpc_stream`], on the thread that started it.
  ///
  /// * `stream_id` is the ID of the stream.
  /// * `message` is the serialized message.
  fn on_config_grpc_stream_message(&self, _stream_id: u64, _message: &[u8]) {}

  /// This is called once a gRPC stream that the module started with
  /// [`EnvoyNetworkFilterConfigThreads::start_grpc_stream`] closes from the remote end, fails or
  /// is reset by Envoy, on the thread that started it. It is not called for a stream that the
  /// module resets.
  ///
  /// * `stream_id` is the ID of the stream, which is no longer valid.
  /// * `grpc_status` is the gRPC status of the stream.
  /// * `message` is the gRPC status message.
  fn on_config_grpc_stream_close(&self, _stream_id: u64, _grpc_status: u64, _message: &[u8]) {}

  /// This is called when a timer that the module created with
  /// [`EnvoyNetworkFilterConfigThreads::new_timer`] fires, on the thread that created it.
  fn on_config_thread_timer_fired(&self, _timer_id: u64) {}
}

/// The trait that corresponds to an Envoy network filter for each TCP connection
/// created via the [`NetworkFilterConfig::new_network_filter`] method.
///
/// All the event hooks are called on the same thread as the one that the [`NetworkFilter`] is
/// created via the [`NetworkFilterConfig::new_network_filter`] method.
///
/// Every hook takes `&self`, since Envoy can call a hook again on the same filter while an
/// earlier hook is still running. [`EnvoyNetworkFilter::close`] with an aborting close type
/// raises the connection event before it returns, so it reaches [`NetworkFilter::on_event`] from
/// inside the calling hook. [`EnvoyNetworkFilter::write`] runs the write filter chain from the
/// first filter, so it reaches [`NetworkFilter::on_write`] the same way, and a write that crosses
/// the high watermark reaches
/// [`NetworkFilter::on_above_write_buffer_high_watermark`] as well, as
/// [`EnvoyNetworkFilter::inject_write_data`] can. Starting secure transport writes the buffered
/// clear-text bytes first, which can run the watermark hooks or close the connection and run
/// [`NetworkFilter::on_event`]. [`EnvoyNetworkFilter::set_buffer_limits`] can also run a watermark
/// hook before returning, and [`EnvoyNetworkFilter::close_with_details`] can run `on_event` when
/// it closes the connection immediately. A module keeps the state that its hooks change in a
/// [`Cell`](std::cell::Cell) or a [`RefCell`](std::cell::RefCell), and holds no borrow of that
/// state across any call that can re-enter the filter, including these connection methods, so a
/// nested hook does not find it borrowed. A conflicting `RefCell` borrow panics. The default FFI
/// trampolines log panics and return `StopIteration` for status hooks; they do not close the
/// connection. The opt-in [`CatchUnwind`](crate::CatchUnwind) wrapper also poisons the filter and
/// closes the connection for panics during status hooks, [`NetworkFilter::on_http_callout_done`],
/// [`NetworkFilter::on_scheduled`], [`NetworkFilter::on_timer_fired`] and
/// [`NetworkFilter::on_write_buffer_drained`], including panics caught by a nested hook while any
/// of these callbacks runs. Panics in watermark hooks or [`NetworkFilter::on_event`] while the
/// connection is open schedule a close through the wrapper's own [`NetworkFilter::on_scheduled`]
/// hook, so the connection closes even if no later data-path hook runs. Panic closes use `Abort`
/// and discard buffered output rather than waiting for the peer to drain it. An enclosing callback
/// that closes the connection, or a connection-close event, cancels the pending close.
pub trait NetworkFilter<ENF: EnvoyNetworkFilter> {
  /// This is called when a new TCP connection is established.
  ///
  /// This must return [`abi::envoy_dynamic_module_type_on_network_filter_data_status`] to
  /// indicate the status of the new connection processing.
  fn on_new_connection(
    &self,
    _envoy_filter: &mut ENF,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    abi::envoy_dynamic_module_type_on_network_filter_data_status::Continue
  }

  /// This is called when data is read from the connection (downstream -> upstream direction).
  ///
  /// The `data_length` is the total length of the read data buffer.
  /// The `end_stream` indicates whether this is the last data (half-close from downstream).
  ///
  /// This must return [`abi::envoy_dynamic_module_type_on_network_filter_data_status`] to
  /// indicate the status of the read data processing.
  fn on_read(
    &self,
    _envoy_filter: &mut ENF,
    _data_length: usize,
    _end_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    abi::envoy_dynamic_module_type_on_network_filter_data_status::Continue
  }

  /// This is called when data is to be written to the connection (upstream -> downstream
  /// direction).
  ///
  /// The `data_length` is the total length of the write data buffer.
  /// The `end_stream` indicates whether this is the last data.
  ///
  /// This must return [`abi::envoy_dynamic_module_type_on_network_filter_data_status`] to
  /// indicate the status of the write data processing.
  fn on_write(
    &self,
    _envoy_filter: &mut ENF,
    _data_length: usize,
    _end_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    abi::envoy_dynamic_module_type_on_network_filter_data_status::Continue
  }

  /// This is called when a connection event occurs.
  fn on_event(
    &self,
    _envoy_filter: &mut ENF,
    _event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
  }

  /// This is called when an HTTP callout response is received. Envoy reports a failure of a
  /// callout in flight from a later callback on the same thread.
  ///
  /// @param _callout_id is the ID of the callout returned by send_http_callout.
  /// @param _result is the result of the callout.
  /// @param _headers is the headers of the response. Empty if the callout failed.
  /// @param _body_chunks is the body chunks of the response. Empty if the callout failed.
  fn on_http_callout_done(
    &self,
    _envoy_filter: &mut ENF,
    _callout_id: u64,
    _result: abi::envoy_dynamic_module_type_http_callout_result,
    _headers: Vec<(EnvoyBuffer, EnvoyBuffer)>,
    _body_chunks: Vec<EnvoyBuffer>,
  ) {
  }

  /// This is called when the network filter is destroyed for each TCP connection.
  fn on_destroy(&self, _envoy_filter: &mut ENF) {}

  /// This is called when an event is scheduled via the [`EnvoyNetworkFilterScheduler::commit`]
  /// for this [`NetworkFilter`].
  ///
  /// * `event_id` is the ID of the event that was scheduled with
  ///   [`EnvoyNetworkFilterScheduler::commit`] to distinguish multiple scheduled events.
  ///
  /// See [`EnvoyNetworkFilter::new_scheduler`] for more details on how to use this.
  fn on_scheduled(&self, _envoy_filter: &mut ENF, _event_id: u64) {}

  /// This is called when the write buffer for the connection goes over its high watermark.
  /// This can be used to implement flow control by disabling reads when the write buffer is full.
  ///
  /// A typical implementation would call `envoy_filter.read_disable(true)` to stop reading
  /// from the downstream connection until the write buffer drains.
  fn on_above_write_buffer_high_watermark(&self, _envoy_filter: &mut ENF) {}

  /// This is called when the write buffer for the connection goes from over its high watermark
  /// to under its low watermark. This can be used to re-enable reads after flow control was
  /// applied.
  ///
  /// A typical implementation would call `envoy_filter.read_disable(false)` to resume reading
  /// from the downstream connection.
  fn on_below_write_buffer_low_watermark(&self, _envoy_filter: &mut ENF) {}

  /// This is called after a write to the transport socket leaves the connection's own write
  /// buffer empty, once [`EnvoyNetworkFilter::enable_write_buffer_drained_events`] has been called.
  /// Bytes a write filter is still holding are not in that buffer.
  ///
  /// Envoy delivers it on the worker thread from its event loop, after the write and any callback
  /// it ran inside have returned, so it never runs inside another callback of this filter. A
  /// flush from [`EnvoyNetworkFilter::start_downstream_secure_transport`] called in
  /// [`NetworkFilter::on_read`], for example, raises it only after `on_read` returns. Writes that
  /// empty the buffer before it runs raise it once.
  ///
  /// It is called only if, when it runs, the buffer is still empty and the connection is still
  /// open. So it isn't called once the connection is closing or closed (a flushing or no-flush
  /// close, a transport socket close or a peer reset), once both directions have ended, or while
  /// bytes written in the meantime are still buffered.
  ///
  /// Whether both directions have ended is judged from the end of stream this filter sees. If a
  /// read filter ahead of it stops iteration on the read that ends the stream, it can still be
  /// called once just before the connection closes.
  fn on_write_buffer_drained(&self, _envoy_filter: &mut ENF) {}

  /// This is called when a timer created by [`EnvoyNetworkFilter::new_timer`] fires. It runs on the
  /// connection's worker thread.
  ///
  /// The timer is one-shot: re-arm it with [`EnvoyNetworkFilterTimer::enable`] for periodic
  /// behavior, or stop it with [`EnvoyNetworkFilterTimer::disable`]. Use
  /// [`EnvoyNetworkFilterTimer::id`] to tell which timer fired when the filter owns several. The
  /// default implementation does nothing.
  fn on_timer_fired(&self, _envoy_filter: &mut ENF, _timer: &dyn EnvoyNetworkFilterTimer) {}

  /// This is called once when the connection is told that it is being drained, as when its
  /// listener or filter chain drains. The connection stays open: the filter decides when to close
  /// it, for example with [`EnvoyNetworkFilter::should_drain_close`] and
  /// [`EnvoyNetworkFilter::get_proactive_drain_delay`]. This can be called before
  /// [`NetworkFilter::on_new_connection`], so the filter should only record the drain or schedule
  /// work for later.
  fn on_drain(&self, _envoy_filter: &mut ENF) {}

  /// This is called when an upstream connection that [`EnvoyNetworkFilter::upstream_connect`]
  /// returned as [`UpstreamConnectResult::Pending`] is ready.
  fn on_upstream_ready(&self, _envoy_filter: &mut ENF, _connection_id: u64) {}

  /// This is called when the connection pool fails to provide an upstream connection that
  /// [`EnvoyNetworkFilter::upstream_connect`] returned as [`UpstreamConnectResult::Pending`]. The
  /// connection ID is no longer valid. `transport_failure_reason` describes a connection failure,
  /// for example "delayed connect error: Connection refused", and may be empty.
  fn on_upstream_failure(
    &self,
    _envoy_filter: &mut ENF,
    _connection_id: u64,
    _reason: abi::envoy_dynamic_module_type_network_filter_upstream_failure_reason,
    _transport_failure_reason: EnvoyBuffer,
  ) {
  }

  /// This is called when data is read from an upstream connection. Envoy drains the data when
  /// this returns.
  fn on_upstream_data(
    &self,
    _envoy_filter: &mut ENF,
    _connection_id: u64,
    _data: &[EnvoyBuffer],
    _end_stream: bool,
  ) {
  }

  /// This is called when an upstream connection closes, unless the module closed or released it.
  /// The connection ID is no longer valid.
  fn on_upstream_close(
    &self,
    _envoy_filter: &mut ENF,
    _connection_id: u64,
    _event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
  }

  /// This is called when the write buffer of a ready upstream connection goes over its high
  /// watermark, which can happen while the filter writes to it. A typical implementation stops
  /// reading from the downstream connection until
  /// [`NetworkFilter::on_upstream_below_write_buffer_low_watermark`] is called for the connection.
  fn on_upstream_above_write_buffer_high_watermark(
    &self,
    _envoy_filter: &mut ENF,
    _connection_id: u64,
  ) {
  }

  /// This is called when the write buffer of a ready upstream connection that went over its high
  /// watermark drains below its low watermark.
  fn on_upstream_below_write_buffer_low_watermark(
    &self,
    _envoy_filter: &mut ENF,
    _connection_id: u64,
  ) {
  }
}

/// How an upstream connection is obtained: how the load balancer picks the host, as the router's
/// load balancer context does for a request and its retries, and which of the cluster's connection
/// pools is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamConnectOptions {
  /// The hash key for the load balancers that hash, such as ring hash and Maglev.
  pub hash_key: Option<u64>,
  /// The IDs of the hosts to pick another host instead of, as [`UpstreamHost::id`] gives them.
  pub skipped_host_ids: Vec<u64>,
  /// Whether to pick another host instead of a canary host.
  pub skip_canary_hosts: bool,
  /// How many more times the load balancer may pick a host after picking one to skip. It keeps the
  /// last one it picks.
  pub host_selection_retry_count: u32,
  /// The metadata the subset load balancer matches hosts with, as a serialized
  /// `google.protobuf.Struct` such as a route's `metadata_match` has under `envoy.lb`. The
  /// `envoy.lb` metadata of the downstream connection's dynamic metadata merges over it.
  pub metadata_match: Option<Vec<u8>>,
  /// Whether to use the cluster's high priority connection pool and circuit breakers.
  pub high_priority: bool,
  /// More metadata like `metadata_match` that merges over the downstream connection's, as the
  /// `envoy.lb` metadata of a request's dynamic metadata does in the router.
  pub request_metadata_match: Option<Vec<u8>>,
  /// The address of the host to pick, such as `10.0.0.1:80`, before the load balancer would pick
  /// one, as a request's upstream override host is picked.
  pub override_host: Option<String>,
  /// Whether no host is picked if `override_host` is not one of the cluster's healthy hosts,
  /// rather than one the load balancer picks.
  pub override_host_strict: bool,
  /// Whether the connection is half closed rather than closed when the upstream ends its side.
  /// The end of stream then comes with the data, and the connection closes once the module ends
  /// its side too.
  pub half_close: bool,
  /// The server name (SNI) the upstream TLS handshake sends, as the router's `auto_sni` sets it.
  pub server_name: Option<String>,
  /// The subject alternative names, comma separated, the upstream certificate is verified against,
  /// as the router's `auto_san_validation` or a request's
  /// `envoy.network.upstream_subject_alt_names` filter state sets them.
  pub verify_san: Option<String>,
  /// The ALPN protocols, comma separated, such as `h2`, that the upstream TLS handshake offers
  /// unless the cluster's TLS context sets its own. They also tell connection pools apart.
  pub alpn: Option<&'static str>,
  /// The retry priority that determines the priority load the load balancer picks a host with,
  /// as [`EnvoyNetworkFilter::new_retry_priority`] returned it. The router has the retry priority
  /// of a request determine the load for its retries only.
  pub retry_priority_id: Option<u64>,
}

impl Default for UpstreamConnectOptions {
  fn default() -> Self {
    Self {
      hash_key: None,
      skipped_host_ids: Vec::new(),
      skip_canary_hosts: false,
      host_selection_retry_count: 1,
      metadata_match: None,
      high_priority: false,
      request_metadata_match: None,
      override_host: None,
      override_host_strict: false,
      half_close: false,
      server_name: None,
      verify_san: None,
      alpn: None,
      retry_priority_id: None,
    }
  }
}

fn optional_module_buffer(b: Option<&[u8]>) -> abi::envoy_dynamic_module_type_module_buffer {
  b.map_or(
    abi::envoy_dynamic_module_type_module_buffer {
      ptr: std::ptr::null(),
      length: 0,
    },
    bytes_to_module_buffer,
  )
}

/// What a cluster's `upstream_http_protocol_options` ask the router to do for each request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterUpstreamHttpProtocolOptions {
  pub auto_sni: bool,
  pub auto_san_validation: bool,
  /// The header whose value, if the request has it, replaces the authority for the server name.
  pub override_auto_sni_header: String,
  /// The `max_stream_duration` of the cluster's common HTTP protocol options in milliseconds, 0 if
  /// it is not set.
  pub max_stream_duration_ms: u64,
}

/// The versions of HTTP a cluster picks for a request, most preferred first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamHttpProtocols {
  protocols: [abi::envoy_dynamic_module_type_http_protocol; 4],
  len: usize,
}

impl std::ops::Deref for UpstreamHttpProtocols {
  type Target = [abi::envoy_dynamic_module_type_http_protocol];

  fn deref(&self) -> &Self::Target {
    &self.protocols[.. self.len]
  }
}

/// State attached to a ready upstream connection, which stays with it in the pool for the filter
/// that gets the connection next.
pub enum UpstreamState {
  /// State the connection owns, dropped with the connection if no filter takes it back.
  Owned(Box<dyn std::any::Any>),
  /// State that outlives every connection, such as a mark of what a connection carried, which
  /// takes no allocation to attach: `&MARK` for `static MARK: &(dyn Any + Send + Sync) = &Mark;`.
  Static(&'static &'static (dyn std::any::Any + Send + Sync)),
}

impl UpstreamState {
  /// The state as `T`, if it is one.
  pub fn downcast_ref<T: std::any::Any>(&self) -> Option<&T> {
    match self {
      UpstreamState::Owned(state) => state.downcast_ref(),
      UpstreamState::Static(state) => state.downcast_ref(),
    }
  }
}

/// The low bit of the pointer that tells static state, which is aligned as a reference, from a
/// box.
const STATIC_UPSTREAM_STATE: usize = 1;

fn upstream_state_into_raw(
  state: UpstreamState,
) -> abi::envoy_dynamic_module_type_network_filter_upstream_state_module_ptr {
  match state {
    UpstreamState::Owned(state) => Box::into_raw(Box::new(state)).cast(),
    UpstreamState::Static(state) => std::ptr::from_ref(state)
      .cast_mut()
      .cast::<std::ffi::c_void>()
      .wrapping_byte_add(STATIC_UPSTREAM_STATE),
  }
}

/// # Safety
/// `state` must come from `upstream_state_into_raw`, once.
unsafe fn upstream_state_from_raw(
  state: abi::envoy_dynamic_module_type_network_filter_upstream_state_module_ptr,
) -> UpstreamState {
  if state as usize & STATIC_UPSTREAM_STATE != 0 {
    let state = state.wrapping_byte_sub(STATIC_UPSTREAM_STATE);
    UpstreamState::Static(unsafe { &*(state as *const &'static (dyn std::any::Any + Send + Sync)) })
  } else {
    UpstreamState::Owned(*unsafe { Box::from_raw(state as *mut Box<dyn std::any::Any>) })
  }
}

/// A span that a network filter started, with [`EnvoyNetworkFilter::start_span`] or
/// [`EnvoyNetworkFilter::span_spawn_child`]. It is finished, and reported if it is sampled, when it
/// is dropped, which must happen on the worker thread.
#[derive(Debug)]
pub struct NetworkSpan(std::ptr::NonNull<std::ffi::c_void>);

impl NetworkSpan {
  fn raw(&self) -> abi::envoy_dynamic_module_type_span_envoy_ptr {
    self.0.as_ptr()
  }

  fn read(
    &self,
    get: impl FnOnce(&mut abi::envoy_dynamic_module_type_envoy_buffer) -> bool,
  ) -> Option<String> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    get(&mut result).then(|| envoy_buffer_to_string(&result))
  }

  /// Name the operation of the span.
  pub fn set_operation(&self, operation: &str) {
    unsafe {
      abi::envoy_dynamic_module_callback_http_span_set_operation(
        self.raw(),
        str_to_module_buffer(operation),
      )
    }
  }

  /// Set a tag of the span to a value, given as a string, of a type. Tracers that only have tags
  /// of strings keep the value as the string.
  pub fn set_tag(
    &self,
    name: &str,
    value: &[u8],
    value_type: abi::envoy_dynamic_module_type_span_tag_type,
  ) {
    unsafe {
      abi::envoy_dynamic_module_callback_http_span_set_typed_tag(
        self.raw(),
        str_to_module_buffer(name),
        bytes_to_module_buffer(value),
        value_type,
      )
    }
  }

  /// Change whether the span is sampled, as the HTTP connection manager does when the route of a
  /// request changes its tracing decision and the span follows the local decision.
  pub fn set_sampled(&self, sampled: bool) {
    unsafe { abi::envoy_dynamic_module_callback_http_span_set_sampled(self.raw(), sampled) }
  }

  /// Whether the span follows the tracing decision it was started with, instead of one that came
  /// with the trace context of the request.
  pub fn use_local_decision(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_http_span_use_local_decision(self.raw()) }
  }

  /// Have the span stop following the tracing decision it was started with, so that a decision set
  /// with [`NetworkSpan::set_sampled`] is kept. A tracer that does not support this does nothing.
  pub fn disable_local_decision(&self) {
    unsafe { abi::envoy_dynamic_module_callback_http_span_disable_local_decision(self.raw()) }
  }

  /// Whether the span is reported once it is finished, so that it is worth setting its tags.
  pub fn is_sampled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_http_span_is_sampled(self.raw()) }
  }

  /// The value of the span's baggage for `key`, which the span or one of its parents set.
  pub fn baggage(&self, key: &str) -> Option<String> {
    self.read(|result| unsafe {
      abi::envoy_dynamic_module_callback_http_span_get_baggage(
        self.raw(),
        str_to_module_buffer(key),
        result,
      )
    })
  }

  /// Set a value of the span's baggage, which its child spans see.
  pub fn set_baggage(&self, key: &str, value: &str) {
    unsafe {
      abi::envoy_dynamic_module_callback_http_span_set_baggage(
        self.raw(),
        str_to_module_buffer(key),
        str_to_module_buffer(value),
      )
    }
  }

  /// The span's trace ID, as the tracer writes it.
  pub fn trace_id(&self) -> Option<String> {
    self.read(|result| unsafe {
      abi::envoy_dynamic_module_callback_http_span_get_trace_id(self.raw(), result)
    })
  }

  /// The ID that the tracer gave the span, as the tracer writes it.
  pub fn span_id(&self) -> Option<String> {
    self.read(|result| unsafe {
      abi::envoy_dynamic_module_callback_http_span_get_span_id(self.raw(), result)
    })
  }
}

impl Drop for NetworkSpan {
  fn drop(&mut self) {
    unsafe { abi::envoy_dynamic_module_callback_http_child_span_finish(self.raw()) }
  }
}

/// One unit of a resource of a cluster that its circuit breakers limit, given back on drop. See
/// [`EnvoyNetworkFilter::cluster_resource_acquire`].
#[derive(Debug)]
pub struct ClusterResource(std::ptr::NonNull<std::ffi::c_void>);

// The release only does atomic operations, from any thread.
unsafe impl Send for ClusterResource {}

impl Drop for ClusterResource {
  fn drop(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_resource_release(self.0.as_ptr())
    }
  }
}

/// Bytes Envoy read that the module took without a copy, with
/// [`EnvoyNetworkFilter::take_read_slices`]. They
/// stay where they are until the slice is dropped, which gives them back to Envoy and must happen
/// on the worker thread.
#[repr(transparent)]
pub struct EnvoySlice(abi::envoy_dynamic_module_type_network_slice);

impl EnvoySlice {
  pub fn as_slice(&self) -> &[u8] {
    if self.0.data.length == 0 {
      return &[];
    }
    // SAFETY: Envoy keeps the bytes where they are, unchanged, until the slice is released.
    unsafe { std::slice::from_raw_parts(self.0.data.ptr as *const u8, self.0.data.length) }
  }
}

impl AsRef<[u8]> for EnvoySlice {
  fn as_ref(&self) -> &[u8] {
    self.as_slice()
  }
}

impl std::fmt::Debug for EnvoySlice {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("EnvoySlice")
      .field("len", &self.0.data.length)
      .finish()
  }
}

impl Drop for EnvoySlice {
  fn drop(&mut self) {
    unsafe { abi::envoy_dynamic_module_callback_network_slice_release(self.0.handle) }
  }
}

/// Appends to `slices` what `take` stores, as many at a time as there is room for, until it stores
/// none or fewer than it had room for.
fn take_slices(
  slices: &mut Vec<EnvoySlice>,
  mut take: impl FnMut(*mut abi::envoy_dynamic_module_type_network_slice, usize) -> usize,
) {
  loop {
    slices.reserve(4);
    let spare = slices.spare_capacity_mut();
    let room = spare.len();
    // `EnvoySlice` is a transparent wrapper of the ABI type, so Envoy stores them in place.
    let taken = take(spare.as_mut_ptr().cast(), room).min(room);
    // SAFETY: Envoy initialized the first `taken` of the spare slots.
    unsafe { slices.set_len(slices.len() + taken) };
    if taken < room {
      return;
    }
  }
}

/// The host of an upstream connection. See [`EnvoyNetworkFilter::upstream_host`].
#[derive(Debug, Clone, Copy)]
pub struct UpstreamHost<'a> {
  /// The address as Envoy formats it, such as `10.0.0.1:80`.
  pub address: EnvoyBuffer<'a>,
  /// The hostname, empty if the host has none.
  pub hostname: EnvoyBuffer<'a>,
  /// An ID of the host, unique among the hosts that exist, for
  /// [`UpstreamConnectOptions::skipped_host_ids`].
  pub id: u64,
  /// Whether the host takes connections over TLS: whether its transport socket factory has an SSL
  /// context, which the router goes by for the HTTP connection manager's
  /// `scheme_header_transformation.match_upstream`.
  pub tls: bool,
}

/// The result of [`EnvoyNetworkFilter::upstream_connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamConnectResult {
  /// The connection with this ID is ready to use. [`NetworkFilter::on_upstream_ready`] is not
  /// called for it.
  Ready(u64),
  /// The connection with this ID is being established. [`NetworkFilter::on_upstream_ready`] or
  /// [`NetworkFilter::on_upstream_failure`] follows.
  Pending(u64),
  /// There is no cluster with the given name.
  ClusterNotFound,
  /// The cluster has no host to connect to.
  NoHealthyUpstream,
  /// The connection pool failed right away. [`NetworkFilter::on_upstream_failure`] is not called.
  Failed(abi::envoy_dynamic_module_type_network_filter_upstream_failure_reason),
}

/// The trait that represents the Envoy network filter.
/// This is used in [`NetworkFilter`] to interact with the underlying Envoy network filter object.
#[cfg_attr(any(test, feature = "mock"), automock)]
#[allow(clippy::needless_lifetimes)] // Explicit lifetime specifiers are needed for mockall.
pub trait EnvoyNetworkFilter {
  /// Get the read buffer chunks. This is valid after the first on_read callback for the lifetime
  /// of the connection.
  fn get_read_buffer_chunks<'a>(&'a mut self) -> (Vec<EnvoyBuffer<'a>>, usize);

  /// Like [`EnvoyNetworkFilter::get_read_buffer_chunks`], but into the front of `chunks` instead
  /// of a new vector, so that a read takes no allocation: the number of chunks and their total
  /// length, or `None`, with `chunks` as it was, if there are more chunks than `chunks` holds.
  fn get_read_buffer_chunks_into<'a>(
    &'a mut self,
    chunks: &mut [EnvoyBuffer<'a>],
  ) -> Option<(usize, usize)>;

  /// Get the write buffer chunks. This is valid after the first on_write callback for the lifetime
  /// of the connection.
  fn get_write_buffer_chunks<'a>(&'a mut self) -> (Vec<EnvoyBuffer<'a>>, usize);

  /// Drain bytes from the beginning of the read buffer.
  fn drain_read_buffer(&mut self, length: usize);

  /// Drain bytes from the beginning of the write buffer.
  fn drain_write_buffer(&mut self, length: usize);

  /// Prepend data to the beginning of the read buffer.
  fn prepend_read_buffer(&mut self, data: &[u8]);

  /// Append data to the end of the read buffer.
  fn append_read_buffer(&mut self, data: &[u8]);

  /// Prepend data to the beginning of the write buffer.
  fn prepend_write_buffer(&mut self, data: &[u8]);

  /// Append data to the end of the write buffer.
  fn append_write_buffer(&mut self, data: &[u8]);

  /// Write data directly to the connection (downstream).
  fn write(&mut self, data: &[u8], end_stream: bool);

  /// Inject data into the read filter chain (after this filter).
  fn inject_read_data(&mut self, data: &[u8], end_stream: bool);

  /// Inject data into the write filter chain (after this filter).
  fn inject_write_data(&mut self, data: &[u8], end_stream: bool);

  /// Write the pieces `data` points to, one after the other, to the downstream connection's write
  /// filter chain, as [`EnvoyNetworkFilter::inject_write_data`] does, for `connection_id` 0, or to
  /// a ready upstream connection. If `release` is `None`, Envoy copies every piece and the read is
  /// left as it is; [`EnvoyNetworkFilter::write_to`] writes one piece so. Otherwise Envoy copies
  /// only what it has to. A piece that lies in the data being read, the read buffer during
  /// [`NetworkFilter::on_read`] or the data of [`NetworkFilter::on_upstream_data`] during that
  /// hook, moves out of the read after what comes before it is drained, and the read keeps what
  /// comes after the last piece in it; such a piece lies in one of the read's chunks, after the
  /// pieces in the read before it. Envoy refers to the other pieces, the module's, until the
  /// connection has written them all, then calls `release(ctx)` once, on the worker thread,
  /// possibly after the connection or this filter is gone; `release` must not call into Envoy, and
  /// is called before this returns if Envoy refers to none of them. A piece shorter than 512 bytes
  /// is copied either way, as Envoy's buffers copy a short slice that moves into them. Empty pieces
  /// are skipped, and all may be with `end_stream`, which half closes an upstream connection.
  /// Returns false, changing nothing and leaving `release` uncalled, if the connection cannot be
  /// written, the pieces are out of place, or there is nothing to write and the stream does not
  /// end.
  ///
  /// # Safety
  /// With a `release`, the module's pieces must stay valid and unchanged until it is called, and
  /// nothing may refer to the bytes of the read before the last piece moved once this returns.
  unsafe fn write_pieces(
    &mut self,
    connection_id: u64,
    data: &[abi::envoy_dynamic_module_type_module_buffer],
    release: Option<unsafe extern "C" fn(*mut std::ffi::c_void)>,
    ctx: *mut std::ffi::c_void,
    end_stream: bool,
  ) -> bool;

  /// Write a copy of `data`, wherever it lies, as [`EnvoyNetworkFilter::write_pieces`] writes: to
  /// the downstream connection's write filter chain for `connection_id` 0, or to a ready upstream
  /// connection. `end_stream` half closes an upstream connection after the data, which may be
  /// empty. Returns false if the connection cannot be written, or `data` is empty and the stream
  /// does not end.
  fn write_to(&mut self, connection_id: u64, data: &[u8], end_stream: bool) -> bool;

  /// Take the bytes read from a connection without copying them, appending to `slices` one slice
  /// for each chunk, in the same order and at the same address: for `connection_id` 0, the read
  /// buffer, which this leaves empty, as [`EnvoyNetworkFilter::get_read_buffer_chunks`] gives it;
  /// for an upstream connection, its data during [`NetworkFilter::on_upstream_data`] for it.
  /// Appends nothing for an upstream connection outside of its hook.
  fn take_read_slices(&mut self, connection_id: u64, slices: &mut Vec<EnvoySlice>);

  /// Continue reading after returning StopIteration.
  fn continue_reading(&mut self);

  /// Close the connection.
  fn close(&mut self, close_type: abi::envoy_dynamic_module_type_network_connection_close_type);

  /// Set how long a close with
  /// [`abi::envoy_dynamic_module_type_network_connection_close_type::FlushWriteAndDelay`] waits,
  /// after the pending data is written, for the peer to close the connection first. Zero, the
  /// default, makes it the same as `FlushWrite`.
  fn set_delayed_close_timeout(&mut self, timeout: std::time::Duration);

  /// Whether the connection should be drained and closed now, as the HTTP connection manager asks
  /// for each response: while the server fails health checks, or once the connection is being
  /// drained, under the gradual drain strategy with a probability that grows from zero to one over
  /// the first `ramp_factor` of the drain time.
  fn should_drain_close(&mut self, ramp_factor: f64) -> bool;

  /// Whether the server fails its health checks: after `POST /healthcheck/fail` on the admin
  /// interface, until `POST /healthcheck/ok`. It is what the health check HTTP filter answers
  /// health checks by.
  fn is_health_check_failed(&mut self) -> bool;

  /// How long from now to wait before draining a connection that is being drained, picked at
  /// random over the window from `window_start_factor` of the drain time to `grace_period` before
  /// its end. Zero when the connection is not being drained, was told after the window opened, or
  /// the window is empty.
  fn get_proactive_drain_delay(
    &mut self,
    grace_period: std::time::Duration,
    window_start_factor: f64,
  ) -> std::time::Duration;

  /// The state of the overload action `name` of the overload manager, from 0 when it is inactive to
  /// 1 when it is saturated, as the HTTP connection manager reads
  /// `envoy.overload_actions.stop_accepting_requests` and
  /// `envoy.overload_actions.disable_http_keepalive` for each request. It is 0 for an unknown
  /// action and when the listener bypasses the overload manager.
  fn get_overload_action_state(&mut self, name: &str) -> f64;

  /// Get the unique connection ID.
  fn get_connection_id(&self) -> u64;

  /// Get the remote (client) address and port.
  fn get_remote_address(&self) -> (String, u32);

  /// Get the local address and port.
  fn get_local_address(&self) -> (String, u32);

  /// Check if the connection uses SSL/TLS.
  fn is_ssl(&self) -> bool;

  /// Disable or enable connection close handling for this filter.
  fn disable_close(&mut self, disabled: bool);

  /// Close the connection with termination details.
  fn close_with_details(
    &mut self,
    close_type: abi::envoy_dynamic_module_type_network_connection_close_type,
    details: &str,
  );

  /// Get the requested server name (SNI).
  /// Returns None if SNI is not available.
  fn get_requested_server_name<'a>(&'a self) -> Option<EnvoyBuffer<'a>>;

  /// Get the value of the attribute with the given ID as a string.
  ///
  /// If the attribute is not found, not supported or is the wrong type, this returns `None`.
  fn get_attribute_string<'a>(
    &'a self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<EnvoyBuffer<'a>>;

  /// Get the value of the attribute with the given ID as an integer.
  ///
  /// If the attribute is not found, not supported or is the wrong type, this returns `None`.
  fn get_attribute_int(
    &self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<i64>;

  /// Get the value of the attribute with the given ID as a boolean.
  ///
  /// If the attribute is not found, not supported or is the wrong type, this returns `None`.
  fn get_attribute_bool(
    &self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<bool>;

  /// Get the direct remote (client) address and port without considering proxy protocol.
  /// Returns None if the address is not available or not an IP address.
  fn get_direct_remote_address<'a>(&'a self) -> Option<(EnvoyBuffer<'a>, u32)>;

  /// Get the local address and port the connection was accepted on, before a listener filter
  /// such as the PROXY protocol filter restored another, or None if it is not available or not an
  /// IP address; and whether a listener filter restored the local address.
  fn get_direct_local_address<'a>(&'a self) -> (Option<(EnvoyBuffer<'a>, u32)>, bool);

  /// Store the connection's remote and local addresses in its filter state as its PROXY protocol
  /// data, which an upstream PROXY protocol transport socket sends, as the HTTP connection manager
  /// does with `add_proxy_protocol_connection_state`.
  /// Returns false if the filter state already had the data.
  fn add_proxy_protocol_connection_state(&mut self) -> bool;

  /// Get the SSL URI SANs from the peer certificate.
  /// Returns an empty vector if the connection is not SSL or no URI SANs are present.
  fn get_ssl_uri_sans<'a>(&'a self) -> Vec<EnvoyBuffer<'a>>;

  /// Get the SSL DNS SANs from the peer certificate.
  /// Returns an empty vector if the connection is not SSL or no DNS SANs are present.
  fn get_ssl_dns_sans<'a>(&'a self) -> Vec<EnvoyBuffer<'a>>;

  /// Get the SSL subject from the peer certificate.
  /// Returns None if the connection is not SSL or subject is not available.
  fn get_ssl_subject<'a>(&'a self) -> Option<EnvoyBuffer<'a>>;

  /// Get the SSL issuer from the peer certificate.
  /// Returns None if the connection is not SSL or issuer is not available.
  fn get_ssl_issuer<'a>(&'a self) -> Option<EnvoyBuffer<'a>>;

  /// Get the PEM encoded certificates of the peer certificate chain, the peer certificate first.
  /// Returns an empty vector if the connection is not SSL or the peer presented no certificate.
  fn get_ssl_peer_certificate_chain<'a>(&'a self) -> Vec<EnvoyBuffer<'a>>;

  /// Get the SSL URI SANs from the local certificate.
  /// Returns an empty vector if the connection is not SSL or no URI SANs are present.
  fn get_ssl_local_uri_sans<'a>(&'a self) -> Vec<EnvoyBuffer<'a>>;

  /// Set the filter state with the given key and byte value.
  /// Returns true if the operation is successful.
  fn set_filter_state_bytes(&mut self, key: &[u8], value: &[u8]) -> bool;

  /// Get the filter state bytes with the given key.
  /// Returns None if the filter state is not found.
  fn get_filter_state_bytes<'a>(&'a self, key: &[u8]) -> Option<EnvoyBuffer<'a>>;

  /// Set a typed filter state value with the given key. The value is deserialized by a
  /// registered `StreamInfo::FilterState::ObjectFactory` on the Envoy side. This is useful for
  /// setting filter state objects that other Envoy filters expect to read as specific C++ types
  /// (e.g., `PerConnectionCluster` used by TCP Proxy).
  ///
  /// Returns true if the operation is successful. This can fail if no ObjectFactory is registered
  /// for the key, if deserialization fails, or if the key already exists and is read-only.
  fn set_filter_state_typed(&mut self, key: &[u8], value: &[u8]) -> bool;

  /// Get the serialized value of a typed filter state object with the given key. The object must
  /// support `serializeAsString()` on the Envoy side.
  ///
  /// Returns None if the key does not exist, the object does not support serialization, or the
  /// filter state is not accessible.
  fn get_filter_state_typed<'a>(&'a self, key: &[u8]) -> Option<EnvoyBuffer<'a>>;

  /// Set the string-typed dynamic metadata value with the given namespace and key value.
  fn set_dynamic_metadata_string(&mut self, namespace: &str, key: &str, value: &str);

  /// Set the dynamic metadata value with the given namespace and key to raw bytes.
  ///
  /// The bytes are stored as the metadata value as is, so non-UTF-8 values are preserved. Read
  /// them back with [`Self::get_dynamic_metadata_string`].
  fn set_dynamic_metadata_bytes(&mut self, namespace: &str, key: &str, value: &[u8]);

  /// Set multiple string-typed dynamic metadata entries under `namespace` in a single call.
  ///
  /// Equivalent to calling [`Self::set_dynamic_metadata_string`] once per entry but resolves the
  /// namespace and merges into the metadata struct only once. Existing entries with the same key
  /// are overwritten. Within `entries`, a later entry overwrites an earlier one with the same key.
  /// An empty `entries` is a no-op and does not create the namespace.
  fn set_dynamic_metadata_string_batch<'a>(
    &mut self,
    namespace: &'a str,
    entries: &'a [(&'a str, &'a str)],
  );

  /// Merge a serialized `google.protobuf.Struct` into a dynamic metadata namespace. Existing
  /// entries with the same key are overwritten. An empty struct is a no-op and does not create
  /// the namespace.
  ///
  /// Returns true if the struct was merged, false if the buffer does not parse as a
  /// `google.protobuf.Struct`.
  fn set_dynamic_metadata_struct(&mut self, namespace: &str, serialized_struct: &[u8]) -> bool;

  /// Set the `typed_filter_metadata` entry of a namespace from a serialized `google.protobuf.Any`,
  /// replacing an existing entry.
  ///
  /// Returns true if the entry was set, false if the buffer does not parse as a
  /// `google.protobuf.Any` with a type URL.
  fn set_dynamic_typed_metadata(&mut self, namespace: &str, serialized_any: &[u8]) -> bool;

  /// Get the string-typed dynamic metadata value with the given namespace and key value.
  /// Returns None if the metadata is not found or is the wrong type.
  fn get_dynamic_metadata_string<'a>(
    &'a self,
    namespace: &str,
    key: &str,
  ) -> Option<EnvoyBuffer<'a>>;

  /// Set the number-typed dynamic metadata value with the given namespace and key value.
  /// Returns true if the operation is successful.
  fn set_dynamic_metadata_number(&mut self, namespace: &str, key: &str, value: f64);

  /// Get the number-typed dynamic metadata value with the given namespace and key value.
  /// Returns None if the metadata is not found or is the wrong type.
  fn get_dynamic_metadata_number(&self, namespace: &str, key: &str) -> Option<f64>;

  /// Set the bool-typed dynamic metadata value with the given namespace and key value.
  fn set_dynamic_metadata_bool(&mut self, namespace: &str, key: &str, value: bool);

  /// Get the bool-typed dynamic metadata value with the given namespace and key value.
  /// Returns None if the metadata is not found or is the wrong type.
  fn get_dynamic_metadata_bool(&self, namespace: &str, key: &str) -> Option<bool>;

  /// Set an integer socket option with the given level, name, and state.
  fn set_socket_option_int(
    &mut self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
    value: i64,
  );

  /// Set a bytes socket option with the given level, name, and state.
  fn set_socket_option_bytes(
    &mut self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
    value: &[u8],
  );

  /// Get an integer socket option value.
  fn get_socket_option_int(
    &self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
  ) -> Option<i64>;

  /// Get a bytes socket option value.
  fn get_socket_option_bytes(
    &self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
  ) -> Option<Vec<u8>>;

  /// List all socket options stored on the connection.
  fn get_socket_options(&self) -> Vec<SocketOption>;

  /// Send an HTTP callout to the given cluster with the given headers and body.
  /// Multiple callouts can be made from the same filter. Different callouts can be
  /// distinguished by the returned callout id.
  ///
  /// Headers must contain the `:method`, ":path", and `host` headers.
  ///
  /// This returns the status and callout id of the callout. The id is used to
  /// distinguish different callouts made from the same filter and is generated by Envoy.
  /// The meaning of the status is:
  ///
  ///   * Success: The callout was sent successfully.
  ///   * MissingRequiredHeaders: One of the required headers is missing: `:method`, `:path`, or
  ///     `host`.
  ///   * ClusterNotFound: The cluster with the given name was not found.
  ///   * DuplicateCalloutId: The callout ID is already in use.
  ///   * CannotCreateRequest: The request could not be created. This happens when, for example,
  ///     there's no healthy upstream host in the cluster.
  ///
  /// The callout result will be delivered to the [`NetworkFilter::on_http_callout_done`] method.
  fn send_http_callout<'a>(
    &mut self,
    _cluster_name: &'a str,
    _headers: Vec<(&'a str, &'a [u8])>,
    _body: Option<&'a [u8]>,
    _timeout_milliseconds: u64,
  ) -> (
    abi::envoy_dynamic_module_type_http_callout_init_result,
    u64, // callout handle
  );

  /// Get a connection to a host of the cluster from the cluster's TCP connection pool. It may be
  /// a new connection or one released to the pool for reuse. The filter owns it until it is
  /// closed with [`EnvoyNetworkFilter::upstream_close`], released with
  /// [`EnvoyNetworkFilter::upstream_release`], or the filter is destroyed, which closes it.
  ///
  /// The load balancer picks the host with the downstream connection and `options`.
  fn upstream_connect<'a>(
    &mut self,
    cluster_name: &'a str,
    options: &'a UpstreamConnectOptions,
  ) -> UpstreamConnectResult;

  /// Have the cluster's load balancer pick a host with the downstream connection and the options
  /// it reads, as [`EnvoyNetworkFilter::upstream_connect`] does, without connecting. Returns the
  /// host's ID, as [`EnvoyNetworkFilter::upstream_host`] gives it, and its address, or None if the
  /// cluster is unknown, has no host to pick, or its load balancer picks asynchronously.
  fn cluster_choose_host<'a>(
    &'a mut self,
    cluster_name: &str,
    options: &UpstreamConnectOptions,
  ) -> Option<(u64, EnvoyBuffer<'a>)>;

  /// Take one unit of a resource of the cluster that its circuit breakers limit: `Requests`, as
  /// Envoy's HTTP connection pools take one of `max_requests` for each stream, or `Retries`, as its
  /// router takes one of `max_retries` for each retry. The unit is given back when the returned
  /// [`ClusterResource`] is dropped, on any thread. Returns `None` if the cluster is unknown or the
  /// circuit breaker is open: for `Requests`, Envoy then counts the cluster's
  /// `upstream_rq_active_overflow` and `upstream_rq_pending_overflow`, as the pools do; for
  /// `Retries`, its `upstream_rq_retry_overflow` is for the caller to count.
  fn cluster_resource_acquire(
    &mut self,
    cluster: &str,
    resource: abi::envoy_dynamic_module_type_network_filter_cluster_resource,
    high_priority: bool,
  ) -> Option<ClusterResource>;

  /// Return a ready, idle upstream connection to the pool for reuse. No hook is called for it
  /// again. `state`, if any, stays with the connection in the pool, so that the filter that gets
  /// the connection next can take it back with [`EnvoyNetworkFilter::upstream_take_state`], as a
  /// protocol session that outlives one exchange does. State that is not taken back is dropped when
  /// the connection is destroyed. Returns false, keeping the connection and dropping the state, if
  /// the connection is not ready or unknown, or there is state and the connection has state
  /// already.
  fn upstream_release(&mut self, connection_id: u64, state: Option<UpstreamState>) -> bool;

  /// Take back the state that this module left on a ready upstream connection when it released
  /// it, possibly from another filter.
  fn upstream_take_state(&mut self, connection_id: u64) -> Option<UpstreamState>;

  /// Close a ready upstream connection without flushing, or cancel a pending one. No hook is
  /// called for it again. Returns false if the connection is unknown.
  fn upstream_close(&mut self, connection_id: u64) -> bool;

  /// Disable or enable reading from a ready upstream connection. Calls nest: each disable needs a
  /// matching enable. Returns false if the connection is not ready or unknown, or on an enable
  /// without a disable.
  fn upstream_read_disable(&mut self, connection_id: u64, disable: bool) -> bool;

  /// Whether the pool started draining a ready upstream connection, for example when its
  /// max_connection_duration passed or its host went away, so that no new streams should start on
  /// it. False if the connection is not draining, not ready or unknown.
  fn upstream_is_draining(&self, connection_id: u64) -> bool;

  /// Create the retry priority of a request that may be retried, from a serialized
  /// `envoy.config.route.v3.RetryPolicy.RetryPriority` and the most retries of the request. Its
  /// ID goes with the options of the connections asked for for the retries of the request.
  /// Returns None if the config does not parse, names no extension that Envoy has, or is not
  /// valid for it.
  fn new_retry_priority(&mut self, config: &[u8], max_retries: u32) -> Option<u64>;

  /// Tell a retry priority that its request is sent to the host of a ready or pending upstream
  /// connection, as the router tells a request's retry state of each host the request or a retry
  /// of it goes to. Returns false if the retry priority or the connection is unknown.
  fn retry_priority_on_host_attempted(
    &mut self,
    retry_priority_id: u64,
    connection_id: u64,
  ) -> bool;

  /// Delete a retry priority, once the request it is for is over. An unknown ID does nothing.
  fn delete_retry_priority(&mut self, retry_priority_id: u64);

  /// Get the host a ready or pending upstream connection goes to, which the load balancer picks
  /// when the connection is asked for. Returns None if the connection is unknown.
  fn upstream_host<'a>(&'a self, connection_id: u64) -> Option<UpstreamHost<'a>>;

  /// Get the application protocol that the TLS handshake of a connection negotiated, such as `h2`
  /// or `http/1.1`: of the ready upstream connection `connection_id`, or of the downstream
  /// connection if it is 0. The buffer is valid until the next call. Returns None if none was
  /// negotiated, the connection is not TLS, or it is not ready or unknown.
  fn negotiated_protocol<'a>(&'a self, connection_id: u64) -> Option<EnvoyBuffer<'a>>;

  /// Get the local address of a ready upstream connection as Envoy formats it, such as
  /// `10.0.0.1:5000`. Returns None if the connection is not ready or unknown.
  fn upstream_local_address<'a>(&'a self, connection_id: u64) -> Option<EnvoyBuffer<'a>>;

  /// Report about the host that an upstream connection goes to, as the router does for its
  /// upstream requests: a result for its outlier detection, a counter of its stats or the failure
  /// of its active health check. The connection can be ready or pending, or the one that the
  /// running upstream failure or close hook is called for. `http_status` is, for an outlier
  /// detection result, the status of the result, such as that of the response or 504 for a
  /// timeout, or 0 for none. Returns false if the connection or its host is unknown.
  fn upstream_report_host(
    &mut self,
    connection_id: u64,
    report: abi::envoy_dynamic_module_type_network_filter_upstream_host_report,
    http_status: u32,
  ) -> bool;

  /// Charge a response, or the local reply that stands for it, to the stats of a cluster as the
  /// router does, with Envoy's HTTP code stats: its status, such as `upstream_rq_2xx`, unless
  /// `response_code` is None, and the time from the end of the request to the end of the response
  /// in the `upstream_rq_time` histograms, unless `response_time_ms` is None.
  ///
  /// `connection_id` is the upstream connection that the response came on, or 0 for none; a canary
  /// host makes the response a canary's, and the zone of the host names the zone stats. `prefix`
  /// is the prefix of the stats in the cluster's scope, such as the value of
  /// `x-envoy-upstream-alt-stat-name`, or empty. The virtual host, virtual cluster and route stat
  /// prefix name the stats in the server's scope, and are empty for none.
  /// `exclude_http_code_stats` leaves out the code stats directly under the prefix, as the router
  /// does for gRPC requests with `suppress_grpc_request_failure_code_stats`. Returns false if the
  /// cluster is unknown.
  #[allow(clippy::too_many_arguments)]
  fn cluster_charge_response(
    &mut self,
    cluster_name: &str,
    connection_id: u64,
    prefix: &str,
    upstream_canary: bool,
    internal_request: bool,
    virtual_host_name: &str,
    virtual_cluster_name: &str,
    route_stat_prefix: &str,
    response_code: Option<u32>,
    exclude_http_code_stats: bool,
    response_time_ms: Option<u64>,
  ) -> bool;

  /// Charge one of the gRPC stats of a cluster as the gRPC stats, gRPC-Web and gRPC HTTP/1.1
  /// bridge filters do: under `cluster.<name>.grpc.<service>.<method>.` or
  /// `cluster.<name>.grpc-web.<service>.<method>.`, or directly under the protocol when `service`
  /// and `method` are both empty.
  ///
  /// `configured_names` is whether the service and the method come from the configuration of the
  /// module instead of from a request: Envoy keeps such names in its symbol table for good, so it
  /// must only be true for names that are bounded in number. `grpc_status` is the value of
  /// `grpc-status` for the `Status` stat, and `value` is what is added to a message count or the
  /// milliseconds recorded in `upstream_rq_time`.
  ///
  /// Returns false if the cluster is unknown, the stat is not kept for the protocol, or only one
  /// of `service` and `method` is empty.
  #[allow(clippy::too_many_arguments)]
  fn cluster_charge_grpc_stat(
    &mut self,
    cluster_name: &str,
    protocol: abi::envoy_dynamic_module_type_network_filter_cluster_grpc_protocol,
    service: &[u8],
    method: &[u8],
    configured_names: bool,
    stat: abi::envoy_dynamic_module_type_network_filter_cluster_grpc_stat,
    grpc_status: &[u8],
    value: u64,
  ) -> bool;

  /// Add `value` to a counter in the stats scope of a cluster by the counter's name in the scope:
  /// for the name `ext_authz.denied` it is `cluster.<cluster_name>.ext_authz.denied`. These are the
  /// stats that filters such as the external authorization and rate limit filters keep by upstream
  /// cluster, and the counters the router charges by name: those of the cluster's traffic stats,
  /// such as `upstream_rq_retry`, and the code stats of a retried response under `retry.`, such as
  /// `retry.upstream_rq_503`. The counter is created when it is first added to.
  ///
  /// Envoy keeps the name in its symbol table for as long as the counter lives, so the name must
  /// be one of a bounded number, and never one that a request can choose.
  ///
  /// Returns false if the cluster is unknown or the name is empty.
  fn cluster_increment_counter(&mut self, cluster_name: &str, name: &str, value: u64) -> bool;

  /// Start the span of a request with the tracer of the filter's configuration, as the HTTP
  /// connection manager does. The tracer reads the trace context of the request from
  /// `request_headers`, whose keys are in lower case, and what it changes of them is returned by
  /// [`EnvoyNetworkFilter::trace_context_changes`] until the next call that takes headers.
  ///
  /// `egress` is whether the span is of an egress operation instead of an ingress one,
  /// `spawn_upstream_span` is whether upstream requests get spans of their own, `traced` and
  /// `reason` are the tracing decision of the request, and `start_time_ns` is when the request
  /// started in nanoseconds since the Unix epoch, or 0 for now.
  ///
  /// The span is finished, and reported if it is sampled, when it is dropped. Returns None if the
  /// configuration has no tracer.
  fn start_span<'a>(
    &mut self,
    request_headers: &'a [(&'a [u8], &'a [u8])],
    egress: bool,
    spawn_upstream_span: bool,
    traced: bool,
    reason: abi::envoy_dynamic_module_type_network_filter_trace_reason,
    start_time_ns: u64,
  ) -> Option<NetworkSpan>;

  /// The changes that the tracer made to the headers given to the last
  /// [`EnvoyNetworkFilter::start_span`] or [`EnvoyNetworkFilter::span_inject_context`], in the
  /// order it made them. A change with a value sets the one header of its key to the value, and a
  /// change without one removes the headers of its key.
  fn trace_context_changes(&mut self) -> Vec<(Vec<u8>, Option<Vec<u8>>)>;

  /// Record an event in a span at a time in nanoseconds since the Unix epoch.
  fn span_log(&mut self, span: &NetworkSpan, timestamp_ns: u64, event: &str);

  /// Start a span that is a child of another, as the router does for an upstream request, with
  /// `egress` and `spawn_upstream_span` as given to [`EnvoyNetworkFilter::start_span`] and
  /// `start_time_ns` in nanoseconds since the Unix epoch, or 0 for now. Returns None if the tracer
  /// starts no child span.
  fn span_spawn_child(
    &mut self,
    span: &NetworkSpan,
    egress: bool,
    spawn_upstream_span: bool,
    name: &str,
    start_time_ns: u64,
  ) -> Option<NetworkSpan>;

  /// Have a span write its trace context to the headers of a request that goes upstream, whose
  /// keys are in lower case. What the span changes of them is returned by
  /// [`EnvoyNetworkFilter::trace_context_changes`] until the next call that takes headers, for the
  /// module to apply to the request. `connection_id` is the upstream connection that the request
  /// goes to, whose host and cluster the span is told, or 0 for none. Returns false if the headers
  /// are not valid.
  fn span_inject_context<'a>(
    &mut self,
    span: &NetworkSpan,
    request_headers: &'a [(&'a [u8], &'a [u8])],
    connection_id: u64,
  ) -> bool;

  /// Increment a counter of a virtual cluster, under
  /// `vhost.<virtual_host_name>.vcluster.<virtual_cluster_name>.` if `virtual_cluster_name` is not
  /// empty, and of a route, under `vhost.<virtual_host_name>.route.<route_stat_prefix>.` if
  /// `route_stat_prefix` is not empty, as the router does. Returns false if the stat is invalid.
  fn increment_route_stat(
    &mut self,
    virtual_host_name: &str,
    virtual_cluster_name: &str,
    route_stat_prefix: &str,
    stat: abi::envoy_dynamic_module_type_network_filter_route_stat,
  ) -> bool;

  /// Increment the counter with the given id.
  fn increment_counter(
    &self,
    id: EnvoyCounterId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Set the value of the gauge with the given id.
  fn set_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Increase the gauge with the given id.
  fn increase_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Decrease the gauge with the given id.
  fn decrease_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Record a value in the histogram with the given id.
  fn record_histogram_value(
    &self,
    id: EnvoyHistogramId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result>;

  /// Retrieve the host counts for a cluster by name at the given priority level.
  /// Returns None if the cluster is not found or the priority level does not exist.
  ///
  /// This is useful for implementing scale-to-zero logic or custom load balancing decisions.
  fn get_cluster_host_count(&self, cluster_name: &str, priority: u32) -> Option<ClusterHostCount>;

  /// Retrieve what the router reads of the HTTP protocol options of a cluster for each request to
  /// it: the versions of HTTP they pick for a request of `downstream_protocol`, as the router picks
  /// the HTTP connection pool for it, several for a cluster that negotiates the version with ALPN,
  /// most preferred first; and the parts of its `upstream_http_protocol_options` and common HTTP
  /// protocol options it acts on. Returns None if the cluster is not found.
  fn get_cluster_http_options(
    &self,
    cluster_name: &str,
    downstream_protocol: abi::envoy_dynamic_module_type_http_protocol,
  ) -> Option<(UpstreamHttpProtocols, ClusterUpstreamHttpProtocolOptions)>;

  /// Get the upstream host address and port if an upstream host is selected.
  /// Returns None if no upstream host is set or the address is not an IP.
  fn get_upstream_host_address<'a>(&'a self) -> Option<(EnvoyBuffer<'a>, u32)>;

  /// Get the upstream host hostname if an upstream host is selected.
  /// Returns None if no upstream host is set or hostname is empty.
  fn get_upstream_host_hostname<'a>(&'a self) -> Option<EnvoyBuffer<'a>>;

  /// Get the upstream host cluster name if an upstream host is selected.
  /// Returns None if no upstream host is set.
  fn get_upstream_host_cluster<'a>(&'a self) -> Option<EnvoyBuffer<'a>>;

  /// Check if an upstream host has been selected for this connection.
  fn has_upstream_host(&self) -> bool;

  /// Get the upstream connection ID, or `None` if not available.
  fn get_upstream_connection_id(&self) -> Option<NonZero<u64>>;

  /// Set the upstream host of the connection to `address` and `port`, as a host of the cluster
  /// `cluster_name`.
  ///
  /// A terminal filter that reaches its upstream itself, rather than through an Envoy upstream
  /// connection, reports that upstream and the outcome of the connection with the methods from this
  /// one to [`Self::add_custom_flag`], so that access logs show them as they do for the TCP proxy.
  /// They cannot set the upstream TLS information. A filter ahead of a TCP proxy should not report
  /// the upstream or the wire bytes, because the TCP proxy sets those fields itself. Envoy writes
  /// the `TcpConnectionEnd` access log when it destroys the connection soon after the close event,
  /// so the filter reports by the time it handles that event in [`NetworkFilter::on_event`].
  ///
  /// Envoy sets the host that the upstream host getters read, and the upstream host, remote address
  /// and cluster of the stream info. It also adds the host to the upstream hosts attempted, so the
  /// filter calls this once for each attempt. A host of the cluster with the same address is reused
  /// with its hostname and metadata. Otherwise Envoy creates a host without a hostname, which
  /// counts toward the transport socket match statistics of the cluster. The hosts of the cluster
  /// are not changed.
  ///
  /// Returns true if the upstream host was set, false if the cluster does not exist, `address` is
  /// not an IP address written without brackets for IPv6, `port` is above 65535 or the call is made
  /// before [`NetworkFilter::on_new_connection`].
  fn set_upstream_host(&mut self, cluster_name: &str, address: &str, port: u32) -> bool;

  /// Set the upstream cluster of the connection, for example when no host of the cluster was
  /// available. [`Self::set_upstream_host`] sets it as well.
  ///
  /// Returns true if the upstream cluster was set, false if the cluster does not exist or the call
  /// is made before [`NetworkFilter::on_new_connection`].
  fn set_upstream_cluster(&mut self, cluster_name: &str) -> bool;

  /// Set the local address of the filter's connection to the upstream.
  ///
  /// Returns true if the local address was set, false if `address` is not an IP address written
  /// without brackets for IPv6, `port` is above 65535 or the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_upstream_local_address(&mut self, address: &str, port: u32) -> bool;

  /// Set why the filter's connection to the upstream failed, such as a failed TLS handshake.
  ///
  /// Returns true if the reason was set, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_upstream_transport_failure_reason(&mut self, reason: &str) -> bool;

  /// Set why the filter closed its connection to the upstream.
  ///
  /// Returns true if the reason was set, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_upstream_local_close_reason(&mut self, reason: &str) -> bool;

  /// Set how the filter's connection to the upstream was closed, normally or by a local or remote
  /// reset.
  ///
  /// Returns true if the close type was set, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_upstream_detected_close_type(
    &mut self,
    close_type: abi::envoy_dynamic_module_type_detected_close_type,
  ) -> bool;

  /// Set how many times the filter tried to connect to the upstream.
  ///
  /// Returns true if the attempt count was set, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_upstream_request_attempt_count(&mut self, attempt_count: u32) -> bool;

  /// Record that an event of the filter's connection to the upstream happened now.
  /// `ConnectStart`, `ConnectComplete` and `HandshakeComplete` mark when the connection started,
  /// was established and finished its handshake, such as a TLS handshake. The other events mark the
  /// first and last bytes sent to and received from the upstream. In their declared order, the
  /// events set the access log time points `US_CX_BEG`, `US_CX_END`, `US_HS_END`, `US_TX_BEG`,
  /// `US_TX_END`, `US_RX_BEG` and `US_RX_END`. A later record of an event replaces the earlier one.
  ///
  /// Returns true if the event was recorded, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn record_upstream_timing(
    &mut self,
    event: abi::envoy_dynamic_module_type_upstream_timing_event,
  ) -> bool;

  /// Add to the upstream wire bytes of the connection. Report the payload bytes without transport
  /// overhead such as TLS, as the TCP proxy counts them, and report them as they move, so that
  /// periodic access logs see them.
  ///
  /// Returns true if the bytes were added, false if the connection has no upstream bytes meter or
  /// the call is made before [`NetworkFilter::on_new_connection`].
  fn add_upstream_wire_bytes(&mut self, bytes_received: u64, bytes_sent: u64) -> bool;

  /// Add to the downstream wire bytes of the connection, creating its downstream bytes meter if
  /// there is none. Report the bytes the filter reads from and writes to the downstream, as the TCP
  /// proxy counts them, and report them as they move, so that periodic access logs see them.
  ///
  /// Returns true if the bytes were added, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn add_downstream_wire_bytes(&mut self, bytes_received: u64, bytes_sent: u64) -> bool;

  /// Set a response flag of the connection, such as `UpstreamConnectionFailure` when the filter
  /// could not connect to the upstream.
  ///
  /// Returns true if the flag was set, false if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn set_response_flag(&mut self, flag: abi::envoy_dynamic_module_type_response_flag) -> bool;

  /// Add a custom flag that marks a noteworthy event of the connection. Multiple flags are joined
  /// with commas.
  ///
  /// Returns true if the flag was added, false if `flag` is empty, contains whitespace or is the
  /// short name of a response flag, or if the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn add_custom_flag(&mut self, flag: &str) -> bool;

  /// Flush the access logs configured on the filter, using `access_log_type` as their type, for
  /// example `TcpUpstreamConnected` once the filter has connected to the upstream. The access
  /// loggers run before this returns, including a dynamic module access logger configured on the
  /// filter. A `TcpPeriodic` flush also snapshots the bytes meters, like the flushes at
  /// `access_log_flush_interval`.
  ///
  /// Returns true if `access_log_type` is `TcpUpstreamConnected` or `TcpPeriodic`, even when the
  /// filter has no access logs, false if it is another type or the call is made before
  /// [`NetworkFilter::on_new_connection`].
  fn flush_access_log(
    &mut self,
    access_log_type: abi::envoy_dynamic_module_type_access_log_type,
  ) -> bool;

  /// Signal the downstream connection to enable secure transport mode.
  /// This is done when the downstream connection's transport socket is of startTLS type.
  /// Returns true if secure transport is active on the downstream connection.
  ///
  /// Before the first switch, writing buffered clear-text bytes can run connection event and
  /// write buffer watermark hooks on the same filter and close the connection before this call
  /// returns, so the module holds no borrow of its [`RefCell`](std::cell::RefCell) state across
  /// this call. A false return means that no switch happened. See
  /// `envoy_dynamic_module_callback_network_filter_start_downstream_secure_transport`.
  fn start_downstream_secure_transport(&mut self) -> bool;

  /// Signal to the filter manager to enable secure transport mode in upstream connection.
  /// This is done when upstream connection's transport socket is of startTLS type.
  /// Returns true if secure transport is active on the upstream connection.
  ///
  /// If writing buffered clear-text bytes closes the upstream connection, the proxy can close the
  /// downstream connection and run a connection event hook on the same filter, so the module holds
  /// no borrow of its [`RefCell`](std::cell::RefCell) state across this call. A false return means
  /// that no switch happened. See
  /// `envoy_dynamic_module_callback_network_filter_start_upstream_secure_transport`.
  fn start_upstream_secure_transport(&mut self) -> bool;

  /// Get the current state of the connection (Open, Closing, or Closed).
  fn get_connection_state(&self) -> abi::envoy_dynamic_module_type_network_connection_state;

  /// Disable or enable reading from the connection. This is the primary mechanism for
  /// implementing back-pressure in TCP filters.
  ///
  /// When reads are disabled, no more data will be read from the socket. When re-enabled,
  /// if there is data in the input buffer, it will be re-dispatched through the filter chain.
  ///
  /// Note that this function reference counts calls. For example:
  /// ```text
  /// read_disable(true);  // Disables reading
  /// read_disable(true);  // Notes the connection is blocked by two sources
  /// read_disable(false); // Notes the connection is blocked by one source
  /// read_disable(false); // Marks the connection as unblocked, so resumes reading
  /// ```
  fn read_disable(
    &mut self,
    disable: bool,
  ) -> abi::envoy_dynamic_module_type_network_read_disable_status;

  /// Check if reading is currently enabled on the connection.
  fn read_enabled(&self) -> bool;

  /// Check if half-close semantics are enabled on this connection.
  /// When half-close is enabled, reading a remote half-close will not fully close the connection.
  fn is_half_close_enabled(&self) -> bool;

  /// Enable or disable half-close semantics on the connection.
  /// When half-close is enabled, reading a remote half-close will not fully close the connection,
  /// allowing the filter to continue writing data.
  fn enable_half_close(&mut self, enabled: bool);

  /// Get the current buffer limit set on the connection.
  fn get_buffer_limit(&self) -> u32;

  /// Set a soft limit on the size of buffers for the connection.
  ///
  /// For the read buffer, this limits the bytes read prior to flushing to further stages in the
  /// processing pipeline. For the write buffer, it sets watermarks. When enough data is buffered,
  /// [`NetworkFilter::on_above_write_buffer_high_watermark`] is called. When enough data is
  /// drained, [`NetworkFilter::on_below_write_buffer_low_watermark`] is called.
  fn set_buffer_limits(&mut self, limit: u32);

  /// Check if the connection is currently above the high watermark.
  fn above_high_watermark(&self) -> bool;
  /// Get the number of bytes in the connection's own write buffer that it has not yet handed to
  /// its transport socket. Unlike the write buffer this filter sees in
  /// [`NetworkFilter::on_write`], this is the connection's buffer. Bytes a write filter is still
  /// holding, and the kernel's send buffer, are not counted.
  /// None if the connection doesn't report it, such as a QUIC connection, or once it has closed,
  /// which discards whatever was unwritten.
  fn get_connection_write_buffer_length(&self) -> Option<u64>;
  /// Ask Envoy to call [`NetworkFilter::on_write_buffer_drained`] after writes to the transport
  /// socket leave the connection's write buffer empty. Calling it again has no further
  /// effect. A buffer that is already empty raises no event, so check
  /// [`EnvoyNetworkFilter::get_connection_write_buffer_length`] after enabling. Returns false if
  /// the connection doesn't report its write buffer, such as a QUIC connection, or has closed.
  fn enable_write_buffer_drained_events(&mut self) -> bool;

  /// Create a new implementation of the [`EnvoyNetworkFilterScheduler`] trait.
  ///
  /// This must only be called on the worker thread that processes the connection, i.e. from within
  /// the network filter callbacks. Only the returned scheduler can be used from any thread.
  ///
  /// ## Example Usage
  ///
  /// ```
  /// use envoy_proxy_dynamic_modules_rust_sdk::*;
  /// use std::thread;
  ///
  /// struct TestFilter;
  /// impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for TestFilter {
  ///   fn on_new_connection(
  ///     &self,
  ///     envoy_filter: &mut ENF,
  ///   ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
  ///     let scheduler = envoy_filter.new_scheduler();
  ///     let _ = std::thread::spawn(move || {
  ///       // Do some work in a separate thread.
  ///       // ...
  ///       // Then schedule the event to continue processing.
  ///       scheduler.commit(123);
  ///     });
  ///     abi::envoy_dynamic_module_type_on_network_filter_data_status::StopIteration
  ///   }
  ///
  ///   fn on_scheduled(&self, _envoy_filter: &mut ENF, event_id: u64) {
  ///     // Handle the scheduled event.
  ///     assert_eq!(event_id, 123);
  ///   }
  /// }
  /// ```
  fn new_scheduler(&self) -> impl EnvoyNetworkFilterScheduler + 'static;

  /// Get the index of the current worker thread.
  fn get_worker_index(&self) -> u32;

  /// Create a timer on the connection's worker thread. The timer is created disarmed; call
  /// [`EnvoyNetworkFilterTimer::enable`] to arm it. When it fires,
  /// [`NetworkFilter::on_timer_fired`] is called on this same worker thread.
  ///
  /// Dropping the returned handle destroys the timer, which must happen on the worker thread. A
  /// timer that outlives the filter is disarmed by Envoy and never fires.
  ///
  /// Returns `None` if the filter has been destroyed or its connection is not set up yet.
  fn new_timer(&self) -> Option<Box<dyn EnvoyNetworkFilterTimer>>;
}

/// A timer handle, created via [`EnvoyNetworkFilter::new_timer`].
///
/// The timer runs on the connection's worker thread and fires by calling
/// [`NetworkFilter::on_timer_fired`]. All methods, including dropping the owning handle, must be
/// called on that worker thread, since the underlying Envoy timer deregisters from the worker
/// dispatcher when destroyed.
///
/// The owning handle returned by `new_timer` destroys the underlying Envoy timer when dropped. The
/// non-owning reference passed to [`NetworkFilter::on_timer_fired`] does not. If the filter drops
/// the owning handle from inside `on_timer_fired`, Envoy defers the destruction until the hook
/// returns, so the reference stays usable until then. Each timer has a unique
/// [`id`](EnvoyNetworkFilterTimer::id) stable for its lifetime.
///
/// The handle is deliberately not `Send`: it must stay on the connection's worker thread.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterTimer {
  /// Returns a unique opaque identifier for this timer, stable for its lifetime. Lets a module with
  /// multiple timers identify which one fired in [`NetworkFilter::on_timer_fired`].
  fn id(&self) -> usize;

  /// Enable the timer with the given delay. If already enabled, it is reset to the new delay. A
  /// delay beyond what fits in `u64` milliseconds saturates, and Envoy clamps delays longer than
  /// 365 days. Once the filter has been destroyed this has no effect.
  fn enable(&self, delay: std::time::Duration);

  /// Disable the timer without destroying it. It can be re-enabled later.
  fn disable(&self);

  /// Check whether the timer is currently armed. It is always `false` once the filter has been
  /// destroyed.
  fn enabled(&self) -> bool;
}

/// This represents a thread-safe object that can be used to schedule a generic event to the
/// Envoy network filter on the worker thread where the network filter is running.
///
/// The scheduler is created by the [`EnvoyNetworkFilter::new_scheduler`] method. When calling
/// [`EnvoyNetworkFilterScheduler::commit`] with an event id, eventually
/// [`NetworkFilter::on_scheduled`] is called with the same event id on the worker thread where the
/// network filter is running, IF the filter is still alive by the time the event is committed.
///
/// Since this is primarily designed to be used from a different thread than the one
/// where the [`NetworkFilter`] instance was created, it is marked as `Send` so that
/// the [`Box<dyn EnvoyNetworkFilterScheduler>`] can be sent across threads.
///
/// It is also safe to be called concurrently, so it is marked as `Sync` as well.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterScheduler: Send + Sync {
  /// Commit the scheduled event to the worker thread where [`NetworkFilter`] is running.
  ///
  /// It accepts an `event_id` which can be used to distinguish different events
  /// scheduled by the same filter. The `event_id` can be any value.
  ///
  /// Once this is called, [`NetworkFilter::on_scheduled`] will be called with
  /// the same `event_id` on the worker thread where the filter is running IF
  /// by the time the event is committed, the filter is still alive.
  ///
  /// This is safe to call from any thread and is a no-op once the filter has been destroyed. The
  /// module must join or quiesce any thread that may call this before worker shutdown so a
  /// scheduled event cannot race the worker dispatcher teardown.
  fn commit(&self, event_id: u64);
}

/// This implements the [`EnvoyNetworkFilterScheduler`] trait with the given raw pointer to the
/// Envoy network filter scheduler object.
struct EnvoyNetworkFilterSchedulerImpl {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_scheduler_module_ptr,
}

unsafe impl Send for EnvoyNetworkFilterSchedulerImpl {}
unsafe impl Sync for EnvoyNetworkFilterSchedulerImpl {}

impl Drop for EnvoyNetworkFilterSchedulerImpl {
  fn drop(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_scheduler_delete(self.raw_ptr);
    }
  }
}

impl EnvoyNetworkFilterScheduler for EnvoyNetworkFilterSchedulerImpl {
  fn commit(&self, event_id: u64) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_scheduler_commit(self.raw_ptr, event_id);
    }
  }
}

/// Converts a delay to whole milliseconds, saturating at `u64::MAX` instead of truncating.
fn saturating_millis(delay: std::time::Duration) -> u64 {
  u64::try_from(delay.as_millis()).unwrap_or(u64::MAX)
}

/// Owning implementation of [`EnvoyNetworkFilterConfigTimer`]. Calls `config_timer_delete` on
/// drop.
struct EnvoyNetworkFilterConfigTimerImpl {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_config_timer_module_ptr,
}

// SAFETY: The raw pointer is only used to call the Envoy callbacks, which are main thread only
// except for the delete, which Envoy posts to the main thread when called from a worker.
unsafe impl Send for EnvoyNetworkFilterConfigTimerImpl {}
unsafe impl Sync for EnvoyNetworkFilterConfigTimerImpl {}

impl Drop for EnvoyNetworkFilterConfigTimerImpl {
  fn drop(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_timer_delete(self.raw_ptr);
    }
  }
}

impl EnvoyNetworkFilterConfigTimer for EnvoyNetworkFilterConfigTimerImpl {
  fn id(&self) -> usize {
    self.raw_ptr as usize
  }

  fn enable(&self, delay: std::time::Duration) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_timer_enable(
        self.raw_ptr,
        saturating_millis(delay),
      );
    }
  }

  fn disable(&self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_timer_disable(self.raw_ptr);
    }
  }

  fn enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_config_timer_enabled(self.raw_ptr) }
  }
}

/// Non-owning reference to a config timer, used in the
/// [`NetworkFilterConfig::on_config_timer_fired`] callback. Does NOT call `config_timer_delete` on
/// drop.
struct EnvoyNetworkFilterConfigTimerRef {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_config_timer_module_ptr,
}

// SAFETY: The reference is only used on the main thread inside the fired hook.
unsafe impl Send for EnvoyNetworkFilterConfigTimerRef {}
unsafe impl Sync for EnvoyNetworkFilterConfigTimerRef {}

impl EnvoyNetworkFilterConfigTimer for EnvoyNetworkFilterConfigTimerRef {
  fn id(&self) -> usize {
    self.raw_ptr as usize
  }

  fn enable(&self, delay: std::time::Duration) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_timer_enable(
        self.raw_ptr,
        saturating_millis(delay),
      );
    }
  }

  fn disable(&self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_timer_disable(self.raw_ptr);
    }
  }

  fn enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_config_timer_enabled(self.raw_ptr) }
  }
}

impl EnvoyNetworkFilterConfigTimer for Box<dyn EnvoyNetworkFilterConfigTimer> {
  fn id(&self) -> usize {
    (**self).id()
  }

  fn enable(&self, delay: std::time::Duration) {
    (**self).enable(delay);
  }

  fn disable(&self) {
    (**self).disable();
  }

  fn enabled(&self) -> bool {
    (**self).enabled()
  }
}

/// Owning implementation of [`EnvoyNetworkFilterTimer`]. Calls `timer_delete` on drop.
struct EnvoyNetworkFilterTimerImpl {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_timer_module_ptr,
}

impl Drop for EnvoyNetworkFilterTimerImpl {
  fn drop(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_timer_delete(self.raw_ptr);
    }
  }
}

impl EnvoyNetworkFilterTimer for EnvoyNetworkFilterTimerImpl {
  fn id(&self) -> usize {
    self.raw_ptr as usize
  }

  fn enable(&self, delay: std::time::Duration) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_timer_enable(
        self.raw_ptr,
        saturating_millis(delay),
      );
    }
  }

  fn disable(&self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_timer_disable(self.raw_ptr);
    }
  }

  fn enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_timer_enabled(self.raw_ptr) }
  }
}

/// Non-owning reference to a timer, used in the [`NetworkFilter::on_timer_fired`] callback. Does
/// NOT call `timer_delete` on drop.
struct EnvoyNetworkFilterTimerRef {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_timer_module_ptr,
}

impl EnvoyNetworkFilterTimer for EnvoyNetworkFilterTimerRef {
  fn id(&self) -> usize {
    self.raw_ptr as usize
  }

  fn enable(&self, delay: std::time::Duration) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_timer_enable(
        self.raw_ptr,
        saturating_millis(delay),
      );
    }
  }

  fn disable(&self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_timer_disable(self.raw_ptr);
    }
  }

  fn enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_timer_enabled(self.raw_ptr) }
  }
}

impl EnvoyNetworkFilterTimer for Box<dyn EnvoyNetworkFilterTimer> {
  fn id(&self) -> usize {
    (**self).id()
  }

  fn enable(&self, delay: std::time::Duration) {
    (**self).enable(delay);
  }

  fn disable(&self) {
    (**self).disable();
  }

  fn enabled(&self) -> bool {
    (**self).enabled()
  }
}

// Box<dyn EnvoyNetworkFilterScheduler> is returned by mockall, so we need to implement
// EnvoyNetworkFilterScheduler for it as well.
impl EnvoyNetworkFilterScheduler for Box<dyn EnvoyNetworkFilterScheduler> {
  fn commit(&self, event_id: u64) {
    (**self).commit(event_id);
  }
}

/// A timer handle on the main thread event loop, created via
/// [`EnvoyNetworkFilterConfig::new_timer`].
///
/// The timer fires by calling [`NetworkFilterConfig::on_config_timer_fired`]. `enable`, `disable`
/// and `enabled` must be called on the main thread, e.g. from that hook. The handle is `Send +
/// Sync` only so it can be stored in a [`NetworkFilterConfig`], which worker threads share. Calling
/// these methods from a worker thread, e.g. in [`NetworkFilterConfig::new_network_filter`], is an
/// Envoy bug: it aborts debug builds and does nothing in release builds.
///
/// Dropping the owning handle destroys the underlying Envoy timer. Drop it only on a thread Envoy
/// created, the main thread or a worker thread. From a worker thread, Envoy posts the destruction
/// to the main thread. A fire that hasn't started when the handle is dropped never reaches the
/// hook, even before that destruction runs, while one already under way may still call it once.
/// Never drop it on a thread the module spawned, since that thread can outlive Envoy's main thread
/// dispatcher.
///
/// The non-owning reference passed to [`NetworkFilterConfig::on_config_timer_fired`] does not
/// destroy the timer. If the config drops the owning handle from inside that hook, Envoy defers the
/// destruction until the hook returns, so the reference stays usable until then. Each timer has a
/// unique [`id`](EnvoyNetworkFilterConfigTimer::id) stable for its lifetime.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterConfigTimer: Send + Sync {
  /// Returns a unique opaque identifier for this timer, stable for its lifetime. Lets a config with
  /// multiple timers identify which one fired in [`NetworkFilterConfig::on_config_timer_fired`].
  fn id(&self) -> usize;

  /// Enable the timer with the given delay. If already enabled, it is reset to the new delay. A
  /// delay beyond what fits in `u64` milliseconds saturates, and Envoy clamps delays longer than
  /// 365 days. Once the filter configuration has been destroyed this has no effect.
  fn enable(&self, delay: std::time::Duration);

  /// Disable the timer without destroying it. It can be re-enabled later.
  fn disable(&self);

  /// Check whether the timer is currently armed. It is always `false` once the filter
  /// configuration has been destroyed.
  fn enabled(&self) -> bool;
}

/// This represents a thread-safe object that can be used to schedule a generic event to the
/// Envoy network filter config on the main thread.
#[cfg_attr(any(test, feature = "mock"), automock)]
pub trait EnvoyNetworkFilterConfigScheduler: Send + Sync {
  /// Commit the scheduled event to the main thread.
  fn commit(&self, event_id: u64);
}

/// This implements the [`EnvoyNetworkFilterConfigScheduler`] trait.
struct EnvoyNetworkFilterConfigSchedulerImpl {
  raw_ptr: abi::envoy_dynamic_module_type_network_filter_config_scheduler_module_ptr,
}

unsafe impl Send for EnvoyNetworkFilterConfigSchedulerImpl {}
unsafe impl Sync for EnvoyNetworkFilterConfigSchedulerImpl {}

impl Drop for EnvoyNetworkFilterConfigSchedulerImpl {
  fn drop(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_scheduler_delete(self.raw_ptr);
    }
  }
}

impl EnvoyNetworkFilterConfigScheduler for EnvoyNetworkFilterConfigSchedulerImpl {
  fn commit(&self, event_id: u64) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_scheduler_commit(
        self.raw_ptr,
        event_id,
      );
    }
  }
}

// Box<dyn EnvoyNetworkFilterConfigScheduler> is returned by mockall, so we need to implement
// EnvoyNetworkFilterConfigScheduler for it as well.
impl EnvoyNetworkFilterConfigScheduler for Box<dyn EnvoyNetworkFilterConfigScheduler> {
  fn commit(&self, event_id: u64) {
    (**self).commit(event_id);
  }
}

pub enum SocketOptionValue {
  Int(i64),
  Bytes(Vec<u8>),
}

pub struct SocketOption {
  pub level: i64,
  pub name: i64,
  pub state: abi::envoy_dynamic_module_type_socket_option_state,
  pub value: SocketOptionValue,
}

/// The implementation of [`EnvoyNetworkFilterConfig`] for the Envoy network filter configuration.
pub struct EnvoyNetworkFilterConfigImpl {
  pub(crate) raw: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
}

impl EnvoyNetworkFilterConfigImpl {
  pub fn new(raw: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr) -> Self {
    Self { raw }
  }
}

impl EnvoyNetworkFilterConfig for EnvoyNetworkFilterConfigImpl {
  fn define_counter(
    &mut self,
    name: &str,
  ) -> Result<EnvoyCounterId, envoy_dynamic_module_type_metrics_result> {
    let mut id: usize = 0;
    Result::from(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_define_counter(
        self.raw,
        str_to_module_buffer(name),
        &mut id,
      )
    })?;
    Ok(EnvoyCounterId(id))
  }

  fn define_gauge(
    &mut self,
    name: &str,
  ) -> Result<EnvoyGaugeId, envoy_dynamic_module_type_metrics_result> {
    let mut id: usize = 0;
    Result::from(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_define_gauge(
        self.raw,
        str_to_module_buffer(name),
        &mut id,
      )
    })?;
    Ok(EnvoyGaugeId(id))
  }

  fn define_histogram(
    &mut self,
    name: &str,
  ) -> Result<EnvoyHistogramId, envoy_dynamic_module_type_metrics_result> {
    let mut id: usize = 0;
    Result::from(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_define_histogram(
        self.raw,
        str_to_module_buffer(name),
        &mut id,
      )
    })?;
    Ok(EnvoyHistogramId(id))
  }

  fn increment_counter(
    &self,
    id: EnvoyCounterId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyCounterId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_increment_counter(
        self.raw, id, value,
      )
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn set_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_set_gauge(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn increase_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_increment_gauge(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn decrease_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_decrement_gauge(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn record_histogram_value(
    &self,
    id: EnvoyHistogramId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyHistogramId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_record_histogram_value(
        self.raw, id, value,
      )
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn new_config_scheduler(&self) -> impl EnvoyNetworkFilterConfigScheduler + 'static {
    unsafe {
      let scheduler_ptr =
        abi::envoy_dynamic_module_callback_network_filter_config_scheduler_new(self.raw);
      EnvoyNetworkFilterConfigSchedulerImpl {
        raw_ptr: scheduler_ptr,
      }
    }
  }

  fn new_timer(&self) -> Box<dyn EnvoyNetworkFilterConfigTimer> {
    let raw_ptr =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_config_timer_new(self.raw) };
    Box::new(EnvoyNetworkFilterConfigTimerImpl { raw_ptr })
  }

  fn get_load_shed_point(&self, name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>> {
    new_load_shed_point(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_get_load_shed_point(
        self.raw,
        str_to_module_buffer(name),
      )
    })
  }

  fn subscribe_route_configuration(
    &mut self,
    config_source: &[u8],
    route_config_name: &str,
    stat_prefix: &str,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_subscribe_route_configuration(
        self.raw,
        bytes_to_module_buffer(config_source),
        str_to_module_buffer(route_config_name),
        str_to_module_buffer(stat_prefix),
      )
    }
  }

  fn set_tracer(&mut self, provider: &[u8]) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_config_set_tracer(
        self.raw,
        bytes_to_module_buffer(provider),
      )
    }
  }

  fn subscribe_generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)> {
    subscribe_generic_secret(self.raw, sds_secret_config)
  }

  fn generic_secrets(&self) -> impl EnvoyNetworkFilterConfigSecrets + 'static {
    EnvoyNetworkFilterConfigSecretsImpl { raw: self.raw }
  }

  fn threads(&self) -> impl EnvoyNetworkFilterConfigThreads + 'static {
    EnvoyNetworkFilterConfigThreadsImpl { raw: self.raw }
  }
}

/// A copy of a string that Envoy owns.
fn envoy_buffer_to_string(buffer: &abi::envoy_dynamic_module_type_envoy_buffer) -> String {
  if buffer.ptr.is_null() || buffer.length == 0 {
    return String::new();
  }
  let bytes = unsafe { std::slice::from_raw_parts(buffer.ptr as *const u8, buffer.length) };
  String::from_utf8_lossy(bytes).into_owned()
}

/// The headers of a request as the ABI takes them.
fn to_module_http_headers(
  headers: &[(&[u8], &[u8])],
) -> Vec<abi::envoy_dynamic_module_type_module_http_header> {
  headers
    .iter()
    .map(|(k, v)| abi::envoy_dynamic_module_type_module_http_header {
      key_ptr: k.as_ptr() as *const _,
      key_length: k.len(),
      value_ptr: v.as_ptr() as *const _,
      value_length: v.len(),
    })
    .collect()
}

/// The implementation of [`EnvoyNetworkFilter`] for the Envoy network filter.
pub struct EnvoyNetworkFilterImpl {
  pub(crate) raw: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
}

impl EnvoyNetworkFilterImpl {
  pub fn new(raw: abi::envoy_dynamic_module_type_network_filter_envoy_ptr) -> Self {
    Self { raw }
  }
}

fn ssl_string<'a>(
  raw: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
  get: unsafe extern "C" fn(
    abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    *mut abi::envoy_dynamic_module_type_envoy_buffer,
  ) -> bool,
) -> Option<EnvoyBuffer<'a>> {
  let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
    ptr: std::ptr::null(),
    length: 0,
  };
  let success = unsafe { get(raw, &mut result) };
  if success && !result.ptr.is_null() && result.length > 0 {
    Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
  } else {
    None
  }
}

fn ssl_strings<'a>(
  raw: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
  size: unsafe extern "C" fn(abi::envoy_dynamic_module_type_network_filter_envoy_ptr) -> usize,
  get: unsafe extern "C" fn(
    abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    *mut abi::envoy_dynamic_module_type_envoy_buffer,
  ) -> bool,
) -> Vec<EnvoyBuffer<'a>> {
  let size = unsafe { size(raw) };
  if size == 0 {
    return Vec::new();
  }
  let mut buffers: Vec<EnvoyBuffer> = Vec::with_capacity(size);
  if !unsafe { get(raw, buffers.as_mut_ptr() as *mut _) } {
    return Vec::new();
  }
  unsafe {
    buffers.set_len(size);
  }
  buffers
}

/// The ABI form of `options`, which borrows from it.
fn raw_connect_options(
  options: &UpstreamConnectOptions,
) -> abi::envoy_dynamic_module_type_network_filter_upstream_connect_options {
  abi::envoy_dynamic_module_type_network_filter_upstream_connect_options {
    has_hash_key: options.hash_key.is_some(),
    hash_key: options.hash_key.unwrap_or(0),
    skipped_host_ids: if options.skipped_host_ids.is_empty() {
      std::ptr::null()
    } else {
      options.skipped_host_ids.as_ptr()
    },
    skipped_host_ids_size: options.skipped_host_ids.len(),
    skip_canary_hosts: options.skip_canary_hosts,
    host_selection_retry_count: options.host_selection_retry_count,
    metadata_match: optional_module_buffer(options.metadata_match.as_deref()),
    high_priority: options.high_priority,
    request_metadata_match: optional_module_buffer(options.request_metadata_match.as_deref()),
    override_host: optional_module_buffer(options.override_host.as_deref().map(str::as_bytes)),
    override_host_strict: options.override_host_strict,
    half_close: options.half_close,
    server_name: optional_module_buffer(options.server_name.as_deref().map(str::as_bytes)),
    verify_san: optional_module_buffer(options.verify_san.as_deref().map(str::as_bytes)),
    alpn: optional_module_buffer(options.alpn.map(str::as_bytes)),
    retry_priority_id: options.retry_priority_id.unwrap_or(0),
  }
}

impl EnvoyNetworkFilter for EnvoyNetworkFilterImpl {
  fn get_read_buffer_chunks(&mut self) -> (Vec<EnvoyBuffer<'_>>, usize) {
    let raw = self.raw;
    let count =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_get_read_buffer_chunks_size(raw) };
    read_buffer_chunks(count, |chunks| unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_read_buffer_chunks(raw, chunks)
    })
  }

  fn get_read_buffer_chunks_into<'a>(
    &'a mut self,
    chunks: &mut [EnvoyBuffer<'a>],
  ) -> Option<(usize, usize)> {
    let raw = self.raw;
    let count =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_get_read_buffer_chunks_size(raw) };
    fill_buffer_chunks(chunks, count, |chunks| unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_read_buffer_chunks(raw, chunks)
    })
  }

  fn get_write_buffer_chunks(&mut self) -> (Vec<EnvoyBuffer<'_>>, usize) {
    let raw = self.raw;
    let count = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_write_buffer_chunks_size(raw)
    };
    read_buffer_chunks(count, |chunks| unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_write_buffer_chunks(raw, chunks)
    })
  }

  fn drain_read_buffer(&mut self, length: usize) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_drain_read_buffer(self.raw, length);
    }
  }

  fn drain_write_buffer(&mut self, length: usize) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_drain_write_buffer(self.raw, length);
    }
  }

  fn take_read_slices(&mut self, connection_id: u64, slices: &mut Vec<EnvoySlice>) {
    let raw = self.raw;
    take_slices(slices, |out, room| unsafe {
      abi::envoy_dynamic_module_callback_network_filter_take_read_slices(
        raw,
        connection_id,
        out,
        room,
      )
    });
  }

  fn prepend_read_buffer(&mut self, data: &[u8]) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_prepend_read_buffer(self.raw, buffer);
    }
  }

  fn append_read_buffer(&mut self, data: &[u8]) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_append_read_buffer(self.raw, buffer);
    }
  }

  fn prepend_write_buffer(&mut self, data: &[u8]) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_prepend_write_buffer(self.raw, buffer);
    }
  }

  fn append_write_buffer(&mut self, data: &[u8]) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_append_write_buffer(self.raw, buffer);
    }
  }

  fn write(&mut self, data: &[u8], end_stream: bool) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_write(self.raw, buffer, end_stream);
    }
  }

  fn inject_read_data(&mut self, data: &[u8], end_stream: bool) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_inject_read_data(
        self.raw, buffer, end_stream,
      );
    }
  }

  unsafe fn write_pieces(
    &mut self,
    connection_id: u64,
    data: &[abi::envoy_dynamic_module_type_module_buffer],
    release: Option<unsafe extern "C" fn(*mut std::ffi::c_void)>,
    ctx: *mut std::ffi::c_void,
    end_stream: bool,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_write_pieces(
        self.raw,
        connection_id,
        data.as_ptr() as *mut _,
        data.len(),
        release,
        ctx,
        end_stream,
      )
    }
  }

  fn inject_write_data(&mut self, data: &[u8], end_stream: bool) {
    unsafe {
      let buffer = abi::envoy_dynamic_module_type_module_buffer {
        ptr: data.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
        length: data.len(),
      };
      abi::envoy_dynamic_module_callback_network_filter_inject_write_data(
        self.raw, buffer, end_stream,
      );
    }
  }

  fn continue_reading(&mut self) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_continue_reading(self.raw);
    }
  }

  fn close(&mut self, close_type: abi::envoy_dynamic_module_type_network_connection_close_type) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_close(self.raw, close_type);
    }
  }

  fn set_delayed_close_timeout(&mut self, timeout: std::time::Duration) {
    let millis = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_delayed_close_timeout(self.raw, millis);
    }
  }

  fn should_drain_close(&mut self, ramp_factor: f64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_should_drain_close(self.raw, ramp_factor)
    }
  }

  fn is_health_check_failed(&mut self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_is_health_check_failed(self.raw) }
  }

  fn get_proactive_drain_delay(
    &mut self,
    grace_period: std::time::Duration,
    window_start_factor: f64,
  ) -> std::time::Duration {
    let millis = u64::try_from(grace_period.as_millis()).unwrap_or(u64::MAX);
    std::time::Duration::from_millis(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_proactive_drain_delay(
        self.raw,
        millis,
        window_start_factor,
      )
    })
  }

  fn get_overload_action_state(&mut self, name: &str) -> f64 {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_overload_action_state(
        self.raw,
        crate::str_to_module_buffer(name),
      )
    }
  }

  fn get_connection_id(&self) -> u64 {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_get_connection_id(self.raw) }
  }

  fn get_remote_address(&self) -> (String, u32) {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let mut port: u32 = 0;
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_remote_address(
        self.raw,
        &mut address as *mut _ as *mut _,
        &mut port,
      )
    };
    if !result || address.length == 0 || address.ptr.is_null() {
      return (String::new(), 0);
    }
    let address =
      unsafe { crate::ffi_helpers::str_lossy_from_raw(address.ptr as *const u8, address.length) };
    (address.into_owned(), port)
  }

  fn get_local_address(&self) -> (String, u32) {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let mut port: u32 = 0;
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_local_address(
        self.raw,
        &mut address as *mut _ as *mut _,
        &mut port,
      )
    };
    if !result || address.length == 0 || address.ptr.is_null() {
      return (String::new(), 0);
    }
    let address =
      unsafe { crate::ffi_helpers::str_lossy_from_raw(address.ptr as *const u8, address.length) };
    (address.into_owned(), port)
  }

  fn is_ssl(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_is_ssl(self.raw) }
  }

  fn disable_close(&mut self, disabled: bool) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_disable_close(self.raw, disabled);
    }
  }

  fn close_with_details(
    &mut self,
    close_type: abi::envoy_dynamic_module_type_network_connection_close_type,
    details: &str,
  ) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_close_with_details(
        self.raw,
        close_type,
        str_to_module_buffer(details),
      );
    }
  }

  fn get_requested_server_name(&self) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_requested_server_name(
        self.raw,
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
    } else {
      None
    }
  }

  fn get_attribute_string(
    &self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_attribute_string(
        self.raw,
        attribute_id,
        &mut result as *mut _ as *mut _,
      )
    };
    if success {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
    } else {
      None
    }
  }

  fn get_attribute_int(
    &self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<i64> {
    let mut result: i64 = 0;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_attribute_int(
        self.raw,
        attribute_id,
        &mut result as *mut _ as *mut _,
      )
    };
    if success {
      Some(result)
    } else {
      None
    }
  }

  fn get_attribute_bool(
    &self,
    attribute_id: abi::envoy_dynamic_module_type_attribute_id,
  ) -> Option<bool> {
    let mut result: bool = false;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_attribute_bool(
        self.raw,
        attribute_id,
        &mut result as *mut _ as *mut _,
      )
    };
    if success {
      Some(result)
    } else {
      None
    }
  }

  fn get_direct_remote_address(&self) -> Option<(EnvoyBuffer<'_>, u32)> {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let mut port: u32 = 0;
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_direct_remote_address(
        self.raw,
        &mut address as *mut _ as *mut _,
        &mut port,
      )
    };
    if !result || address.length == 0 || address.ptr.is_null() {
      return None;
    }
    Some((
      unsafe { EnvoyBuffer::new_from_raw(address.ptr as *const _, address.length) },
      port,
    ))
  }

  fn get_direct_local_address(&self) -> (Option<(EnvoyBuffer<'_>, u32)>, bool) {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let mut port: u32 = 0;
    let mut restored = false;
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_direct_local_address(
        self.raw,
        &mut address as *mut _ as *mut _,
        &mut port,
        &mut restored,
      )
    };
    if !result || address.length == 0 || address.ptr.is_null() {
      return (None, restored);
    }
    (
      Some((
        unsafe { EnvoyBuffer::new_from_raw(address.ptr as *const _, address.length) },
        port,
      )),
      restored,
    )
  }

  fn add_proxy_protocol_connection_state(&mut self) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_add_proxy_protocol_connection_state(
        self.raw,
      )
    }
  }

  fn get_ssl_uri_sans(&self) -> Vec<EnvoyBuffer<'_>> {
    let size =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_get_ssl_uri_sans_size(self.raw) };
    if size == 0 {
      return Vec::new();
    }

    let mut sans_buffers: Vec<EnvoyBuffer> = Vec::with_capacity(size);
    let ok = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_uri_sans(
        self.raw,
        sans_buffers.as_mut_ptr() as *mut abi::envoy_dynamic_module_type_envoy_buffer,
      )
    };
    if !ok {
      return Vec::new();
    }
    unsafe {
      sans_buffers.set_len(size);
    }
    sans_buffers
  }

  fn get_ssl_dns_sans(&self) -> Vec<EnvoyBuffer<'_>> {
    let size =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_get_ssl_dns_sans_size(self.raw) };
    if size == 0 {
      return Vec::new();
    }

    let mut sans_buffers: Vec<EnvoyBuffer> = Vec::with_capacity(size);
    let ok = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_dns_sans(
        self.raw,
        sans_buffers.as_mut_ptr() as *mut abi::envoy_dynamic_module_type_envoy_buffer,
      )
    };
    if !ok {
      return Vec::new();
    }
    unsafe {
      sans_buffers.set_len(size);
    }
    sans_buffers
  }

  fn get_ssl_subject(&self) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_subject(
        self.raw,
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
    } else {
      None
    }
  }

  fn get_ssl_issuer(&self) -> Option<EnvoyBuffer<'_>> {
    ssl_string(
      self.raw,
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_issuer,
    )
  }

  fn get_ssl_peer_certificate_chain(&self) -> Vec<EnvoyBuffer<'_>> {
    ssl_strings(
      self.raw,
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_peer_certificate_chain_size,
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_peer_certificate_chain,
    )
  }

  fn get_ssl_local_uri_sans(&self) -> Vec<EnvoyBuffer<'_>> {
    ssl_strings(
      self.raw,
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_local_uri_sans_size,
      abi::envoy_dynamic_module_callback_network_filter_get_ssl_local_uri_sans,
    )
  }

  fn set_filter_state_bytes(&mut self, key: &[u8], value: &[u8]) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_filter_state_bytes(
        self.raw,
        bytes_to_module_buffer(key),
        abi::envoy_dynamic_module_type_module_buffer {
          ptr: value.as_ptr() as abi::envoy_dynamic_module_type_buffer_module_ptr,
          length: value.len(),
        },
      )
    }
  }

  fn get_filter_state_bytes(&self, key: &[u8]) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_filter_state_bytes(
        self.raw,
        bytes_to_module_buffer(key),
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
    } else {
      None
    }
  }

  fn set_filter_state_typed(&mut self, key: &[u8], value: &[u8]) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_filter_state_typed(
        self.raw,
        bytes_to_module_buffer(key),
        bytes_to_module_buffer(value),
      )
    }
  }

  fn get_filter_state_typed(&self, key: &[u8]) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_filter_state_typed(
        self.raw,
        bytes_to_module_buffer(key),
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const _, result.length) })
    } else {
      None
    }
  }

  fn set_dynamic_metadata_string(&mut self, namespace: &str, key: &str, value: &str) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_string(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        str_to_module_buffer(value),
      )
    }
  }

  fn set_dynamic_metadata_bytes(&mut self, namespace: &str, key: &str, value: &[u8]) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_string(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        bytes_to_module_buffer(value),
      )
    }
  }

  fn set_dynamic_metadata_string_batch(&mut self, namespace: &str, entries: &[(&str, &str)]) {
    type KvPair<'a> = (&'a str, &'a str);

    debug_assert!({
      let pair: KvPair<'_> = ("test", "value");
      let constructed = abi::envoy_dynamic_module_type_module_key_value_pair {
        key_ptr: pair.0.as_ptr() as *const _,
        key_length: pair.0.len(),
        value_ptr: pair.1.as_ptr() as *const _,
        value_length: pair.1.len(),
      };
      let punned = unsafe {
        std::mem::transmute::<KvPair, abi::envoy_dynamic_module_type_module_key_value_pair>(pair)
      };
      constructed == punned
    });

    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_string_batch(
        self.raw,
        str_to_module_buffer(namespace),
        entries.as_ptr() as *const abi::envoy_dynamic_module_type_module_key_value_pair,
        entries.len(),
      )
    }
  }

  fn set_dynamic_metadata_struct(&mut self, namespace: &str, serialized_struct: &[u8]) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_struct(
        self.raw,
        str_to_module_buffer(namespace),
        bytes_to_module_buffer(serialized_struct),
      )
    }
  }

  fn set_dynamic_typed_metadata(&mut self, namespace: &str, serialized_any: &[u8]) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_typed_metadata(
        self.raw,
        str_to_module_buffer(namespace),
        bytes_to_module_buffer(serialized_any),
      )
    }
  }

  fn get_dynamic_metadata_string(&self, namespace: &str, key: &str) -> Option<EnvoyBuffer<'_>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_dynamic_metadata_string(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      Some(unsafe { EnvoyBuffer::new_from_raw(result.ptr as *const u8, result.length) })
    } else {
      None
    }
  }

  fn set_dynamic_metadata_number(&mut self, namespace: &str, key: &str, value: f64) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_number(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        value,
      )
    }
  }

  fn get_dynamic_metadata_number(&self, namespace: &str, key: &str) -> Option<f64> {
    let mut result: f64 = 0.0;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_dynamic_metadata_number(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        &mut result,
      )
    };
    if success {
      Some(result)
    } else {
      None
    }
  }

  fn set_dynamic_metadata_bool(&mut self, namespace: &str, key: &str, value: bool) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_dynamic_metadata_bool(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        value,
      )
    }
  }

  fn get_dynamic_metadata_bool(&self, namespace: &str, key: &str) -> Option<bool> {
    let mut result: bool = false;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_dynamic_metadata_bool(
        self.raw,
        str_to_module_buffer(namespace),
        str_to_module_buffer(key),
        &mut result,
      )
    };
    if success {
      Some(result)
    } else {
      None
    }
  }

  fn set_socket_option_int(
    &mut self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
    value: i64,
  ) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_socket_option_int(
        self.raw, level, name, state, value,
      )
    }
  }

  fn set_socket_option_bytes(
    &mut self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
    value: &[u8],
  ) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_set_socket_option_bytes(
        self.raw,
        level,
        name,
        state,
        abi::envoy_dynamic_module_type_module_buffer {
          ptr: value.as_ptr() as *const _,
          length: value.len(),
        },
      )
    }
  }

  fn get_socket_option_int(
    &self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
  ) -> Option<i64> {
    let mut value: i64 = 0;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_socket_option_int(
        self.raw, level, name, state, &mut value,
      )
    };
    if success {
      Some(value)
    } else {
      None
    }
  }

  fn get_socket_option_bytes(
    &self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
  ) -> Option<Vec<u8>> {
    let mut result = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_get_socket_option_bytes(
        self.raw,
        level,
        name,
        state,
        &mut result as *mut _ as *mut _,
      )
    };
    if success && !result.ptr.is_null() && result.length > 0 {
      let slice = unsafe {
        crate::ffi_helpers::slice_from_raw_or_empty(result.ptr as *const u8, result.length)
      };
      Some(slice.to_vec())
    } else {
      None
    }
  }

  fn get_socket_options(&self) -> Vec<SocketOption> {
    let size =
      unsafe { abi::envoy_dynamic_module_callback_network_get_socket_options_size(self.raw) };
    if size == 0 {
      return Vec::new();
    }
    let mut options: Vec<abi::envoy_dynamic_module_type_socket_option> = vec![
      abi::envoy_dynamic_module_type_socket_option {
        level: 0,
        name: 0,
        state: abi::envoy_dynamic_module_type_socket_option_state::Prebind,
        value_type: abi::envoy_dynamic_module_type_socket_option_value_type::Int,
        int_value: 0,
        byte_value: abi::envoy_dynamic_module_type_envoy_buffer {
          ptr: std::ptr::null(),
          length: 0,
        },
      };
      size
    ];
    unsafe {
      abi::envoy_dynamic_module_callback_network_get_socket_options(self.raw, options.as_mut_ptr())
    };

    options
      .into_iter()
      .map(|opt| {
        let value = match opt.value_type {
          abi::envoy_dynamic_module_type_socket_option_value_type::Int => {
            SocketOptionValue::Int(opt.int_value)
          },
          abi::envoy_dynamic_module_type_socket_option_value_type::Bytes => {
            if !opt.byte_value.ptr.is_null() && opt.byte_value.length > 0 {
              let bytes = unsafe {
                crate::ffi_helpers::slice_from_raw_or_empty(
                  opt.byte_value.ptr as *const u8,
                  opt.byte_value.length,
                )
                .to_vec()
              };
              SocketOptionValue::Bytes(bytes)
            } else {
              SocketOptionValue::Bytes(Vec::new())
            }
          },
        };
        SocketOption {
          level: opt.level,
          name: opt.name,
          state: opt.state,
          value,
        }
      })
      .collect()
  }

  fn send_http_callout<'a>(
    &mut self,
    cluster_name: &'a str,
    headers: Vec<(&'a str, &'a [u8])>,
    body: Option<&'a [u8]>,
    timeout_milliseconds: u64,
  ) -> (abi::envoy_dynamic_module_type_http_callout_init_result, u64) {
    let mut callout_id: u64 = 0;

    // Convert headers to module HTTP headers.
    let module_headers: Vec<abi::envoy_dynamic_module_type_module_http_header> = headers
      .iter()
      .map(|(k, v)| abi::envoy_dynamic_module_type_module_http_header {
        key_ptr: k.as_ptr() as *const _,
        key_length: k.len(),
        value_ptr: v.as_ptr() as *const _,
        value_length: v.len(),
      })
      .collect();

    let body_buffer = match body {
      Some(b) => abi::envoy_dynamic_module_type_module_buffer {
        ptr: b.as_ptr() as *const _,
        length: b.len(),
      },
      None => abi::envoy_dynamic_module_type_module_buffer {
        ptr: std::ptr::null(),
        length: 0,
      },
    };

    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_http_callout(
        self.raw,
        &mut callout_id,
        str_to_module_buffer(cluster_name),
        module_headers.as_ptr() as *mut _,
        module_headers.len(),
        body_buffer,
        timeout_milliseconds,
      )
    };

    (result, callout_id)
  }

  fn upstream_connect(
    &mut self,
    cluster_name: &str,
    options: &UpstreamConnectOptions,
  ) -> UpstreamConnectResult {
    use abi::envoy_dynamic_module_type_network_filter_upstream_connect_result as R;
    let mut connection_id: u64 = 0;
    let mut reason =
      abi::envoy_dynamic_module_type_network_filter_upstream_failure_reason::LocalConnectionFailure;
    let raw_options = raw_connect_options(options);
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_connect(
        self.raw,
        str_to_module_buffer(cluster_name),
        &raw_options,
        &mut connection_id,
        &mut reason,
      )
    };
    match result {
      R::Ready => UpstreamConnectResult::Ready(connection_id),
      R::Pending => UpstreamConnectResult::Pending(connection_id),
      R::ClusterNotFound => UpstreamConnectResult::ClusterNotFound,
      R::NoHealthyUpstream => UpstreamConnectResult::NoHealthyUpstream,
      R::Failed => UpstreamConnectResult::Failed(reason),
    }
  }

  fn cluster_choose_host<'a>(
    &'a mut self,
    cluster_name: &str,
    options: &UpstreamConnectOptions,
  ) -> Option<(u64, EnvoyBuffer<'a>)> {
    let raw_options = raw_connect_options(options);
    let mut host_id: u64 = 0;
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let chosen = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_choose_host(
        self.raw,
        str_to_module_buffer(cluster_name),
        &raw_options,
        &mut host_id,
        &mut address,
      )
    };
    chosen.then(|| {
      (host_id, unsafe {
        EnvoyBuffer::new_from_raw(address.ptr as *const _, address.length)
      })
    })
  }

  fn write_to(&mut self, connection_id: u64, data: &[u8], end_stream: bool) -> bool {
    let mut piece = bytes_to_module_buffer(data);
    // SAFETY: without a release, Envoy copies the piece before this returns.
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_write_pieces(
        self.raw,
        connection_id,
        &mut piece,
        1,
        None,
        std::ptr::null_mut(),
        end_stream,
      )
    }
  }

  fn cluster_resource_acquire(
    &mut self,
    cluster: &str,
    resource: abi::envoy_dynamic_module_type_network_filter_cluster_resource,
    high_priority: bool,
  ) -> Option<ClusterResource> {
    let handle = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_resource_acquire(
        self.raw,
        str_to_module_buffer(cluster),
        resource,
        high_priority,
      )
    };
    std::ptr::NonNull::new(handle).map(ClusterResource)
  }

  fn upstream_release(&mut self, connection_id: u64, state: Option<UpstreamState>) -> bool {
    let state = state.map_or(std::ptr::null_mut(), upstream_state_into_raw);
    let released = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_release(
        self.raw,
        connection_id,
        state,
      )
    };
    if !released && !state.is_null() {
      drop(unsafe { upstream_state_from_raw(state) });
    }
    released
  }

  fn upstream_take_state(&mut self, connection_id: u64) -> Option<UpstreamState> {
    let state = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_take_state(self.raw, connection_id)
    };
    (!state.is_null()).then(|| unsafe { upstream_state_from_raw(state) })
  }

  fn upstream_close(&mut self, connection_id: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_close(self.raw, connection_id)
    }
  }

  fn upstream_read_disable(&mut self, connection_id: u64, disable: bool) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_read_disable(
        self.raw,
        connection_id,
        disable,
      )
    }
  }

  fn upstream_is_draining(&self, connection_id: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_is_draining(
        self.raw,
        connection_id,
      )
    }
  }

  fn new_retry_priority(&mut self, config: &[u8], max_retries: u32) -> Option<u64> {
    let id = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_retry_priority_new(
        self.raw,
        bytes_to_module_buffer(config),
        max_retries,
      )
    };
    (id != 0).then_some(id)
  }

  fn retry_priority_on_host_attempted(
    &mut self,
    retry_priority_id: u64,
    connection_id: u64,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_retry_priority_on_host_attempted(
        self.raw,
        retry_priority_id,
        connection_id,
      )
    }
  }

  fn delete_retry_priority(&mut self, retry_priority_id: u64) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_retry_priority_delete(
        self.raw,
        retry_priority_id,
      )
    }
  }

  fn upstream_host(&self, connection_id: u64) -> Option<UpstreamHost<'_>> {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let mut hostname = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let mut id = 0;
    let mut tls = false;
    if !unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_get_host(
        self.raw,
        connection_id,
        &mut address,
        &mut hostname,
        &mut id,
        &mut tls,
      )
    } {
      return None;
    }
    Some(unsafe {
      UpstreamHost {
        address: EnvoyBuffer::new_from_raw(address.ptr as *const u8, address.length),
        hostname: EnvoyBuffer::new_from_raw(hostname.ptr as *const u8, hostname.length),
        id,
        tls,
      }
    })
  }

  fn negotiated_protocol(&self, connection_id: u64) -> Option<EnvoyBuffer<'_>> {
    let mut protocol = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    if !unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_negotiated_protocol(
        self.raw,
        connection_id,
        &mut protocol,
      )
    } {
      return None;
    }
    Some(unsafe { EnvoyBuffer::new_from_raw(protocol.ptr as *const u8, protocol.length) })
  }

  fn upstream_local_address(&self, connection_id: u64) -> Option<EnvoyBuffer<'_>> {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    if !unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_get_local_address(
        self.raw,
        connection_id,
        &mut address,
      )
    } {
      return None;
    }
    Some(unsafe { EnvoyBuffer::new_from_raw(address.ptr as *const u8, address.length) })
  }

  fn upstream_report_host(
    &mut self,
    connection_id: u64,
    report: abi::envoy_dynamic_module_type_network_filter_upstream_host_report,
    http_status: u32,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_upstream_report_host(
        self.raw,
        connection_id,
        report,
        http_status,
      )
    }
  }

  fn cluster_charge_response(
    &mut self,
    cluster_name: &str,
    connection_id: u64,
    prefix: &str,
    upstream_canary: bool,
    internal_request: bool,
    virtual_host_name: &str,
    virtual_cluster_name: &str,
    route_stat_prefix: &str,
    response_code: Option<u32>,
    exclude_http_code_stats: bool,
    response_time_ms: Option<u64>,
  ) -> bool {
    // A status of 0 or a time of u64::MAX tells Envoy to charge none.
    let response_code = response_code.unwrap_or(0);
    let response_time_ms = response_time_ms.map_or(u64::MAX, |ms| ms.min(u64::MAX - 1));
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_charge_response(
        self.raw,
        str_to_module_buffer(cluster_name),
        connection_id,
        str_to_module_buffer(prefix),
        upstream_canary,
        internal_request,
        str_to_module_buffer(virtual_host_name),
        str_to_module_buffer(virtual_cluster_name),
        str_to_module_buffer(route_stat_prefix),
        response_code,
        exclude_http_code_stats,
        response_time_ms,
      )
    }
  }

  fn cluster_charge_grpc_stat(
    &mut self,
    cluster_name: &str,
    protocol: abi::envoy_dynamic_module_type_network_filter_cluster_grpc_protocol,
    service: &[u8],
    method: &[u8],
    configured_names: bool,
    stat: abi::envoy_dynamic_module_type_network_filter_cluster_grpc_stat,
    grpc_status: &[u8],
    value: u64,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_charge_grpc_stat(
        self.raw,
        str_to_module_buffer(cluster_name),
        protocol,
        bytes_to_module_buffer(service),
        bytes_to_module_buffer(method),
        configured_names,
        stat,
        bytes_to_module_buffer(grpc_status),
        value,
      )
    }
  }

  fn cluster_increment_counter(&mut self, cluster_name: &str, name: &str, value: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_cluster_increment_counter(
        self.raw,
        str_to_module_buffer(cluster_name),
        str_to_module_buffer(name),
        value,
      )
    }
  }

  fn start_span<'a>(
    &mut self,
    request_headers: &'a [(&'a [u8], &'a [u8])],
    egress: bool,
    spawn_upstream_span: bool,
    traced: bool,
    reason: abi::envoy_dynamic_module_type_network_filter_trace_reason,
    start_time_ns: u64,
  ) -> Option<NetworkSpan> {
    let headers = to_module_http_headers(request_headers);
    let span = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_start_span(
        self.raw,
        headers.as_ptr(),
        headers.len(),
        egress,
        spawn_upstream_span,
        traced,
        reason,
        start_time_ns,
      )
    };
    std::ptr::NonNull::new(span).map(NetworkSpan)
  }

  fn trace_context_changes(&mut self) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let size = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_trace_context_changes_size(self.raw)
    };
    if size == 0 {
      return Vec::new();
    }
    let mut changes = vec![
      abi::envoy_dynamic_module_type_envoy_http_header {
        key_ptr: std::ptr::null_mut(),
        key_length: 0,
        value_ptr: std::ptr::null_mut(),
        value_length: 0,
      };
      size
    ];
    let written = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_trace_context_changes(
        self.raw,
        changes.as_mut_ptr(),
      )
    };
    changes.truncate(written.min(size));
    changes
      .iter()
      .map(|change| {
        let bytes = |ptr: *const u8, length: usize| {
          if length == 0 {
            Vec::new()
          } else {
            unsafe { std::slice::from_raw_parts(ptr, length) }.to_vec()
          }
        };
        (
          bytes(change.key_ptr as *const u8, change.key_length),
          (!change.value_ptr.is_null())
            .then(|| bytes(change.value_ptr as *const u8, change.value_length)),
        )
      })
      .collect()
  }

  fn span_log(&mut self, span: &NetworkSpan, timestamp_ns: u64, event: &str) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_span_log(
        self.raw,
        span.raw(),
        timestamp_ns,
        str_to_module_buffer(event),
      )
    }
  }

  fn span_spawn_child(
    &mut self,
    span: &NetworkSpan,
    egress: bool,
    spawn_upstream_span: bool,
    name: &str,
    start_time_ns: u64,
  ) -> Option<NetworkSpan> {
    let child = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_span_spawn_child(
        self.raw,
        span.raw(),
        egress,
        spawn_upstream_span,
        str_to_module_buffer(name),
        start_time_ns,
      )
    };
    std::ptr::NonNull::new(child).map(NetworkSpan)
  }

  fn span_inject_context<'a>(
    &mut self,
    span: &NetworkSpan,
    request_headers: &'a [(&'a [u8], &'a [u8])],
    connection_id: u64,
  ) -> bool {
    let headers = to_module_http_headers(request_headers);
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_span_inject_context(
        self.raw,
        span.raw(),
        headers.as_ptr(),
        headers.len(),
        connection_id,
      )
    }
  }

  fn increment_route_stat(
    &mut self,
    virtual_host_name: &str,
    virtual_cluster_name: &str,
    route_stat_prefix: &str,
    stat: abi::envoy_dynamic_module_type_network_filter_route_stat,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_increment_route_stat(
        self.raw,
        str_to_module_buffer(virtual_host_name),
        str_to_module_buffer(virtual_cluster_name),
        str_to_module_buffer(route_stat_prefix),
        stat,
      )
    }
  }

  fn increment_counter(
    &self,
    id: EnvoyCounterId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyCounterId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_increment_counter(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn set_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res =
      unsafe { abi::envoy_dynamic_module_callback_network_filter_set_gauge(self.raw, id, value) };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn increase_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_increment_gauge(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn decrease_gauge(
    &self,
    id: EnvoyGaugeId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyGaugeId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_decrement_gauge(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn record_histogram_value(
    &self,
    id: EnvoyHistogramId,
    value: u64,
  ) -> Result<(), envoy_dynamic_module_type_metrics_result> {
    let EnvoyHistogramId(id) = id;
    let res = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_record_histogram_value(self.raw, id, value)
    };
    if res == envoy_dynamic_module_type_metrics_result::Success {
      Ok(())
    } else {
      Err(res)
    }
  }

  fn get_cluster_http_options(
    &self,
    cluster_name: &str,
    downstream_protocol: abi::envoy_dynamic_module_type_http_protocol,
  ) -> Option<(UpstreamHttpProtocols, ClusterUpstreamHttpProtocolOptions)> {
    let mut options = abi::envoy_dynamic_module_type_network_filter_cluster_http_options {
      protocols: [abi::envoy_dynamic_module_type_http_protocol::Http11; 4],
      protocols_size: 0,
      auto_sni: false,
      auto_san_validation: false,
      override_auto_sni_header: abi::envoy_dynamic_module_type_envoy_buffer {
        ptr: std::ptr::null_mut(),
        length: 0,
      },
      max_stream_duration_ms: 0,
    };
    if !unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_cluster_http_options(
        self.raw,
        str_to_module_buffer(cluster_name),
        downstream_protocol,
        &mut options,
      )
    } {
      return None;
    }
    let header = options.override_auto_sni_header;
    Some((
      UpstreamHttpProtocols {
        protocols: options.protocols,
        len: options.protocols_size.min(options.protocols.len()),
      },
      ClusterUpstreamHttpProtocolOptions {
        auto_sni: options.auto_sni,
        auto_san_validation: options.auto_san_validation,
        max_stream_duration_ms: options.max_stream_duration_ms,
        override_auto_sni_header: if header.ptr.is_null() {
          String::new()
        } else {
          String::from_utf8_lossy(unsafe {
            std::slice::from_raw_parts(header.ptr as *const u8, header.length)
          })
          .into_owned()
        },
      },
    ))
  }

  fn get_cluster_host_count(&self, cluster_name: &str, priority: u32) -> Option<ClusterHostCount> {
    let mut total: usize = 0;
    let mut healthy: usize = 0;
    let mut degraded: usize = 0;
    let success = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_cluster_host_count(
        self.raw,
        str_to_module_buffer(cluster_name),
        priority,
        &mut total as *mut _,
        &mut healthy as *mut _,
        &mut degraded as *mut _,
      )
    };
    if success {
      Some(ClusterHostCount {
        total,
        healthy,
        degraded,
      })
    } else {
      None
    }
  }

  fn get_upstream_host_address(&self) -> Option<(EnvoyBuffer<'_>, u32)> {
    let mut address = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let mut port: u32 = 0;
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_upstream_host_address(
        self.raw,
        &mut address as *mut _ as *mut _,
        &mut port,
      )
    };
    if !result || address.length == 0 || address.ptr.is_null() {
      return None;
    }
    Some((
      unsafe { EnvoyBuffer::new_from_raw(address.ptr as *const u8, address.length) },
      port,
    ))
  }

  fn get_upstream_host_hostname(&self) -> Option<EnvoyBuffer<'_>> {
    let mut hostname = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_upstream_host_hostname(
        self.raw,
        &mut hostname as *mut _ as *mut _,
      )
    };
    if !result || hostname.length == 0 || hostname.ptr.is_null() {
      return None;
    }
    Some(unsafe { EnvoyBuffer::new_from_raw(hostname.ptr as *const u8, hostname.length) })
  }

  fn get_upstream_host_cluster(&self) -> Option<EnvoyBuffer<'_>> {
    let mut cluster_name = abi::envoy_dynamic_module_type_envoy_buffer {
      ptr: std::ptr::null_mut(),
      length: 0,
    };
    let result = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_upstream_host_cluster(
        self.raw,
        &mut cluster_name as *mut _ as *mut _,
      )
    };
    if !result || cluster_name.length == 0 || cluster_name.ptr.is_null() {
      return None;
    }
    Some(unsafe { EnvoyBuffer::new_from_raw(cluster_name.ptr as *const u8, cluster_name.length) })
  }

  fn has_upstream_host(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_has_upstream_host(self.raw) }
  }

  fn get_upstream_connection_id(&self) -> Option<NonZero<u64>> {
    NonZero::new(unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_upstream_connection_id(self.raw)
    })
  }

  fn set_upstream_host(&mut self, cluster_name: &str, address: &str, port: u32) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_host(
        self.raw,
        str_to_module_buffer(cluster_name),
        str_to_module_buffer(address),
        port,
      )
    }
  }

  fn set_upstream_cluster(&mut self, cluster_name: &str) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_cluster(
        self.raw,
        str_to_module_buffer(cluster_name),
      )
    }
  }

  fn set_upstream_local_address(&mut self, address: &str, port: u32) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_local_address(
        self.raw,
        str_to_module_buffer(address),
        port,
      )
    }
  }

  fn set_upstream_transport_failure_reason(&mut self, reason: &str) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_transport_failure_reason(
        self.raw,
        str_to_module_buffer(reason),
      )
    }
  }

  fn set_upstream_local_close_reason(&mut self, reason: &str) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_local_close_reason(
        self.raw,
        str_to_module_buffer(reason),
      )
    }
  }

  fn set_upstream_detected_close_type(
    &mut self,
    close_type: abi::envoy_dynamic_module_type_detected_close_type,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_detected_close_type(
        self.raw, close_type,
      )
    }
  }

  fn set_upstream_request_attempt_count(&mut self, attempt_count: u32) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_set_upstream_request_attempt_count(
        self.raw,
        attempt_count,
      )
    }
  }

  fn record_upstream_timing(
    &mut self,
    event: abi::envoy_dynamic_module_type_upstream_timing_event,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_record_upstream_timing(self.raw, event)
    }
  }

  fn add_upstream_wire_bytes(&mut self, bytes_received: u64, bytes_sent: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_add_upstream_wire_bytes(
        self.raw,
        bytes_received,
        bytes_sent,
      )
    }
  }

  fn add_downstream_wire_bytes(&mut self, bytes_received: u64, bytes_sent: u64) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_add_downstream_wire_bytes(
        self.raw,
        bytes_received,
        bytes_sent,
      )
    }
  }

  fn set_response_flag(&mut self, flag: abi::envoy_dynamic_module_type_response_flag) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_set_response_flag(self.raw, flag) }
  }

  fn add_custom_flag(&mut self, flag: &str) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_add_custom_flag(
        self.raw,
        str_to_module_buffer(flag),
      )
    }
  }

  fn flush_access_log(
    &mut self,
    access_log_type: abi::envoy_dynamic_module_type_access_log_type,
  ) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_flush_access_log(self.raw, access_log_type)
    }
  }

  fn start_downstream_secure_transport(&mut self) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_start_downstream_secure_transport(self.raw)
    }
  }

  fn start_upstream_secure_transport(&mut self) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_start_upstream_secure_transport(self.raw)
    }
  }

  fn get_connection_state(&self) -> abi::envoy_dynamic_module_type_network_connection_state {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_get_connection_state(self.raw) }
  }

  fn read_disable(
    &mut self,
    disable: bool,
  ) -> abi::envoy_dynamic_module_type_network_read_disable_status {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_read_disable(self.raw, disable) }
  }

  fn read_enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_read_enabled(self.raw) }
  }

  fn is_half_close_enabled(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_is_half_close_enabled(self.raw) }
  }

  fn enable_half_close(&mut self, enabled: bool) {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_enable_half_close(self.raw, enabled)
    }
  }

  fn get_buffer_limit(&self) -> u32 {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_get_buffer_limit(self.raw) }
  }

  fn set_buffer_limits(&mut self, limit: u32) {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_set_buffer_limits(self.raw, limit) }
  }

  fn above_high_watermark(&self) -> bool {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_above_high_watermark(self.raw) }
  }
  fn get_connection_write_buffer_length(&self) -> Option<u64> {
    let mut length: u64 = 0;
    let reported = unsafe {
      abi::envoy_dynamic_module_callback_network_filter_get_connection_write_buffer_length(
        self.raw,
        &mut length,
      )
    };
    reported.then_some(length)
  }
  fn enable_write_buffer_drained_events(&mut self) -> bool {
    unsafe {
      abi::envoy_dynamic_module_callback_network_filter_enable_write_buffer_drained_events(self.raw)
    }
  }

  fn new_scheduler(&self) -> impl EnvoyNetworkFilterScheduler + 'static {
    unsafe {
      let scheduler_ptr = abi::envoy_dynamic_module_callback_network_filter_scheduler_new(self.raw);
      EnvoyNetworkFilterSchedulerImpl {
        raw_ptr: scheduler_ptr,
      }
    }
  }

  fn get_worker_index(&self) -> u32 {
    unsafe { abi::envoy_dynamic_module_callback_network_filter_get_worker_index(self.raw) }
  }

  fn new_timer(&self) -> Option<Box<dyn EnvoyNetworkFilterTimer>> {
    let raw_ptr = unsafe { abi::envoy_dynamic_module_callback_network_filter_timer_new(self.raw) };
    if raw_ptr.is_null() {
      return None;
    }
    Some(Box::new(EnvoyNetworkFilterTimerImpl { raw_ptr }))
  }
}

// Network Filter Event Hook Implementations

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_new(
    envoy_filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
    name: abi::envoy_dynamic_module_type_envoy_buffer,
    config: abi::envoy_dynamic_module_type_envoy_buffer,
  ) -> abi::envoy_dynamic_module_type_network_filter_config_module_ptr {
    let mut envoy_filter_config = EnvoyNetworkFilterConfigImpl::new(envoy_filter_config_ptr);
    let name_str =
      unsafe { crate::ffi_helpers::str_lossy_from_raw(name.ptr as *const u8, name.length) };
    let config_slice = unsafe {
      crate::ffi_helpers::slice_from_raw_or_empty(config.ptr as *const u8, config.length)
    };
    init_network_filter_config(
      &mut envoy_filter_config,
      name_str.as_ref(),
      config_slice,
      NEW_NETWORK_FILTER_CONFIG_FUNCTION
        .get()
        .expect("NEW_NETWORK_FILTER_CONFIG_FUNCTION must be set"),
    )
  }
  on_panic = std::ptr::null()
}

pub(crate) fn init_network_filter_config<EC: EnvoyNetworkFilterConfig, ENF: EnvoyNetworkFilter>(
  envoy_filter_config: &mut EC,
  name: &str,
  config: &[u8],
  new_network_filter_config_fn: &NewNetworkFilterConfigFunction<EC, ENF>,
) -> abi::envoy_dynamic_module_type_network_filter_config_module_ptr {
  let network_filter_config = new_network_filter_config_fn(envoy_filter_config, name, config);
  match network_filter_config {
    Some(config) => wrap_into_c_void_ptr!(config),
    None => std::ptr::null(),
  }
}

ffi_export! {
  /// # Safety
  ///
  /// This is an FFI function called by Envoy. All pointer arguments must be valid as guaranteed
  /// by the Envoy dynamic module ABI.
  unsafe fn envoy_dynamic_module_on_network_filter_config_destroy(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
  ) {
    drop_wrapped_c_void_ptr!(
      filter_config_ptr,
      NetworkFilterConfig<EnvoyNetworkFilterImpl>
    );
  }
}

ffi_export! {
  /// # Safety
  ///
  /// This is an FFI function called by Envoy. All pointer arguments must be valid as guaranteed
  /// by the Envoy dynamic module ABI.
  unsafe fn envoy_dynamic_module_on_network_filter_new(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    envoy_filter_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
  ) -> abi::envoy_dynamic_module_type_network_filter_module_ptr {
    let mut envoy_filter = EnvoyNetworkFilterImpl::new(envoy_filter_ptr);
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      &**raw
    };
    envoy_dynamic_module_on_network_filter_new_impl(&mut envoy_filter, filter_config)
  }
  on_panic = std::ptr::null()
}

pub(crate) fn envoy_dynamic_module_on_network_filter_new_impl(
  envoy_filter: &mut EnvoyNetworkFilterImpl,
  filter_config: &dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>,
) -> abi::envoy_dynamic_module_type_network_filter_module_ptr {
  let filter = filter_config.new_network_filter(envoy_filter);
  wrap_into_c_void_ptr!(filter)
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_new_connection(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_new_connection(&mut EnvoyNetworkFilterImpl::new(envoy_ptr))
  }
  on_panic = abi::envoy_dynamic_module_type_on_network_filter_data_status::StopIteration
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_read(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    data_length: usize,
    end_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_read(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      data_length,
      end_stream,
    )
  }
  on_panic = abi::envoy_dynamic_module_type_on_network_filter_data_status::StopIteration
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_write(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    data_length: usize,
    end_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_network_filter_data_status {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_write(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      data_length,
      end_stream,
    )
  }
  on_panic = abi::envoy_dynamic_module_type_on_network_filter_data_status::StopIteration
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_event(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_event(&mut EnvoyNetworkFilterImpl::new(envoy_ptr), event);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_destroy(
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) {
    let _ =
      unsafe { Box::from_raw(filter_ptr as *mut Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>) };
  }
}

ffi_export! {
  /// # Safety
  /// Caller must ensure `filter_ptr`, `headers`, and `body_chunks` point to valid memory for the
  /// provided sizes, and that the pointed-to data lives for the duration of this call.
  unsafe fn envoy_dynamic_module_on_network_filter_http_callout_done(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    callout_id: u64,
    result: abi::envoy_dynamic_module_type_http_callout_result,
    headers: *const abi::envoy_dynamic_module_type_envoy_http_header,
    headers_size: usize,
    body_chunks: *const abi::envoy_dynamic_module_type_envoy_buffer,
    body_chunks_size: usize,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };

    // Convert headers to Vec<(EnvoyBuffer, EnvoyBuffer)>.
    let headers_slice =
      unsafe { crate::ffi_helpers::slice_from_raw_or_empty(headers, headers_size) };
    let header_vec: Vec<(EnvoyBuffer, EnvoyBuffer)> = headers_slice
      .iter()
      .map(|h| {
        (
          unsafe { EnvoyBuffer::new_from_raw(h.key_ptr as *const _, h.key_length) },
          unsafe { EnvoyBuffer::new_from_raw(h.value_ptr as *const _, h.value_length) },
        )
      })
      .collect();

    // Convert body chunks to Vec<EnvoyBuffer>.
    let chunks_slice =
      unsafe { crate::ffi_helpers::slice_from_raw_or_empty(body_chunks, body_chunks_size) };
    let body_vec: Vec<EnvoyBuffer> = chunks_slice
      .iter()
      .map(|c| unsafe { EnvoyBuffer::new_from_raw(c.ptr as *const _, c.length) })
      .collect();

    filter.on_http_callout_done(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      callout_id,
      result,
      header_vec,
      body_vec,
    );
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_scheduled(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    event_id: u64,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_scheduled(&mut EnvoyNetworkFilterImpl::new(envoy_ptr), event_id);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_scheduled(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    event_id: u64,
  ) {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    filter_config.on_config_scheduled(event_id);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_timer_fired(
    filter_config_envoy_ptr: abi::envoy_dynamic_module_type_network_filter_config_envoy_ptr,
    filter_config_module_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    timer_ptr: abi::envoy_dynamic_module_type_network_filter_config_timer_module_ptr,
  ) {
    let filter_config = {
      let raw =
        filter_config_module_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    // Non-owning reference so the config can re-arm the timer it already owns.
    let timer_ref = EnvoyNetworkFilterConfigTimerRef { raw_ptr: timer_ptr };
    filter_config.on_config_timer_fired(
      &mut EnvoyNetworkFilterConfigImpl::new(filter_config_envoy_ptr),
      &timer_ref,
    );
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_route_configuration(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    route_config_name: abi::envoy_dynamic_module_type_envoy_buffer,
    route_configuration: abi::envoy_dynamic_module_type_envoy_buffer,
    version: abi::envoy_dynamic_module_type_envoy_buffer,
  ) -> bool {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    let text = |b: abi::envoy_dynamic_module_type_envoy_buffer| {
      let bytes = unsafe { EnvoyBuffer::new_from_raw(b.ptr as *const _, b.length) };
      String::from_utf8_lossy(bytes.as_slice()).into_owned()
    };
    let (ptr, length) = (route_configuration.ptr, route_configuration.length);
    let route_configuration = unsafe { EnvoyBuffer::new_from_raw(ptr as *const _, length) };
    filter_config.on_route_configuration(
      &text(route_config_name),
      route_configuration.as_slice(),
      &text(version),
    )
  }
  on_panic = false
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_generic_secret(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    subscription_id: u64,
    secret: abi::envoy_dynamic_module_type_envoy_buffer,
  ) {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    let secret = unsafe { EnvoyBuffer::new_from_raw(secret.ptr as *const _, secret.length) };
    filter_config.on_generic_secret(subscription_id, secret.as_slice());
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_grpc_stream_message(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    stream_id: u64,
    message: abi::envoy_dynamic_module_type_envoy_buffer,
  ) {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    let message = unsafe { EnvoyBuffer::new_from_raw(message.ptr as *const _, message.length) };
    filter_config.on_config_grpc_stream_message(stream_id, message.as_slice());
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_grpc_stream_close(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    stream_id: u64,
    grpc_status: u64,
    message: abi::envoy_dynamic_module_type_envoy_buffer,
  ) {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    let message = unsafe { EnvoyBuffer::new_from_raw(message.ptr as *const _, message.length) };
    filter_config.on_config_grpc_stream_close(stream_id, grpc_status, message.as_slice());
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_config_thread_timer_fired(
    filter_config_ptr: abi::envoy_dynamic_module_type_network_filter_config_module_ptr,
    timer_id: u64,
  ) {
    let filter_config = {
      let raw = filter_config_ptr as *const *const dyn NetworkFilterConfig<EnvoyNetworkFilterImpl>;
      unsafe { &**raw }
    };
    filter_config.on_config_thread_timer_fired(timer_id);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_above_write_buffer_high_watermark(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_above_write_buffer_high_watermark(&mut EnvoyNetworkFilterImpl::new(envoy_ptr));
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_below_write_buffer_low_watermark(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_below_write_buffer_low_watermark(&mut EnvoyNetworkFilterImpl::new(envoy_ptr));
  }
}
ffi_export! {
  fn envoy_dynamic_module_on_network_filter_timer_fired(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    timer_ptr: abi::envoy_dynamic_module_type_network_filter_timer_module_ptr,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    // Non-owning reference so the module can re-arm the timer it already owns.
    let timer_ref = EnvoyNetworkFilterTimerRef { raw_ptr: timer_ptr };
    filter.on_timer_fired(&mut EnvoyNetworkFilterImpl::new(envoy_ptr), &timer_ref);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_drain(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_drain(&mut EnvoyNetworkFilterImpl::new(envoy_ptr));
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_write_buffer_drained(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_write_buffer_drained(&mut EnvoyNetworkFilterImpl::new(envoy_ptr));
  }
}

ffi_export! {
  #[allow(clippy::not_unsafe_ptr_arg_deref)]
  fn envoy_dynamic_module_on_network_filter_upstream_state_destroy(
    state: abi::envoy_dynamic_module_type_network_filter_upstream_state_module_ptr,
  ) {
    drop(unsafe { upstream_state_from_raw(state) });
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_upstream_ready(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_upstream_ready(&mut EnvoyNetworkFilterImpl::new(envoy_ptr), connection_id);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_upstream_failure(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
    reason: abi::envoy_dynamic_module_type_network_filter_upstream_failure_reason,
    transport_failure_reason: abi::envoy_dynamic_module_type_envoy_buffer,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    let transport_failure_reason = unsafe {
      EnvoyBuffer::new_from_raw(
        transport_failure_reason.ptr as *const _,
        transport_failure_reason.length,
      )
    };
    filter.on_upstream_failure(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      connection_id,
      reason,
      transport_failure_reason,
    );
  }
}

ffi_export! {
  /// # Safety
  /// Caller must ensure `chunks` points to `chunks_size` valid buffers that live for the duration
  /// of this call.
  unsafe fn envoy_dynamic_module_on_network_filter_upstream_data(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
    chunks: *const abi::envoy_dynamic_module_type_envoy_buffer,
    chunks_size: usize,
    end_stream: bool,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    let data = unsafe {
      crate::ffi_helpers::slice_from_raw_or_empty(chunks as *const EnvoyBuffer, chunks_size)
    };
    filter.on_upstream_data(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      connection_id,
      data,
      end_stream,
    );
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_upstream_close(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
    event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_upstream_close(&mut EnvoyNetworkFilterImpl::new(envoy_ptr), connection_id, event);
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_upstream_above_write_buffer_high_watermark(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_upstream_above_write_buffer_high_watermark(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      connection_id,
    );
  }
}

ffi_export! {
  fn envoy_dynamic_module_on_network_filter_upstream_below_write_buffer_low_watermark(
    envoy_ptr: abi::envoy_dynamic_module_type_network_filter_envoy_ptr,
    filter_ptr: abi::envoy_dynamic_module_type_network_filter_module_ptr,
    connection_id: u64,
  ) {
    // The hooks only ever take a shared reference to the filter, since Envoy can re-enter a hook
    // of the same filter from inside another one.
    let filter = filter_ptr as *const Box<dyn NetworkFilter<EnvoyNetworkFilterImpl>>;
    let filter = unsafe { &*filter };
    filter.on_upstream_below_write_buffer_low_watermark(
      &mut EnvoyNetworkFilterImpl::new(envoy_ptr),
      connection_id,
    );
  }
}
