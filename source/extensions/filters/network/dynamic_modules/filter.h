#pragma once

#include <atomic>
#include <deque>
#include <string>

#include "envoy/access_log/access_log.h"
#include "envoy/event/deferred_deletable.h"
#include "envoy/event/timer.h"
#include "envoy/http/async_client.h"
#include "envoy/network/connection.h"
#include "envoy/network/filter.h"
#include "envoy/tcp/conn_pool.h"

#include "source/common/common/logger.h"
#include "source/extensions/dynamic_modules/dynamic_modules.h"
#include "source/extensions/dynamic_modules/scheduler.h"
#include "source/extensions/filters/network/dynamic_modules/filter_config.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace NetworkFilters {

class DynamicModuleNetworkFilter;
using DynamicModuleNetworkFilterSharedPtr = std::shared_ptr<DynamicModuleNetworkFilter>;
using DynamicModuleNetworkFilterWeakPtr = std::weak_ptr<DynamicModuleNetworkFilter>;

/**
 * A network filter that uses a dynamic module. Corresponds to a single TCP connection.
 */
class DynamicModuleNetworkFilter : public Network::Filter,
                                   public Network::ConnectionCallbacks,
                                   public AccessLog::Instance,
                                   public std::enable_shared_from_this<DynamicModuleNetworkFilter>,
                                   public Logger::Loggable<Logger::Id::dynamic_modules> {
public:
  DynamicModuleNetworkFilter(DynamicModuleNetworkFilterConfigSharedPtr config);
  ~DynamicModuleNetworkFilter() override;

  // ---------- Network::ReadFilter ----------
  Network::FilterStatus onData(Buffer::Instance& data, bool end_stream) override;
  Network::FilterStatus onNewConnection() override;
  void initializeReadFilterCallbacks(Network::ReadFilterCallbacks& callbacks) override;

  // ---------- Network::WriteFilter ----------
  Network::FilterStatus onWrite(Buffer::Instance& data, bool end_stream) override;
  void initializeWriteFilterCallbacks(Network::WriteFilterCallbacks& callbacks) override;

  // ---------- Network::ConnectionCallbacks ----------
  void onEvent(Network::ConnectionEvent event) override;
  void onAboveWriteBufferHighWatermark() override;
  void onBelowWriteBufferLowWatermark() override;

  // ---------- AccessLog::Instance ----------
  void log(const Formatter::Context& log_context,
           const StreamInfo::StreamInfo& stream_info) override;

  // Accessors for ABI callbacks.
  Network::ReadFilterCallbacks* readCallbacks() { return read_callbacks_; }
  Network::WriteFilterCallbacks* writeCallbacks() { return write_callbacks_; }
  Buffer::Instance* currentReadBuffer() {
    if (current_read_buffer_ != nullptr) {
      return current_read_buffer_;
    }
    // Outside on_read the connection read buffer stays valid for the connection lifetime, so use it
    // rather than the possibly transient buffer on_read received.
    return read_callbacks_ != nullptr ? read_callbacks_->readBuffer().ptr() : nullptr;
  }
  Buffer::Instance* currentWriteBuffer() { return current_write_buffer_; }

  // Test-only setters for buffer pointers.
  void setCurrentReadBufferForTest(Buffer::Instance* buffer) { current_read_buffer_ = buffer; }
  void setCurrentWriteBufferForTest(Buffer::Instance* buffer) { current_write_buffer_ = buffer; }

  // RAII guard placed at each event hook that can invoke a module filter-state getter. Nested hooks
  // share the outermost scope, so the returned views stay valid until the outermost hook returns
  // and are then cleared.
  class HookScope {
  public:
    explicit HookScope(DynamicModuleNetworkFilter& filter) : filter_(filter) {
      ++filter_.hook_depth_;
    }
    ~HookScope() {
      if (--filter_.hook_depth_ == 0) {
        filter_.filter_state_scratch_.clear();
      }
    }

  private:
    DynamicModuleNetworkFilter& filter_;
  };

  // Test-only accessor for the number of buffered filter-state getter results.
  size_t filterStateScratchSizeForTest() const { return filter_state_scratch_.size(); }

  // Scratch buffer for serialized typed filter-state getter results. A deque keeps stable element
  // addresses, so consecutive getter calls in the same hook stay valid until the hook returns.
  std::deque<std::string> filter_state_scratch_;

  // Depth of nested event hooks. The scratch is cleared when the outermost hook returns.
  uint32_t hook_depth_ = 0;

  // Test-only setter for callbacks.
  void setCallbacksForTest(Network::ReadFilterCallbacks* read_callbacks) {
    read_callbacks_ = read_callbacks;
  }

  /**
   * Continue reading after returning StopIteration.
   */
  void continueReading();

  /**
   * Close the connection.
   */
  void close(Network::ConnectionCloseType close_type);

  /**
   * Write data to the connection.
   */
  void write(Buffer::Instance& data, bool end_stream);

  /**
   * Check if the filter has been destroyed.
   */
  bool isDestroyed() const { return destroyed_; }

  /**
   * Check if the filter has passed the new connection to the module.
   */
  bool newConnectionPassedToModule() const { return new_connection_passed_to_module_; }

  /**
   * Flush the configured access logs with the given type. A periodic flush also snapshots the
   * bytes meters of the connection, as the TCP proxy does.
   */
  void flushAccessLog(AccessLog::AccessLogType access_log_type);

  /**
   * Get the filter configuration.
   */
  const DynamicModuleNetworkFilterConfig& getFilterConfig() const { return *config_; }

  /**
   * Get the connection.
   */
  Network::Connection& connection() { return read_callbacks_->connection(); }

  /**
   * Sends an HTTP callout to the specified cluster with the given message.
   */
  envoy_dynamic_module_type_http_callout_init_result
  sendHttpCallout(uint64_t* callout_id_out, absl::string_view cluster_name,
                  Http::RequestMessagePtr&& message, uint64_t timeout_milliseconds);

  /**
   * Gets a connection to a host of the cluster from its TCP connection pool. See
   * envoy_dynamic_module_callback_network_filter_upstream_connect.
   */
  envoy_dynamic_module_type_network_filter_upstream_connect_result
  upstreamConnect(absl::string_view cluster_name,
                  const envoy_dynamic_module_type_network_filter_upstream_connect_options* options,
                  uint64_t& connection_id_out,
                  envoy_dynamic_module_type_network_filter_upstream_failure_reason& reason_out);

  /**
   * Writes to a ready upstream connection. Returns false if the connection is not ready or unknown.
   */
  bool upstreamWrite(uint64_t connection_id, Buffer::Instance& data, bool end_stream);

  /**
   * Returns a ready upstream connection to the pool. Returns false if it is not ready or unknown.
   */
  bool upstreamRelease(uint64_t connection_id);

  /**
   * Closes a ready upstream connection or cancels a pending one. Returns false if it is unknown.
   */
  bool upstreamClose(uint64_t connection_id);

  /**
   * Disables or enables reading from a ready upstream connection. Returns false if the connection
   * is not ready or unknown.
   */
  bool upstreamReadDisable(uint64_t connection_id, bool disable);

  /**
   * Gets the host of a ready or pending upstream connection and its ID. Returns false if the
   * connection is unknown.
   */
  bool upstreamHost(uint64_t connection_id, absl::string_view& address, absl::string_view& hostname,
                    uint64_t& host_id) const;

  /**
   * Gets the local address of a ready upstream connection. Returns false if the connection is not
   * ready or unknown.
   */
  bool upstreamLocalAddress(uint64_t connection_id, absl::string_view& address) const;

  // Test-only accessor for the number of upstream connections the module holds.
  size_t upstreamConnectionCountForTest() const { return upstream_connections_.size(); }

  /**
   * Store an integer socket option for the current connection and Surface it back to modules.
   */
  void storeSocketOptionInt(int64_t level, int64_t name,
                            envoy_dynamic_module_type_socket_option_state state, int64_t value);

  /**
   * Store a bytes socket option for the current connection and Surface it back to modules.
   */
  void storeSocketOptionBytes(int64_t level, int64_t name,
                              envoy_dynamic_module_type_socket_option_state state,
                              absl::string_view value);

  /**
   * Retrieve an integer socket option by level/name/state.
   */
  bool tryGetSocketOptionInt(int64_t level, int64_t name,
                             envoy_dynamic_module_type_socket_option_state state,
                             int64_t& value_out) const;

  /**
   * Retrieve a bytes socket option by level/name/state.
   */
  bool tryGetSocketOptionBytes(int64_t level, int64_t name,
                               envoy_dynamic_module_type_socket_option_state state,
                               absl::string_view& value_out) const;

  /**
   * Number of socket options stored for this connection.
   */
  size_t socketOptionCount() const { return socket_options_.size(); }

  /**
   * Fill provided buffer with stored socket options up to options_size.
   */
  void copySocketOptions(envoy_dynamic_module_type_socket_option* options_out, size_t options_size,
                         size_t& options_written) const;

  /**
   * This is called when an event is scheduled via DynamicModuleNetworkFilterScheduler.
   */
  void onScheduled(uint64_t event_id);

  /**
   * Returns the worker dispatcher this filter is running on; safe to call from any thread.
   * Returns nullptr until callbacks are wired and after the filter is destroyed.
   */
  Event::Dispatcher* dispatcher() { return cached_dispatcher_.load(std::memory_order_acquire); }

  /**
   * Returns the target that the schedulers of this filter post through, creating it on first use.
   * Must be called on the worker thread of the filter.
   */
  const DynamicModuleSchedulerTargetSharedPtr<DynamicModuleNetworkFilter>& ensureSchedulerTarget();

  // Test-only accessor for the scheduler target, which is null until a scheduler is created.
  const DynamicModuleSchedulerTargetSharedPtr<DynamicModuleNetworkFilter>&
  schedulerTargetForTest() const {
    return scheduler_target_;
  }

  /**
   * Returns the worker index assigned to this filter.
   */
  uint32_t workerIndex() const { return worker_index_; }

private:
  /**
   * Initializes the in-module filter.
   */
  void initializeInModuleFilter();

  /**
   * Gives a new connection a stream ID if it has none, arms the flush timer and flushes the start
   * record, as configured.
   */
  void startAccessLogs();

  /**
   * Flushes a periodic access log and rearms the flush timer.
   */
  void onAccessLogFlushInterval();

  /**
   * Helper to get the `this` pointer as a void pointer.
   */
  void* thisAsVoidPtr() { return static_cast<void*>(this); }

  /**
   * Called when filter is destroyed. Forwards the call to the module via on_network_filter_destroy_
   * and resets in_module_filter_ to null. Subsequent calls are a no-op.
   */
  void destroy();

  const DynamicModuleNetworkFilterConfigSharedPtr config_;
  envoy_dynamic_module_type_network_filter_module_ptr in_module_filter_ = nullptr;

  // Worker-thread only; foreign threads must use `dispatcher()`.
  Network::ReadFilterCallbacks* read_callbacks_ = nullptr;
  Network::WriteFilterCallbacks* write_callbacks_ = nullptr;

  // The buffer passed to the active on_read callback, or null outside on_read. Deferred read access
  // resolves the connection read buffer via currentReadBuffer() instead.
  Buffer::Instance* current_read_buffer_ = nullptr;
  // The write buffer for the active on_write callback only. The connection reuses or moves it after
  // on_write, so it is restored when the call returns rather than cached.
  Buffer::Instance* current_write_buffer_ = nullptr;

  bool destroyed_ = false;

  // The reports and access log flushes of the module have no effect until the filter passes the new
  // connection to it. A TCP proxy later in the chain replaces the upstream info and sets its
  // downstream bytes meter when its callbacks are set, and the stream info asserts that no other
  // downstream bytes meter exists.
  bool new_connection_passed_to_module_ = false;

  Event::TimerPtr access_log_flush_timer_;

  // Worker dispatcher published at callback-init, cleared on destroy. Read via `dispatcher()`.
  std::atomic<Event::Dispatcher*> cached_dispatcher_{nullptr};

  // Shared with the schedulers of this filter. Created when the module creates the first scheduler,
  // initialized once the read filter callbacks are set, and cleared when the filter is destroyed.
  DynamicModuleSchedulerTargetSharedPtr<DynamicModuleNetworkFilter> scheduler_target_;

  uint32_t worker_index_ = 0;

  /**
   * This implementation of the AsyncClient::Callbacks is used to handle the response from the HTTP
   * callout from the parent network filter.
   */
  class HttpCalloutCallback : public Http::AsyncClient::Callbacks {
  public:
    HttpCalloutCallback(std::shared_ptr<DynamicModuleNetworkFilter> filter, uint64_t id)
        : filter_(std::move(filter)), callout_id_(id) {}
    ~HttpCalloutCallback() override = default;

    void onSuccess(const Http::AsyncClient::Request& request,
                   Http::ResponseMessagePtr&& response) override;
    void onFailure(const Http::AsyncClient::Request& request,
                   Http::AsyncClient::FailureReason reason) override;
    void onBeforeFinalizeUpstreamSpan(Envoy::Tracing::Span&,
                                      const Http::ResponseHeaderMap*) override {};
    // This is the request object that is used to send the HTTP callout. It is used to cancel the
    // callout if the filter is destroyed before the callout is completed.
    Http::AsyncClient::Request* request_ = nullptr;

  private:
    const std::weak_ptr<DynamicModuleNetworkFilter> filter_;
    const uint64_t callout_id_{};
  };

  uint64_t getNextCalloutId() { return next_callout_id_++; }

  uint64_t next_callout_id_ = 1; // 0 is reserved as an invalid id.

  absl::flat_hash_map<uint64_t, std::unique_ptr<DynamicModuleNetworkFilter::HttpCalloutCallback>>
      http_callouts_;

  /**
   * An upstream connection the module got from a cluster's TCP connection pool, pending or ready.
   * It is deferred-deleted, so it can outlive the filter; detach() stops it from using the filter.
   */
  class UpstreamConnection : public Tcp::ConnectionPool::Callbacks,
                             public Tcp::ConnectionPool::UpstreamCallbacks,
                             public Event::DeferredDeletable {
  public:
    UpstreamConnection(DynamicModuleNetworkFilter& filter, uint64_t id,
                       Upstream::HostDescriptionConstSharedPtr host)
        : filter_(&filter), id_(id), host_(std::move(host)) {}

    // Tcp::ConnectionPool::Callbacks
    void onPoolFailure(ConnectionPool::PoolFailureReason reason,
                       absl::string_view transport_failure_reason,
                       Upstream::HostDescriptionConstSharedPtr host) override;
    void onPoolReady(Tcp::ConnectionPool::ConnectionDataPtr&& conn_data,
                     Upstream::HostDescriptionConstSharedPtr host) override;

    // Tcp::ConnectionPool::UpstreamCallbacks
    void onUpstreamData(Buffer::Instance& data, bool end_stream) override;
    void onEvent(Network::ConnectionEvent event) override;
    void onAboveWriteBufferHighWatermark() override {}
    void onBelowWriteBufferLowWatermark() override {}

    bool ready() const { return conn_data_ != nullptr; }
    // The host the load balancer picked, and the connection once it is ready.
    const Upstream::HostDescription* host() const { return host_.get(); }
    const Network::Connection& connection() const { return conn_data_->connection(); }
    // Cancels a pending connection or closes a ready one, without telling the module.
    void closeQuietly();
    // Returns a ready connection to the pool, undoing the read disables of the module.
    void release();
    bool readDisable(bool disable);
    void write(Buffer::Instance& data, bool end_stream);

    // Set while the pool runs inside newConnection, when the module must not be called back.
    bool connecting_inline_ = false;
    std::optional<ConnectionPool::PoolFailureReason> inline_failure_;
    Tcp::ConnectionPool::Cancellable* handle_ = nullptr;

  private:
    // Null once the module no longer owns the connection.
    DynamicModuleNetworkFilter* filter_;
    const uint64_t id_;
    Tcp::ConnectionPool::ConnectionDataPtr conn_data_;
    Upstream::HostDescriptionConstSharedPtr host_;
    uint32_t read_disable_count_ = 0;
  };

  // Removes the upstream connection from the filter and defers its deletion, since it may be on the
  // stack.
  void removeUpstreamConnection(uint64_t connection_id);

  // Calls an upstream hook from a later callback, since the pool can report failures and closes
  // during a cluster update.
  void postUpstreamHook(std::function<void(DynamicModuleNetworkFilter&)> hook);

  uint64_t next_upstream_connection_id_ = 1; // 0 is reserved as an invalid id.
  absl::flat_hash_map<uint64_t, std::unique_ptr<UpstreamConnection>> upstream_connections_;

  struct StoredSocketOption {
    int64_t level;
    int64_t name;
    envoy_dynamic_module_type_socket_option_state state;
    bool is_int;
    int64_t int_value;
    std::string byte_value;
  };

  // A deque keeps element addresses stable as options are appended, so a byte value view handed to
  // a module stays valid until the filter is destroyed as the ABI promises.
  std::deque<StoredSocketOption> socket_options_;
};

/**
 * This class is used to schedule a network filter event hook from a different thread
 * than the one it was assigned to. This is created via
 * envoy_dynamic_module_callback_network_filter_scheduler_new and deleted via
 * envoy_dynamic_module_callback_network_filter_scheduler_delete.
 */
using DynamicModuleNetworkFilterScheduler = DynamicModuleScheduler<DynamicModuleNetworkFilter>;

} // namespace NetworkFilters
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
