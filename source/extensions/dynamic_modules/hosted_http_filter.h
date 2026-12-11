#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "source/common/common/logger.h"
#include "source/extensions/dynamic_modules/abi/abi.h"
#include "source/extensions/dynamic_modules/dynamic_modules.h"

#include "absl/base/optimization.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {

// The HTTP filter callbacks that Envoy forwards to a host module when they are called with a host
// handle. See "Hosted HTTP filters" in abi.h. Each entry is the name of the callback without the
// "envoy_dynamic_module_callback_" prefix. The first parameter of each callback is the pointer that
// may carry a host handle, and each definition starts with
// ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_DISPATCH. hosted_http_filter_test.cc checks that this list
// matches abi.h.
#define ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(X)                                              \
  X(http_filter_config_define_counter)                                                             \
  X(http_filter_increment_counter)                                                                 \
  X(http_filter_config_define_gauge)                                                               \
  X(http_filter_increment_gauge)                                                                   \
  X(http_filter_decrement_gauge)                                                                   \
  X(http_filter_set_gauge)                                                                         \
  X(http_filter_config_define_histogram)                                                           \
  X(http_filter_record_histogram_value)                                                            \
  X(http_filter_config_increment_counter)                                                          \
  X(http_filter_config_increment_gauge)                                                            \
  X(http_filter_config_decrement_gauge)                                                            \
  X(http_filter_config_set_gauge)                                                                  \
  X(http_filter_config_record_histogram_value)                                                     \
  X(http_filter_config_generic_secret_subscribe)                                                   \
  X(http_filter_get_generic_secret)                                                                \
  X(http_filter_config_get_generic_secret)                                                         \
  X(http_filter_config_get_load_shed_point)                                                        \
  X(http_get_header)                                                                               \
  X(http_get_header_values)                                                                        \
  X(http_add_header)                                                                               \
  X(http_set_header)                                                                               \
  X(http_get_headers_size)                                                                         \
  X(http_get_headers)                                                                              \
  X(http_send_response)                                                                            \
  X(http_send_response_headers)                                                                    \
  X(http_send_response_data)                                                                       \
  X(http_send_response_trailers)                                                                   \
  X(http_get_body_size)                                                                            \
  X(http_get_body_chunks)                                                                          \
  X(http_get_body_chunks_size)                                                                     \
  X(http_append_body)                                                                              \
  X(http_drain_body)                                                                               \
  X(http_received_buffered_request_body)                                                           \
  X(http_received_buffered_response_body)                                                          \
  X(http_set_dynamic_metadata_number)                                                              \
  X(http_get_metadata_number)                                                                      \
  X(http_set_dynamic_metadata_string)                                                              \
  X(http_set_dynamic_metadata_string_batch)                                                        \
  X(http_set_dynamic_metadata_struct)                                                              \
  X(http_set_dynamic_typed_metadata)                                                               \
  X(http_get_typed_metadata)                                                                       \
  X(http_get_metadata_string)                                                                      \
  X(http_set_dynamic_metadata_bool)                                                                \
  X(http_get_metadata_bool)                                                                        \
  X(http_get_metadata_keys_count)                                                                  \
  X(http_get_metadata_keys)                                                                        \
  X(http_get_metadata_namespaces_count)                                                            \
  X(http_get_metadata_namespaces)                                                                  \
  X(http_add_dynamic_metadata_list_number)                                                         \
  X(http_add_dynamic_metadata_list_string)                                                         \
  X(http_add_dynamic_metadata_list_bool)                                                           \
  X(http_get_metadata_list_size)                                                                   \
  X(http_get_metadata_list_number)                                                                 \
  X(http_get_metadata_list_string)                                                                 \
  X(http_get_metadata_list_bool)                                                                   \
  X(http_get_metadata_nested_string)                                                               \
  X(http_get_metadata_nested_number)                                                               \
  X(http_get_metadata_nested_bool)                                                                 \
  X(http_get_metadata_nested_list_size)                                                            \
  X(http_set_filter_state_bytes)                                                                   \
  X(http_set_filter_state_value)                                                                   \
  X(http_get_filter_state_bytes)                                                                   \
  X(http_set_filter_state_typed)                                                                   \
  X(http_get_filter_state_typed)                                                                   \
  X(http_has_filter_state)                                                                         \
  X(http_set_filter_state_object)                                                                  \
  X(http_get_filter_state_object)                                                                  \
  X(http_clear_route_cache)                                                                        \
  X(get_most_specific_route_config)                                                                \
  X(http_filter_get_attribute_string)                                                              \
  X(http_filter_get_attribute_int)                                                                 \
  X(http_filter_get_attribute_bool)                                                                \
  X(http_get_timing_info)                                                                          \
  X(http_add_custom_flag)                                                                          \
  X(http_set_socket_option_int)                                                                    \
  X(http_set_socket_option_bytes)                                                                  \
  X(http_get_socket_option_int)                                                                    \
  X(http_get_socket_option_bytes)                                                                  \
  X(http_get_buffer_limit)                                                                         \
  X(http_set_buffer_limit)                                                                         \
  X(http_filter_http_callout)                                                                      \
  X(http_filter_start_http_stream)                                                                 \
  X(http_filter_reset_http_stream)                                                                 \
  X(http_stream_send_data)                                                                         \
  X(http_stream_send_trailers)                                                                     \
  X(http_filter_scheduler_new)                                                                     \
  X(http_filter_scheduler_delete)                                                                  \
  X(http_filter_scheduler_commit)                                                                  \
  X(http_filter_config_scheduler_new)                                                              \
  X(http_filter_config_scheduler_delete)                                                           \
  X(http_filter_config_scheduler_commit)                                                           \
  X(http_filter_config_http_callout)                                                               \
  X(http_filter_config_start_http_stream)                                                          \
  X(http_filter_config_reset_http_stream)                                                          \
  X(http_filter_config_stream_send_data)                                                           \
  X(http_filter_config_stream_send_trailers)                                                       \
  X(http_filter_continue_decoding)                                                                 \
  X(http_filter_continue_encoding)                                                                 \
  X(http_filter_get_worker_index)                                                                  \
  X(http_get_active_span)                                                                          \
  X(http_span_set_tag)                                                                             \
  X(http_span_set_tag_batch)                                                                       \
  X(http_span_set_operation)                                                                       \
  X(http_span_log)                                                                                 \
  X(http_span_set_sampled)                                                                         \
  X(http_span_disable_local_decision)                                                              \
  X(http_span_get_baggage)                                                                         \
  X(http_span_set_baggage)                                                                         \
  X(http_span_get_trace_id)                                                                        \
  X(http_span_get_span_id)                                                                         \
  X(http_span_is_sampled)                                                                          \
  X(http_span_spawn_child)                                                                         \
  X(http_child_span_finish)                                                                        \
  X(http_get_cluster_name)                                                                         \
  X(http_get_cluster_host_count)                                                                   \
  X(http_set_upstream_override_host)                                                               \
  X(http_get_upstream_connection_id)                                                               \
  X(http_get_upstream_remote_address)                                                              \
  X(http_get_downstream_direct_remote_address)                                                     \
  X(http_get_upstream_hosts_attempted_size)                                                        \
  X(http_get_upstream_hosts_attempted)                                                             \
  X(http_get_upstream_connection_ids_attempted_size)                                               \
  X(http_get_upstream_connection_ids_attempted)                                                    \
  X(http_filter_reset_stream)                                                                      \
  X(http_filter_send_go_away_and_close)                                                            \
  X(http_filter_recreate_stream)                                                                   \
  X(http_clear_route_cluster_cache)                                                                \
  X(http_drain_connection_upon_completion)

enum class HostedHttpCallback : size_t {
#define ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_ENUM(name) name,
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_ENUM)
#undef ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_ENUM
      Count,
};

constexpr size_t HostedHttpCallbackCount = static_cast<size_t>(HostedHttpCallback::Count);

/**
 * The callback implementations of a host module, resolved once from its
 * envoy_dynamic_module_on_hosted_* symbols. The address of an instance is the
 * envoy_dynamic_module_type_http_filter_host_envoy_ptr given to the host module.
 */
class HostedHttpFilterHost {
public:
  explicit HostedHttpFilterHost(const DynamicModule& module);

  /**
   * Creates a host with the given implementations, indexed by HostedHttpCallback.
   */
  explicit HostedHttpFilterHost(const std::array<void*, HostedHttpCallbackCount>& implementations)
      : implementations_(implementations) {}

  /**
   * @return the host's implementation of the callback, or nullptr if the host does not export it.
   */
  void* implementation(HostedHttpCallback callback) const {
    return implementations_[static_cast<size_t>(callback)];
  }

  /**
   * @return the number of callbacks that the host implements.
   */
  size_t implementedCount() const;

  /**
   * Logs, once per callback, that a hosted module called a callback that the host does not
   * implement.
   */
  void logUnimplemented(HostedHttpCallback callback) const;

private:
  std::array<void*, HostedHttpCallbackCount> implementations_{};
  mutable std::array<std::atomic<bool>, HostedHttpCallbackCount> logged_unimplemented_{};
};

/**
 * @return the name of the callback without the "envoy_dynamic_module_callback_" prefix.
 */
absl::string_view hostedHttpCallbackName(HostedHttpCallback callback);

/**
 * @return true if the pointer that a module passed to a callback is a host handle, which a host
 * module marks by setting the lowest bit. Envoy's own pointers are aligned, so the bit is clear.
 */
inline bool isHostedHttpHandle(const void* ptr) {
  return (reinterpret_cast<uintptr_t>(ptr) & uintptr_t{1}) != 0;
}

inline const envoy_dynamic_module_type_hosted_http_handle* untagHostedHttpHandle(const void* ptr) {
  return reinterpret_cast<const envoy_dynamic_module_type_hosted_http_handle*>(
      reinterpret_cast<uintptr_t>(ptr) & ~uintptr_t{1});
}

/**
 * @return the value a callback returns when the host does not implement it. The ABI documents
 * these as the failure values of the callbacks.
 */
template <class R> R hostedHttpUnimplementedResult() {
  if constexpr (std::is_void_v<R>) {
    return;
  } else if constexpr (std::is_same_v<R, envoy_dynamic_module_type_metrics_result>) {
    return envoy_dynamic_module_type_metrics_result_MetricNotFound;
  } else if constexpr (std::is_same_v<R, envoy_dynamic_module_type_http_callout_init_result>) {
    return envoy_dynamic_module_type_http_callout_init_result_CannotCreateRequest;
  } else {
    static_assert(std::is_arithmetic_v<R> || std::is_pointer_v<R>,
                  "add the failure value of the new return type");
    return R{};
  }
}

/**
 * Forwards a callback that a hosted module called with a host handle to the host.
 * @param callback the callback, used for its signature. The host's implementation has the same
 * signature, and gets host_obj of the handle in place of the first argument.
 * @param tagged the handle with the lowest bit set.
 */
template <HostedHttpCallback Callback, class R, class First, class... Rest, class... Args>
R invokeHostedHttp(R (*)(First, Rest...), First tagged, Args&&... args) {
  static_assert(std::is_same_v<First, void*>, "the first parameter must be the hosted pointer");
  const envoy_dynamic_module_type_hosted_http_handle* handle = untagHostedHttpHandle(tagged);
  const auto* host = static_cast<const HostedHttpFilterHost*>(handle->host);
  auto implementation = reinterpret_cast<R (*)(First, Rest...)>(host->implementation(Callback));
  if (implementation == nullptr) {
    host->logUnimplemented(Callback);
    return hostedHttpUnimplementedResult<R>();
  }
  return implementation(handle->host_obj, std::forward<Args>(args)...);
}

} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy

/**
 * Starts the definition of a callback in ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS. If the first
 * argument is a host handle, the callback is forwarded to the host and returns its result.
 * @param name the name of the callback without the "envoy_dynamic_module_callback_" prefix.
 * @param ... the parameters of the callback, in order.
 */
#define ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_DISPATCH(name, first, ...)                                \
  if (ABSL_PREDICT_FALSE(::Envoy::Extensions::DynamicModules::isHostedHttpHandle(first))) {        \
    return ::Envoy::Extensions::DynamicModules::invokeHostedHttp<                                  \
        ::Envoy::Extensions::DynamicModules::HostedHttpCallback::name>(                            \
        &envoy_dynamic_module_callback_##name, first __VA_OPT__(, ) __VA_ARGS__);                  \
  }
