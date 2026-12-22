// The callbacks that act on a span alone, which any extension that hands spans to modules shares.

#include <string>

#include "envoy/tracing/trace_driver.h"

#include "source/extensions/dynamic_modules/abi/abi.h"

#include "absl/strings/string_view.h"

// NOLINT(namespace-envoy)

namespace {
namespace Tracing = Envoy::Tracing;
} // namespace

void envoy_dynamic_module_callback_http_span_set_tag(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr, envoy_dynamic_module_type_module_buffer key,
    envoy_dynamic_module_type_module_buffer value) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  absl::string_view key_view(key.ptr, key.length);
  absl::string_view value_view(value.ptr, value.length);
  span->setTag(key_view, value_view);
}

void envoy_dynamic_module_callback_http_span_set_tag_batch(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr,
    const envoy_dynamic_module_type_module_key_value_pair* tags, size_t tags_size) {
  if (span_ptr == nullptr || tags_size == 0) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  span->reserveTags(tags_size);
  for (size_t i = 0; i < tags_size; i++) {
    span->setTag(absl::string_view(tags[i].key_ptr, tags[i].key_length),
                 absl::string_view(tags[i].value_ptr, tags[i].value_length));
  }
}

void envoy_dynamic_module_callback_http_span_set_operation(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr,
    envoy_dynamic_module_type_module_buffer operation) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  absl::string_view operation_view(operation.ptr, operation.length);
  span->setOperation(operation_view);
}

void envoy_dynamic_module_callback_http_span_set_sampled(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr, bool sampled) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  span->setSampled(sampled);
}

void envoy_dynamic_module_callback_http_span_disable_local_decision(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  span->disableLocalDecision();
}

// Thread-local storage for temporary strings returned by tracing functions.
// These strings are valid until the next call to a tracing function on the same thread.
static thread_local std::string tls_trace_string_storage;

bool envoy_dynamic_module_callback_http_span_get_baggage(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr, envoy_dynamic_module_type_module_buffer key,
    envoy_dynamic_module_type_envoy_buffer* result) {
  if (span_ptr == nullptr || result == nullptr) {
    return false;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  absl::string_view key_view(key.ptr, key.length);
  tls_trace_string_storage = span->getBaggage(key_view);
  if (tls_trace_string_storage.empty()) {
    result->ptr = nullptr;
    result->length = 0;
    return false;
  }
  result->ptr = tls_trace_string_storage.data();
  result->length = tls_trace_string_storage.size();
  return true;
}

void envoy_dynamic_module_callback_http_span_set_baggage(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr, envoy_dynamic_module_type_module_buffer key,
    envoy_dynamic_module_type_module_buffer value) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  absl::string_view key_view(key.ptr, key.length);
  absl::string_view value_view(value.ptr, value.length);
  span->setBaggage(key_view, value_view);
}

bool envoy_dynamic_module_callback_http_span_get_trace_id(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr,
    envoy_dynamic_module_type_envoy_buffer* result) {
  if (span_ptr == nullptr || result == nullptr) {
    return false;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  tls_trace_string_storage = span->getTraceId();
  if (tls_trace_string_storage.empty()) {
    result->ptr = nullptr;
    result->length = 0;
    return false;
  }
  result->ptr = tls_trace_string_storage.data();
  result->length = tls_trace_string_storage.size();
  return true;
}

bool envoy_dynamic_module_callback_http_span_get_span_id(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr,
    envoy_dynamic_module_type_envoy_buffer* result) {
  if (span_ptr == nullptr || result == nullptr) {
    return false;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  tls_trace_string_storage = span->getSpanId();
  if (tls_trace_string_storage.empty()) {
    result->ptr = nullptr;
    result->length = 0;
    return false;
  }
  result->ptr = tls_trace_string_storage.data();
  result->length = tls_trace_string_storage.size();
  return true;
}

bool envoy_dynamic_module_callback_http_span_is_sampled(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr) {
  if (span_ptr == nullptr) {
    return false;
  }
  return static_cast<Tracing::Span*>(span_ptr)->exportedSpan();
}

void envoy_dynamic_module_callback_http_child_span_finish(
    envoy_dynamic_module_type_child_span_module_ptr span_ptr) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  span->finishSpan();
  delete span;
}

void envoy_dynamic_module_callback_http_span_set_typed_tag(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr, envoy_dynamic_module_type_module_buffer key,
    envoy_dynamic_module_type_module_buffer value, envoy_dynamic_module_type_span_tag_type type) {
  if (span_ptr == nullptr) {
    return;
  }
  auto* span = static_cast<Tracing::Span*>(span_ptr);
  const absl::string_view key_view(key.ptr, key.length);
  const absl::string_view value_view(value.ptr, value.length);
  switch (type) {
  case envoy_dynamic_module_type_span_tag_type_String:
    span->setTag(key_view, value_view);
    return;
  case envoy_dynamic_module_type_span_tag_type_Int:
    span->setTypedTag(key_view, value_view, Tracing::TagValueType::Int);
    return;
  case envoy_dynamic_module_type_span_tag_type_Double:
    span->setTypedTag(key_view, value_view, Tracing::TagValueType::Double);
    return;
  case envoy_dynamic_module_type_span_tag_type_Bool:
    span->setTypedTag(key_view, value_view, Tracing::TagValueType::Bool);
    return;
  }
}

bool envoy_dynamic_module_callback_http_span_use_local_decision(
    envoy_dynamic_module_type_span_envoy_ptr span_ptr) {
  return span_ptr != nullptr && static_cast<Tracing::Span*>(span_ptr)->useLocalDecision();
}
