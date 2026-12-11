#include <stdbool.h>
#include <stddef.h>

#include "source/extensions/dynamic_modules/abi/abi.h"

// A host module that implements two of the hosted HTTP filter callbacks. The host object that the
// tests put in the handle is a counter of the calls.

static const char header_value[] = "hosted";

envoy_dynamic_module_type_abi_version_module_ptr envoy_dynamic_module_on_program_init(void) {
  return envoy_dynamic_modules_abi_version;
}

bool envoy_dynamic_module_on_hosted_http_get_header(
    envoy_dynamic_module_type_http_filter_envoy_ptr host_obj,
    envoy_dynamic_module_type_http_header_type header_type,
    envoy_dynamic_module_type_module_buffer key, envoy_dynamic_module_type_envoy_buffer* result,
    size_t index, size_t* optional_size) {
  (void)header_type;
  (void)key;
  (void)index;
  (*(int*)host_obj)++;
  result->ptr = header_value;
  result->length = sizeof(header_value) - 1;
  if (optional_size != NULL) {
    *optional_size = 1;
  }
  return true;
}

void envoy_dynamic_module_on_hosted_http_filter_continue_decoding(
    envoy_dynamic_module_type_http_filter_envoy_ptr host_obj) {
  (*(int*)host_obj)++;
}
