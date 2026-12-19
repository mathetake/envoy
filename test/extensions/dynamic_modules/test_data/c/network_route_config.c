#include <assert.h>
#include <string.h>

#include "source/extensions/dynamic_modules/abi/abi.h"

// A network filter module that subscribes to the route configuration "routes", fetched from the
// serialized ConfigSource of its filter config. It rejects updates whose version is "reject".

static int some_variable = 0;
static int route_configuration_updates = 0;

int getRouteConfigurationUpdates(void) { return route_configuration_updates; }

envoy_dynamic_module_type_abi_version_module_ptr envoy_dynamic_module_on_program_init(void) {
  return envoy_dynamic_modules_abi_version;
}

envoy_dynamic_module_type_network_filter_config_module_ptr
envoy_dynamic_module_on_network_filter_config_new(
    envoy_dynamic_module_type_network_filter_config_envoy_ptr filter_config_envoy_ptr,
    envoy_dynamic_module_type_envoy_buffer name, envoy_dynamic_module_type_envoy_buffer config) {
  envoy_dynamic_module_type_module_buffer source = {config.ptr, config.length};
  envoy_dynamic_module_type_module_buffer route_config_name = {"routes", 6};
  envoy_dynamic_module_type_module_buffer stat_prefix = {"test.", 5};
  if (!envoy_dynamic_module_callback_network_filter_config_subscribe_route_configuration(
          filter_config_envoy_ptr, source, route_config_name, stat_prefix)) {
    return NULL;
  }
  return &some_variable;
}

void envoy_dynamic_module_on_network_filter_config_destroy(
    envoy_dynamic_module_type_network_filter_config_module_ptr filter_config_ptr) {
  assert(filter_config_ptr == &some_variable);
}

bool envoy_dynamic_module_on_network_filter_config_route_configuration(
    envoy_dynamic_module_type_network_filter_config_module_ptr filter_config_ptr,
    envoy_dynamic_module_type_envoy_buffer route_config_name,
    envoy_dynamic_module_type_envoy_buffer route_configuration,
    envoy_dynamic_module_type_envoy_buffer version) {
  assert(filter_config_ptr == &some_variable);
  assert(route_config_name.length == 6 && memcmp(route_config_name.ptr, "routes", 6) == 0);
  (void)route_configuration;
  route_configuration_updates++;
  return !(version.length == 6 && memcmp(version.ptr, "reject", 6) == 0);
}

envoy_dynamic_module_type_network_filter_module_ptr envoy_dynamic_module_on_network_filter_new(
    envoy_dynamic_module_type_network_filter_config_module_ptr filter_config_ptr,
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr) {
  return &some_variable + 1;
}

envoy_dynamic_module_type_on_network_filter_data_status
envoy_dynamic_module_on_network_filter_new_connection(
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr) {
  return envoy_dynamic_module_type_on_network_filter_data_status_Continue;
}

envoy_dynamic_module_type_on_network_filter_data_status
envoy_dynamic_module_on_network_filter_read(
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr, size_t data_length,
    bool end_stream) {
  return envoy_dynamic_module_type_on_network_filter_data_status_Continue;
}

envoy_dynamic_module_type_on_network_filter_data_status
envoy_dynamic_module_on_network_filter_write(
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr, size_t data_length,
    bool end_stream) {
  return envoy_dynamic_module_type_on_network_filter_data_status_Continue;
}

void envoy_dynamic_module_on_network_filter_event(
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr,
    envoy_dynamic_module_type_network_connection_event event) {}

void envoy_dynamic_module_on_network_filter_destroy(
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr) {
  assert(filter_module_ptr == &some_variable + 1);
}

void envoy_dynamic_module_on_network_filter_http_callout_done(
    envoy_dynamic_module_type_network_filter_envoy_ptr filter_envoy_ptr,
    envoy_dynamic_module_type_network_filter_module_ptr filter_module_ptr, uint64_t callout_id,
    envoy_dynamic_module_type_http_callout_result result,
    envoy_dynamic_module_type_envoy_http_header* headers, size_t headers_count,
    envoy_dynamic_module_type_envoy_buffer* body_chunks, size_t body_chunks_count) {
  (void)filter_envoy_ptr;
  (void)filter_module_ptr;
  (void)callout_id;
  (void)result;
  (void)headers;
  (void)headers_count;
  (void)body_chunks;
  (void)body_chunks_count;
}
