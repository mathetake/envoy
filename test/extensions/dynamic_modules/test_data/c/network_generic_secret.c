#include <assert.h>
#include <string.h>

#include "source/extensions/dynamic_modules/abi/abi.h"

// A network filter module that subscribes to the generic secret of the serialized SdsSecretConfig
// of its filter config, if there is one. The test subscribes to more secrets and unsubscribes
// with the functions that it gets from the module.

static int some_variable = 0;
static envoy_dynamic_module_type_network_filter_config_envoy_ptr config_envoy_ptr = NULL;
static uint64_t config_subscription_id = 0;
static int generic_secret_updates = 0;
static uint64_t last_subscription_id = 0;
static char last_secret[256];
static size_t last_secret_length = 0;

uint64_t getConfigSubscriptionId(void) { return config_subscription_id; }

int getGenericSecretUpdates(void) { return generic_secret_updates; }

uint64_t getLastSubscriptionId(void) { return last_subscription_id; }

size_t getLastGenericSecret(const char** secret) {
  *secret = last_secret;
  return last_secret_length;
}

uint64_t subscribeGenericSecret(const char* sds_secret_config, size_t length,
                                envoy_dynamic_module_type_envoy_buffer* secret) {
  envoy_dynamic_module_type_module_buffer config = {sds_secret_config, length};
  return envoy_dynamic_module_callback_network_filter_config_subscribe_generic_secret(
      config_envoy_ptr, config, secret);
}

void unsubscribeGenericSecret(uint64_t subscription_id) {
  envoy_dynamic_module_callback_network_filter_config_unsubscribe_generic_secret(config_envoy_ptr,
                                                                                 subscription_id);
}

envoy_dynamic_module_type_abi_version_module_ptr envoy_dynamic_module_on_program_init(void) {
  return envoy_dynamic_modules_abi_version;
}

envoy_dynamic_module_type_network_filter_config_module_ptr
envoy_dynamic_module_on_network_filter_config_new(
    envoy_dynamic_module_type_network_filter_config_envoy_ptr filter_config_envoy_ptr,
    envoy_dynamic_module_type_envoy_buffer name, envoy_dynamic_module_type_envoy_buffer config) {
  config_envoy_ptr = filter_config_envoy_ptr;
  config_subscription_id = 0;
  generic_secret_updates = 0;
  last_subscription_id = 0;
  last_secret_length = 0;
  if (config.length == 0) {
    return &some_variable;
  }
  envoy_dynamic_module_type_module_buffer sds_secret_config = {config.ptr, config.length};
  envoy_dynamic_module_type_envoy_buffer secret = {"x", 1};
  config_subscription_id =
      envoy_dynamic_module_callback_network_filter_config_subscribe_generic_secret(
          filter_config_envoy_ptr, sds_secret_config, &secret);
  if (config_subscription_id == 0) {
    assert(secret.ptr == NULL && secret.length == 0);
    return NULL;
  }
  // The secret as it is now is what the test reads as the last one.
  assert(secret.length <= sizeof(last_secret));
  memcpy(last_secret, secret.ptr, secret.length);
  last_secret_length = secret.length;
  // A subscription that ends here gets no updates.
  uint64_t other = envoy_dynamic_module_callback_network_filter_config_subscribe_generic_secret(
      filter_config_envoy_ptr, sds_secret_config, NULL);
  assert(other != 0 && other != config_subscription_id);
  envoy_dynamic_module_callback_network_filter_config_unsubscribe_generic_secret(
      filter_config_envoy_ptr, other);
  return &some_variable;
}

void envoy_dynamic_module_on_network_filter_config_destroy(
    envoy_dynamic_module_type_network_filter_config_module_ptr filter_config_ptr) {
  assert(filter_config_ptr == &some_variable);
}

void envoy_dynamic_module_on_network_filter_config_generic_secret(
    envoy_dynamic_module_type_network_filter_config_module_ptr filter_config_ptr,
    uint64_t subscription_id, envoy_dynamic_module_type_envoy_buffer secret) {
  assert(filter_config_ptr == &some_variable);
  assert(secret.length <= sizeof(last_secret));
  generic_secret_updates++;
  last_subscription_id = subscription_id;
  memcpy(last_secret, secret.ptr, secret.length);
  last_secret_length = secret.length;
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

envoy_dynamic_module_type_on_network_filter_data_status envoy_dynamic_module_on_network_filter_read(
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
