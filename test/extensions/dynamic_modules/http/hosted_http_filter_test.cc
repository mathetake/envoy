#include <fstream>
#include <set>
#include <string>
#include <type_traits>

#include "source/extensions/dynamic_modules/abi/abi.h"
#include "source/extensions/dynamic_modules/hosted_http_filter.h"

#include "test/extensions/dynamic_modules/util.h"
#include "test/test_common/environment.h"
#include "test/test_common/logging.h"

#include "absl/strings/match.h"
#include "absl/strings/str_join.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {
namespace {

void* tag(envoy_dynamic_module_type_hosted_http_handle* handle) {
  return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(handle) | uintptr_t{1});
}

// Records the callback whose implementation was called and the host object it got.
struct Recorded {
  int callback = -1;
  void* host_obj = nullptr;
};
Recorded recorded;

template <HostedHttpCallback Callback, class R, class First, class... Rest>
R recordingImplementation(First host_obj, Rest...) {
  recorded.callback = static_cast<int>(Callback);
  recorded.host_obj = host_obj;
  if constexpr (!std::is_void_v<R>) {
    return R{};
  }
}

template <HostedHttpCallback Callback, class R, class First, class... Rest>
void* recordingImplementationFor(R (*)(First, Rest...)) {
  return reinterpret_cast<void*>(&recordingImplementation<Callback, R, First, Rest...>);
}

// Calls the callback with the handle and value-initialized other arguments, which a forwarded
// callback must not look at.
template <class R, class First, class... Rest>
R callWithHandle(R (*callback)(First, Rest...), void* tagged) {
  return callback(tagged, Rest{}...);
}

template <class R, class First, class... Rest>
void expectUnimplementedResult(R (*callback)(First, Rest...), void* tagged,
                               absl::string_view name) {
  if constexpr (std::is_void_v<R>) {
    callWithHandle(callback, tagged);
  } else {
    EXPECT_EQ(callWithHandle(callback, tagged), hostedHttpUnimplementedResult<R>()) << name;
  }
}

TEST(HostedHttpFilterTest, IsHostedHttpHandle) {
  envoy_dynamic_module_type_hosted_http_handle handle{};
  EXPECT_FALSE(isHostedHttpHandle(nullptr));
  EXPECT_FALSE(isHostedHttpHandle(&handle));
  EXPECT_TRUE(isHostedHttpHandle(tag(&handle)));
  EXPECT_EQ(untagHostedHttpHandle(tag(&handle)), &handle);
}

// Every callback in the list is forwarded to the host's implementation with the host object.
TEST(HostedHttpFilterTest, ForwardsEveryCallback) {
  std::array<void*, HostedHttpCallbackCount> implementations{};
#define ENVOY_TEST_SET_IMPLEMENTATION(name)                                                        \
  implementations[static_cast<size_t>(HostedHttpCallback::name)] =                                 \
      recordingImplementationFor<HostedHttpCallback::name>(&envoy_dynamic_module_callback_##name);
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_TEST_SET_IMPLEMENTATION)
#undef ENVOY_TEST_SET_IMPLEMENTATION
  const HostedHttpFilterHost host(implementations);
  EXPECT_EQ(host.implementedCount(), HostedHttpCallbackCount);

  int host_obj = 0;
  envoy_dynamic_module_type_hosted_http_handle handle{&host, &host_obj};
#define ENVOY_TEST_CALL(name)                                                                      \
  recorded = {};                                                                                   \
  callWithHandle(&envoy_dynamic_module_callback_##name, tag(&handle));                             \
  EXPECT_EQ(recorded.callback, static_cast<int>(HostedHttpCallback::name)) << #name;               \
  EXPECT_EQ(recorded.host_obj, &host_obj) << #name;
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_TEST_CALL)
#undef ENVOY_TEST_CALL
}

// A callback that the host does not implement returns its failure value without crashing.
TEST(HostedHttpFilterTest, UnimplementedCallbacksReturnFailureValues) {
  const HostedHttpFilterHost host(std::array<void*, HostedHttpCallbackCount>{});
  EXPECT_EQ(host.implementedCount(), 0);
  int host_obj = 0;
  envoy_dynamic_module_type_hosted_http_handle handle{&host, &host_obj};

#define ENVOY_TEST_CALL_UNIMPLEMENTED(name)                                                        \
  expectUnimplementedResult(&envoy_dynamic_module_callback_##name, tag(&handle), #name);
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_TEST_CALL_UNIMPLEMENTED)
#undef ENVOY_TEST_CALL_UNIMPLEMENTED
  EXPECT_EQ(host_obj, 0);

  EXPECT_FALSE(envoy_dynamic_module_callback_http_get_header(
      tag(&handle), envoy_dynamic_module_type_http_header_type_RequestHeader, {"a", 1}, nullptr, 0,
      nullptr));
  EXPECT_EQ(callWithHandle(&envoy_dynamic_module_callback_http_filter_config_define_counter,
                           tag(&handle)),
            envoy_dynamic_module_type_metrics_result_MetricNotFound);
  EXPECT_EQ(callWithHandle(&envoy_dynamic_module_callback_http_filter_http_callout, tag(&handle)),
            envoy_dynamic_module_type_http_callout_init_result_CannotCreateRequest);
  EXPECT_EQ(callWithHandle(&envoy_dynamic_module_callback_http_get_active_span, tag(&handle)),
            nullptr);
}

TEST(HostedHttpFilterTest, LogsUnimplementedCallbackOnce) {
  const HostedHttpFilterHost host(std::array<void*, HostedHttpCallbackCount>{});
  envoy_dynamic_module_type_hosted_http_handle handle{&host, nullptr};
  EXPECT_LOG_CONTAINS("warn",
                      "a hosted HTTP filter called envoy_dynamic_module_callback_http_get_headers_"
                      "size, which its host module does not implement",
                      envoy_dynamic_module_callback_http_get_headers_size(
                          tag(&handle), envoy_dynamic_module_type_http_header_type_RequestHeader));
  EXPECT_LOG_NOT_CONTAINS(
      "warn", "http_get_headers_size",
      envoy_dynamic_module_callback_http_get_headers_size(
          tag(&handle), envoy_dynamic_module_type_http_header_type_RequestHeader));
}

TEST(HostedHttpFilterTest, CallbackNames) {
  EXPECT_EQ(hostedHttpCallbackName(HostedHttpCallback::http_get_header), "http_get_header");
  EXPECT_EQ(hostedHttpCallbackName(HostedHttpCallback::http_filter_continue_decoding),
            "http_filter_continue_decoding");
}

// The host's implementations are resolved from its envoy_dynamic_module_on_hosted_* symbols.
TEST(HostedHttpFilterTest, ResolvesImplementationsFromModule) {
  auto module = newDynamicModule(testSharedObjectPath("hosted_http_filter_host", "c"), false);
  ASSERT_TRUE(module.ok()) << module.status();
  const HostedHttpFilterHost host(**module);
  EXPECT_EQ(host.implementedCount(), 2);
  EXPECT_NE(host.implementation(HostedHttpCallback::http_get_header), nullptr);
  EXPECT_NE(host.implementation(HostedHttpCallback::http_filter_continue_decoding), nullptr);
  EXPECT_EQ(host.implementation(HostedHttpCallback::http_set_header), nullptr);

  int calls = 0;
  envoy_dynamic_module_type_hosted_http_handle handle{&host, &calls};
  envoy_dynamic_module_type_envoy_buffer result{};
  size_t size = 0;
  EXPECT_TRUE(envoy_dynamic_module_callback_http_get_header(
      tag(&handle), envoy_dynamic_module_type_http_header_type_RequestHeader, {"key", 3}, &result,
      0, &size));
  EXPECT_EQ(absl::string_view(result.ptr, result.length), "hosted");
  EXPECT_EQ(size, 1);
  envoy_dynamic_module_callback_http_filter_continue_decoding(tag(&handle));
  EXPECT_EQ(calls, 2);
  EXPECT_FALSE(envoy_dynamic_module_callback_http_set_header(
      tag(&handle), envoy_dynamic_module_type_http_header_type_RequestHeader, {"key", 3},
      {"value", 5}));
  EXPECT_EQ(calls, 2);
}

// The list of forwarded callbacks is exactly the HTTP filter callbacks in abi.h whose first
// parameter is one of the pointers a hosted module gets from its host.
TEST(HostedHttpFilterTest, ForwardedCallbacksMatchAbi) {
  const std::set<std::string> hosted_pointer_types = {
      "envoy_dynamic_module_type_http_filter_envoy_ptr",
      "envoy_dynamic_module_type_http_filter_config_envoy_ptr",
      "envoy_dynamic_module_type_http_filter_scheduler_module_ptr",
      "envoy_dynamic_module_type_http_filter_config_scheduler_module_ptr",
      "envoy_dynamic_module_type_span_envoy_ptr",
      "envoy_dynamic_module_type_child_span_module_ptr",
  };
  const std::string abi = TestEnvironment::readFileToStringForTest(
      TestEnvironment::runfilesPath("source/extensions/dynamic_modules/abi/abi.h"));
  constexpr absl::string_view export_marker = "ENVOY_DYNAMIC_MODULE_CALLBACK_EXPORT";
  constexpr absl::string_view prefix = "envoy_dynamic_module_callback_";
  std::set<std::string> in_abi;
  for (size_t pos = abi.find(export_marker); pos != std::string::npos;
       pos = abi.find(export_marker, pos + 1)) {
    if (abi.compare(pos - 8, 8, "#define ") == 0) {
      continue;
    }
    const size_t name_start = abi.find(prefix, pos);
    const size_t open_paren = abi.find('(', name_start);
    ASSERT_NE(open_paren, std::string::npos);
    const std::string name = abi.substr(name_start, open_paren - name_start);
    const size_t type_start = abi.find_first_not_of(" \n", open_paren + 1);
    const size_t type_end = abi.find_first_of(" \n,)*", type_start);
    const std::string first_type = abi.substr(type_start, type_end - type_start);
    if (hosted_pointer_types.contains(first_type)) {
      in_abi.insert(name.substr(prefix.size()));
    }
  }

  std::set<std::string> forwarded;
#define ENVOY_TEST_INSERT_NAME(name) forwarded.insert(#name);
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_TEST_INSERT_NAME)
#undef ENVOY_TEST_INSERT_NAME
  EXPECT_EQ(forwarded, in_abi) << "update ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS in "
                                  "source/extensions/dynamic_modules/hosted_http_filter.h";
  EXPECT_EQ(forwarded.size(), HostedHttpCallbackCount);
}

} // namespace
} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
