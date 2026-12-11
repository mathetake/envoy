#include "source/extensions/dynamic_modules/hosted_http_filter.h"

#include "absl/strings/str_cat.h"

namespace Envoy {
namespace Extensions {
namespace DynamicModules {

namespace {

template <class FunctionPointer>
void* resolveImplementation(const DynamicModule& module, absl::string_view name) {
  auto implementation = module.getFunctionPointer<FunctionPointer>(
      absl::StrCat("envoy_dynamic_module_on_hosted_", name));
  return implementation.ok() ? reinterpret_cast<void*>(*implementation) : nullptr;
}

constexpr std::array<absl::string_view, HostedHttpCallbackCount> CallbackNames = {
#define ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_NAME(name) #name,
    ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_NAME)
#undef ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_NAME
};

} // namespace

HostedHttpFilterHost::HostedHttpFilterHost(const DynamicModule& module) {
#define ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_RESOLVE(name)                                             \
  implementations_[static_cast<size_t>(HostedHttpCallback::name)] =                                \
      resolveImplementation<decltype(&envoy_dynamic_module_callback_##name)>(module, #name);
  ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_CALLBACKS(ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_RESOLVE)
#undef ENVOY_DYNAMIC_MODULE_HOSTED_HTTP_RESOLVE
}

size_t HostedHttpFilterHost::implementedCount() const {
  size_t count = 0;
  for (const void* implementation : implementations_) {
    if (implementation != nullptr) {
      count++;
    }
  }
  return count;
}

void HostedHttpFilterHost::logUnimplemented(HostedHttpCallback callback) const {
  if (!logged_unimplemented_[static_cast<size_t>(callback)].exchange(true,
                                                                     std::memory_order_relaxed)) {
    ENVOY_LOG_TO_LOGGER(Envoy::Logger::Registry::getLog(Envoy::Logger::Id::dynamic_modules), warn,
                        "a hosted HTTP filter called envoy_dynamic_module_callback_{}, which its "
                        "host module does not implement",
                        hostedHttpCallbackName(callback));
  }
}

absl::string_view hostedHttpCallbackName(HostedHttpCallback callback) {
  return CallbackNames[static_cast<size_t>(callback)];
}

} // namespace DynamicModules
} // namespace Extensions
} // namespace Envoy
