load(
    "//bazel:envoy_build_system.bzl",
    "envoy_package",
)
load(
    "//source/extensions/dynamic_modules:dynamic_modules.bzl",
    "envoy_rust_static_module",
)
load(
    "//test/extensions:extensions_build_system.bzl",
    "envoy_extension_cc_dyn_module_test",
)

licenses(["notice"])  # Apache 2

envoy_package()

exports_files(["hcm_v2.BUILD"])

envoy_rust_static_module(
    name = "hcm_v2_static",
    testonly = True,
    srcs = ["@hcm_v2//:hcm_srcs"],
    crate_name = "hcm_v2",
    crate_root = "@hcm_v2//:hcm/src/lib.rs",
    edition = "2021",
    module_name = "hcm_v2",
    deps = [
        "@envoy_rust_crate_index//:envoy-types",
        "@envoy_rust_crate_index//:httparse",
        "@envoy_rust_crate_index//:libc",
        "@envoy_rust_crate_index//:libloading",
        "@envoy_rust_crate_index//:prost",
        "@envoy_rust_crate_index//:serde_json",
        "@envoy_rust_crate_index//:uuid",
    ],
)

# Puts the filter module where the test points ENVOY_DYNAMIC_MODULES_SEARCH_PATH.
genrule(
    name = "recorder_v2",
    testonly = True,
    srcs = ["@hcm_v2//:hcm_v2_recorder_v2"],
    outs = ["libhcm_v2_recorder_v2.so"],
    cmd = "cp $< $@",
)

envoy_extension_cc_dyn_module_test(
    name = "integration_test",
    srcs = ["integration_test.cc"],
    data = [":recorder_v2"],
    extension_names = ["envoy.filters.network.dynamic_modules"],
    tags = ["skip_on_windows"],
    deps = [
        ":hcm_v2_static",
        "//source/common/protobuf:utility_lib",
        "//source/extensions/dynamic_modules:abi_impl",
        "//source/extensions/filters/http/dynamic_modules:abi_impl",
        "//source/extensions/filters/network/dynamic_modules:config",
        "//source/extensions/filters/network/tcp_proxy:config",
        "//test/integration:integration_lib",
        "@envoy_api//envoy/extensions/filters/http/dynamic_modules/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/router/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/dynamic_modules/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/tcp_proxy/v3:pkg_cc_proto",
    ],
)
