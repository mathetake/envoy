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

envoy_rust_static_module(
    name = "hcm_v2_static",
    testonly = True,
    srcs = ["@hcm_v2//:hcm_srcs"],
    crate_name = "hcm_v2",
    crate_root = "@hcm_v2//:hcm/src/lib.rs",
    edition = "2021",
    module_name = "hcm_v2",
    deps = [
        "@envoy_rust_crate_index//:base64",
        "@envoy_rust_crate_index//:brotlic-sys",
        "@envoy_rust_crate_index//:bytes",
        "@envoy_rust_crate_index//:envoy-types",
        "@envoy_rust_crate_index//:h2",
        "@envoy_rust_crate_index//:http",
        "@envoy_rust_crate_index//:httparse",
        "@envoy_rust_crate_index//:libc",
        "@envoy_rust_crate_index//:libloading",
        "@envoy_rust_crate_index//:mlua",
        "@envoy_rust_crate_index//:prost",
        "@envoy_rust_crate_index//:regex",
        "@envoy_rust_crate_index//:ring",
        "@envoy_rust_crate_index//:serde_json",
        "@envoy_rust_crate_index//:smallvec",
        "@envoy_rust_crate_index//:tokio",
        "@envoy_rust_crate_index//:uuid",
        "@envoy_rust_crate_index//:zlib-rs",
        "@envoy_rust_crate_index//:zstd-safe",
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
        "//test/common/http/http2:http2_frame",
        "//test/integration:base_overload_integration_test_lib",
        "//test/integration:integration_lib",
        "//test/integration:socket_interface_swap_lib",
        "@envoy_api//envoy/extensions/access_loggers/file/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/access_loggers/grpc/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/compression/brotli/compressor/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/compression/zstd/compressor/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/compressor/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/dynamic_modules/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/lua/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/router/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/dynamic_modules/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
        "@envoy_api//envoy/service/accesslog/v3:pkg_cc_proto",
        "@brotli//:brotlidec",
        "@zstd",
    ],
)
