#!/bin/bash -eu
# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

# Native Go fuzz targets build with go-118-fuzz-build.
go install github.com/AdamKorcz/go-118-fuzz-build@latest
go get github.com/AdamKorcz/go-118-fuzz-build/testing

compile_native_go_fuzzer github.com/meta/dhcplb/lib FuzzHandleRawPacketV4 fuzz_handle_raw_packet_v4
compile_native_go_fuzzer github.com/meta/dhcplb/lib FuzzHandleRawPacketV6 fuzz_handle_raw_packet_v6
