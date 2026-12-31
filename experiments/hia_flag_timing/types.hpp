// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include <cstddef>
using u = std::uint32_t;
constexpr u N = 131072;
struct State { u x[4], b[4], c[4], d,e,f,db,dc; };
struct Batch { u data[6][N]; };
static_assert(sizeof(State)==68 && offsetof(State,db)==60 && sizeof(Batch)==6*N*4);
using Chain = void(*)(State*,u);
using Bulk = void(*)(const Batch*,u*);
struct Test {
  const char* name;
  u arity;
  Chain one[8], four[8];
  Bulk bulk[3];
};
