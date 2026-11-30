// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Exact numerical words and attribution for the pinned fast path.
// Numerical binary64 constants from the pinned NumPy/SVML exp fast path.
// Attribution, exact source identity and license observations: ../UPSTREAM.md.
pub const TABLE_HIGH: [u64; 16] = [
    0x3ff0000000000000,
    0x3ff0b5586cf9890f,
    0x3ff172b83c7d517b,
    0x3ff2387a6e756238,
    0x3ff306fe0a31b715,
    0x3ff3dea64c123422,
    0x3ff4bfdad5362a27,
    0x3ff5ab07dd485429,
    0x3ff6a09e667f3bcd,
    0x3ff7a11473eb0187,
    0x3ff8ace5422aa0db,
    0x3ff9c49182a3f090,
    0x3ffae89f995ad3ad,
    0x3ffc199bdd85529c,
    0x3ffd5818dcfba487,
    0x3ffea4afa2a490da,
];
pub const TABLE_TAIL: [u64; 16] = [
    0x0000000000000000,
    0x3c979aa65d837b6d,
    0xbc801b15eaa59348,
    0x3c968efde3a8a894,
    0x3c834d754db0abb6,
    0x3c859f48a72a4c6d,
    0x3c7690cebb7aafb0,
    0x3c9063e1e21c5409,
    0xbc93b3efbf5e2228,
    0xbc7b32dcb94da51d,
    0x3c8db72fc1f0eab4,
    0x3c71affc2b91ce27,
    0x3c8c1a7792cb3387,
    0x3c736eae30af0cb3,
    0x3c74a385a63d07a7,
    0xbc8ff7128fd391f0,
];
pub const LOG2E: u64 = 0x3ff71547652b82fe;
pub const SHIFTER: u64 = 0x42f8000000003ff0;
pub const LN2_HIGH: u64 = 0x3fe62e42fefa39ef;
pub const LN2_LOW: u64 = 0x3c7abc9e3b39803f;
pub const R_MASK: u64 = 0xbfffffffffffffff;
pub const C6: u64 = 0x3f57411836940c04;
pub const C5: u64 = 0x3f81101cbbc265c0;
pub const C4: u64 = 0x3fa55557242d68fe;
pub const C3: u64 = 0x3fc5555553939732;
pub const C2: u64 = 0x3fe000000000d008;
pub const C1: u64 = 0x3fefffffffffff70;
pub const RARE_THRESHOLD: u64 = 0x40861da04cbafe44;
pub const LOG2E_MANTISSA: u64 = (LOG2E & ((1_u64 << 52) - 1)) | (1_u64 << 52);
