# Vendored third-party code for NTRU-VRSC

These sources are vendored into the Veins project so that the NTRU-VRSC
crypto modules can be built without depending on sibling repositories or
Git submodules at build time.

| Directory | Origin | Version / commit | License |
|---|---|---|---|
| `ctru/` | `CTRU-main/CTRU-codes-ref` | repo commit `3c3b082` | see `ctru/LICENSE` (public-domain components + paper code) |
| `falcon/include/` | https://github.com/itzmeanjan/falcon | `7666f68bf2ef4f64a91f982d352c60aab6d3520f` | BSD-3-Clause, see `falcon/LICENSE` |
| `falcon/sha3/include/` | https://github.com/itzmeanjan/sha3 | `b5e897ed8002c94569a5d7433f65ba606880ac12` (the SHA3 version pinned by Falcon) | BSD-2-Clause, see `falcon/sha3/LICENSE` |
| `sha3/include/sha3/` | https://github.com/itzmeanjan/sha3 | `e6dbb48280cc22701ea9c82fa815a25795c0fd9e` (new SHAKE API used by this project) | BSD-2-Clause, see `sha3/LICENSE` |
| `gmp/include/` | Debian `libgmp-dev` `2:6.2.1+dfsg-1+deb11u1` | 6.2.1 | LGPL-3.0-or-later / GPL-2.0-or-later, see `gmp/LICENSE` |

## Notes

* `falcon` is header-only (its `include/*.hpp` are used directly). Falcon
  key generation needs GMP; signing/verification only use the headers.
* `falcon/sha3` is the older `shake256::shake256<incremental>` API that
  Falcon's headers expect (`#include "shake256.hpp"`).
* `sha3/include/sha3` is the newer `shake256::shake256_t` API that the
  NTRU-VRSC sources expect (`#include "sha3/shake256.hpp"`).
  The two versions coexist because they are in different include
  directories and use distinct types.
* **Local patch:** Falcon's `ntt.hpp` and `samplerz.hpp` used `consteval`
  in `requires`/helper functions, which clang 11 rejects. They were changed
  to `constexpr`; newer compilers accept this too.
* The CTRU implementation is C; it is compiled with the C compiler by
  `src/makefrag` (`-DCTRU_ALPHA=3 -march=native`) and linked into
  `libveins.so`.
* `libgmp.so.10` is expected at run time; on Debian/Ubuntu it comes from
  the `libgmp10` package.
