#!/usr/bin/env python3
"""Smoke test for the core-functional sitecustomize shim disable switches."""

import importlib.util
import os
import pathlib
import sys
import types

SHIM = pathlib.Path(__file__).resolve().parents[1] / "shim" / "sitecustomize.py"


def load_shim():
    spec = importlib.util.spec_from_file_location("core_functional_sitecustomize", SHIM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wallet_module():
    mode = object()

    class MiniWallet:
        def generate(self, num_blocks, **kwargs):
            return ("upstream", num_blocks, kwargs)

    return types.SimpleNamespace(
        MiniWallet=MiniWallet,
        MiniWalletMode=types.SimpleNamespace(ADDRESS_OP_TRUE=mode),
    )


def check(name, condition, evidence):
    if not condition:
        print(f"not ok - {name}: {evidence!r}")
        sys.exit(1)
    print(f"ok - {name}")


# CORE-07
shim = load_shim()
os.environ.pop("BITCOIN_RS_NO_WALLET_GENERATE_SHIM", None)
wallet = wallet_module()
original = wallet.MiniWallet.generate
shim._patch_wallet(wallet)
check("wallet shim applies by default", wallet.MiniWallet.generate is not original,
      wallet.MiniWallet.generate)

wallet = wallet_module()
original = wallet.MiniWallet.generate
os.environ["BITCOIN_RS_NO_WALLET_GENERATE_SHIM"] = "1"
try:
    shim._patch_wallet(wallet)
finally:
    os.environ.pop("BITCOIN_RS_NO_WALLET_GENERATE_SHIM", None)
check("wallet shim disable switch preserves upstream generate",
      wallet.MiniWallet.generate is original, wallet.MiniWallet.generate)
check("disabled wallet shim is not marked applied",
      not getattr(wallet, "__bitcoin_rs_patched__", False),
      getattr(wallet, "__bitcoin_rs_patched__", False))
