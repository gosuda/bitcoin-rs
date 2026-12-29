#!/usr/bin/env python3
"""Smoke test for the core-functional sitecustomize shim disable switches."""

import importlib.util
import os
import pathlib
import subprocess
import sys
import types

SHIM = pathlib.Path(__file__).resolve().parents[1] / "shim" / "sitecustomize.py"


def load_shim() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("core_functional_sitecustomize", SHIM)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the client shim at {SHIM}")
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


PLUMBING = "BITCOIN_RS_NO_RPC_PLUMBING_SHIM"
STOP_WAIT = "BITCOIN_RS_NO_STOP_WAIT_SHIM"


def check_e06_authproxy(*disabled: str) -> None:
    calls: list[tuple[str, tuple[int, ...], dict[str, int]]] = []
    reply = object()

    class RecordingProxy:
        def __init__(self, method: str) -> None:
            self._service_name = method

        def __call__(self, *args: int, **kwargs: int) -> object:
            calls.append((self._service_name, args, kwargs))
            return reply

    authproxy = types.SimpleNamespace(AuthServiceProxy=RecordingProxy)
    load_shim()._patch_authproxy(authproxy)

    def expect(name: str, result: object,
               expected: "list[tuple[str, tuple[int, ...], dict[str, int]]]") -> None:
        check(f"{', '.join(disabled) or 'defaults'}: {name}",
              calls == expected and result is (reply if expected else None),
              {"expected": expected, "forwarded": calls, "result": result})
        calls.clear()

    mocktime = authproxy.AuthServiceProxy("setmocktime")
    expect("setmocktime suppression", mocktime(1700000000),
           [("setmocktime", (1700000000,), {})] if PLUMBING in disabled else [])
    sync = authproxy.AuthServiceProxy("syncwithvalidationinterfacequeue")
    expect("validation sync reaches upstream", sync(),
           [("syncwithvalidationinterfacequeue", (), {})])
    getblockhash = authproxy.AuthServiceProxy("getblockhash")
    expect("unrelated zero argument survives", getblockhash(0),
           [("getblockhash", (0,), {})])

    stop = authproxy.AuthServiceProxy("stop")
    bare: list[tuple[str, tuple[int, ...], dict[str, int]]] = [("stop", (), {})]
    expect("stop()", stop(), bare)
    expect("stop(0)", stop(0),
           [("stop", (0,), {})] if STOP_WAIT in disabled else bare)
    expect("stop(wait=0)", stop(wait=0),
           [("stop", (), {"wait": 0})] if STOP_WAIT in disabled else bare)
    expect("stop(1000)", stop(1000), [("stop", (1000,), {})])
    expect("stop(wait=1000)", stop(wait=1000), [("stop", (), {"wait": 1000})])


if sys.argv[1:2] == ["--authproxy"]:
    check_e06_authproxy(*sys.argv[2:])
    sys.exit(0)

for disabled in ((), (PLUMBING,), (STOP_WAIT,), (PLUMBING, STOP_WAIT)):
    subprocess.run(
        [sys.executable, "-I", "-S", "-B", __file__, "--authproxy", *disabled],
        env=dict.fromkeys(disabled, "1"), check=True, timeout=5,
    )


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
