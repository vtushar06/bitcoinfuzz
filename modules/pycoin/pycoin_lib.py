from bfresult import BfResult, fail, ok
from pycoin.contrib import bech32m
from pycoin.symbols.btc import network as BTC
from pycoin.symbols.xtn import network as XTN

# script info "type" from pycoin's contract parser, mapped to the tags the
# address_parse driver compares.
_ADDRESS_PREFIX = {
    "p2pkh": "PKH:",
    "p2sh": "SH:",
    "p2pkh_wit": "WPKH:",
    "p2sh_wit": "WSH:",
    "p2tr": "TR:",
}


def bip32_master_keygen(data: bytes) -> BfResult:
    try:
        root = BTC.keys.bip32_seed(data)
        return ok(root.hwif(as_private=True))
    except Exception:
        return fail("INVALID")


def bip32_deserialize_extended_key(data: bytes) -> BfResult:
    try:
        s = data.decode()
    except Exception:
        return fail("INVALID")

    key = None

    # TRY BTC PRV
    try:
        key = BTC.parse.bip32_prv(s)
    except Exception:
        key = None

    # TRY BTC PUB
    if key is None:
        try:
            key = BTC.parse.bip32_pub(s)
        except Exception:
            key = None

    # TRY TESTNET PRV (XTN)
    if key is None:
        try:
            key = XTN.parse.bip32_prv(s)
        except Exception:
            key = None

    # TRY TESTNET PUB (XTN)
    if key is None:
        try:
            key = XTN.parse.bip32_pub(s)
        except Exception:
            key = None

    if key is None:
        return fail("INVALID")

    try:
        depth = key.tree_depth()
        fp = key.parent_fingerprint()
        child_index = key.child_index()
        chaincode = key.chain_code()
        depth_hex = f"{depth:02x}"
        fp_hex = fp.hex().rjust(8, "0")
        child_hex = f"{child_index:08x}"
        chaincode_hex = chaincode.hex()

        if key.secret_exponent() is not None:
            se = key.secret_exponent()
            se_bytes = se.to_bytes(32, "big")
            key_bytes = se_bytes
        else:
            key_bytes = key.sec(is_compressed=True)

        key_hex = key_bytes.hex()
    except Exception:
        return fail("INVALID")

    return ok(
        f"depth={depth_hex};"
        f"fp={fp_hex};"
        f"child={child_hex};"
        f"chaincode={chaincode_hex};"
        f"key={key_hex}"
    )


def address_parse(data: bytes) -> BfResult:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return fail("INVALID")

    # pycoin's address parser is mainnet when given the btc network, same pin
    # as the other modules. It re-encodes through its own address API.
    contract = BTC.parse.address(text)
    if contract is not None:
        prefix = _ADDRESS_PREFIX.get(contract.info().get("type"))
        encoded = contract.address()
        if prefix is None or not encoded:
            return fail("INVALID")
        return ok(prefix + encoded)

    # parse.address only knows the defined output types. bech32m.decode is
    # pycoin's segwit decoder and still returns a program for versions 2..16
    # and for a v1 program that is not taproot.
    version, program = bech32m.decode("bc", text)
    if version is None or program is None:
        return fail("INVALID")
    # A v0 program, or a 32-byte v1 program, is a defined type that
    # parse.address already refused. Leave it INVALID so that refusal is
    # compared. Anything else is an unknown witness program.
    if version == 0 or (version == 1 and len(program) == 32):
        return fail("INVALID")
    return ok(f"WITNESS_UNKNOWN:v{version}:{bytes(program).hex()}")
