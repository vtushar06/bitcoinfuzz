package bitcoinj

import bitcoinfuzz.BfResult
import org.bitcoinj.base.AddressParser
import org.bitcoinj.base.BitcoinNetwork
import org.bitcoinj.base.LegacyAddress
import org.bitcoinj.base.ScriptType
import org.bitcoinj.base.SegwitAddress
import org.bitcoinj.base.exceptions.AddressFormatException
import org.bitcoinj.crypto.DeterministicKey
import org.bitcoinj.crypto.HDKeyDerivation
import java.math.BigInteger

object Wrapper {
    /**
     * Takes raw entropy bytes and returns the serialized master private key (Base58). Seeds bitcoinj
     * refuses as too short are skipped.
     */
    @JvmStatic
    fun createMasterKey(seed: ByteArray): BfResult {
        return try {
            // Derive master private key
            val key = HDKeyDerivation.createMasterPrivateKey(seed)

            // Serialize using BitcoinJ logic
            BfResult.ok(key.serializePrivB58(BitcoinNetwork.MAINNET))
        } catch (e: Exception) {
            // BitcoinJ throws for seeds shorter than 8 bytes
            if (e.message?.contains("seed is too short and could be brute forced") == true) {
                BfResult.skip()
            } else {
                BfResult.fail()
            }
        }
    }

    @JvmStatic
    fun deserializeExtendedKey(bytes: ByteArray): BfResult {
        if (bytes.isEmpty()) {
            return BfResult.fail("INVALID")
        }
        val base58 = String(bytes, Charsets.UTF_8)

        // skip keys that are bigint 0 or bigint 1 in private key bytes - BitcoinJ does not allow them
        val decoded =
            try {
                org.bitcoinj.base.Base58.decodeChecked(base58)
            } catch (e: Exception) {
                return BfResult.fail("INVALID")
            }
        if (decoded.size == 78) {
            val privBytes = decoded.sliceArray(46..77)
            val priv = BigInteger(1, privBytes) // convert to positive BigInteger
            if (priv == BigInteger.ZERO || priv == BigInteger.ONE) {
                return BfResult.skip()
            }
        }
        val network =
            when (base58[0]) {
                'x' -> BitcoinNetwork.MAINNET
                't' -> BitcoinNetwork.TESTNET
                else -> return BfResult.fail("INVALID")
            }
        val key =
            try {
                DeterministicKey.deserializeB58(base58, network)
            } catch (e: Exception) {
                return BfResult.fail("INVALID")
            }
        val depth = key.depth
        val fingerprint = key.parentFingerprint
        val child =
            if (key.depth == 0 && key.childNumber.i() == 0) {
                extractChildNumberFromBase58(base58) ?: 0
            } else {
                key.childNumber.i()
            }
        val chainCodeHex =
            key.chainCode.joinToString(
                separator = "",
            ) {
                "%02x".format(it)
            }
        val keyHex =
            if (key.hasPrivKey()) {
                key.privKeyBytes.joinToString(
                    separator = "",
                ) {
                    "%02x".format(it)
                }
            } else {
                // Force lazy public key validation (decode + curve check).
                try {
                    key.getPubKeyPoint()
                } catch (e: Exception) {
                    return BfResult.fail("INVALID")
                }
                key.pubKey.joinToString(
                    separator = "",
                ) {
                    "%02x".format(it)
                }
            }
        val result =
            String.format(
                "depth=%02x;fp=%02x%02x%02x%02x;child=%08x;chaincode=%s;key=%s",
                depth,
                (fingerprint ushr 24) and 0xff,
                (fingerprint ushr 16) and 0xff,
                (fingerprint ushr 8) and 0xff,
                fingerprint and 0xff,
                child,
                chainCodeHex,
                keyHex,
            )
        return BfResult.ok(result)
    }

    private fun extractChildNumberFromBase58(base58: String): Int? {
        return try {
            val decoded = org.bitcoinj.base.Base58.decodeChecked(base58)
            if (decoded.size != 78) return null

            // child number is bytes 9..12
            ((decoded[9].toInt() and 0xff) shl 24) or
                ((decoded[10].toInt() and 0xff) shl 16) or
                ((decoded[11].toInt() and 0xff) shl 8) or
                (decoded[12].toInt() and 0xff)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Mainnet only, same pin as the other address_parse modules. bitcoinj has no
     * script type for witness versions 2..16; those still decode, so the program
     * is reported for comparison. A v1 program that is not 32 bytes is rejected
     * by SegwitAddress itself.
     */
    @JvmStatic
    fun parseAddress(data: ByteArray): BfResult {
        if (data.any { it < 0 }) {
            return BfResult.fail("INVALID")
        }
        val text = String(data, Charsets.US_ASCII)
        val address =
            try {
                AddressParser.getDefault(BitcoinNetwork.MAINNET).parseAddress(text)
            } catch (_: AddressFormatException) {
                return BfResult.fail("INVALID")
            }
        return when (address) {
            is LegacyAddress -> {
                val prefix =
                    when (address.outputScriptType) {
                        ScriptType.P2PKH -> "PKH:"
                        ScriptType.P2SH -> "SH:"
                        else -> return BfResult.fail("INVALID")
                    }
                BfResult.ok(prefix + address.toString())
            }
            is SegwitAddress -> {
                val version = address.witnessVersion
                if (version == 0 || version == 1) {
                    val prefix =
                        when (address.outputScriptType) {
                            ScriptType.P2WPKH -> "WPKH:"
                            ScriptType.P2WSH -> "WSH:"
                            ScriptType.P2TR -> "TR:"
                            else -> return BfResult.fail("INVALID")
                        }
                    BfResult.ok(prefix + address.toString())
                } else {
                    BfResult.ok(
                        "WITNESS_UNKNOWN:v$version:" + hex(address.witnessProgram),
                    )
                }
            }
            else -> BfResult.fail("INVALID")
        }
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString(separator = "") { "%02x".format(it.toInt() and 0xff) }
}
